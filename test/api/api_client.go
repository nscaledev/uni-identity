/*
Copyright 2026 Nscale.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

//nolint:revive // naming conventions acceptable in test code
package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/onsi/ginkgo/v2"

	coreapi "github.com/unikorn-cloud/core/pkg/openapi"
	coreclient "github.com/unikorn-cloud/core/pkg/testing/client"
	"github.com/unikorn-cloud/identity/pkg/ids"
	identityopenapi "github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/pkg/principal"
)

// GinkgoLogger implements the Logger interface for Ginkgo tests.
type GinkgoLogger struct{}

func (g *GinkgoLogger) Printf(format string, args ...interface{}) {
	ginkgo.GinkgoWriter.Printf(format, args...)
}

// APIClient wraps the core API client with identity-specific methods.
// Add methods here as you write tests for specific endpoints.
type APIClient struct {
	*coreclient.APIClient
	config    *TestConfig
	baseURL   string
	endpoints *Endpoints
	// transport, when set, replaces http.DefaultTransport for generated calls.
	transport http.RoundTripper
	// principalHeader, when set, is the encoded X-Principal header of
	// generated calls.
	principalHeader string
	// impersonate makes generated calls also send X-Impersonate: true.
	impersonate bool
}

func tokenExchangeGrantType() string {
	return "urn:ietf:params:oauth:grant-type:token-exchange"
}

func accessTokenSubjectTokenType() string {
	return "urn:ietf:params:oauth:token-type:access_token"
}

// GetEndpoints returns the endpoints helper for direct path access in tests.
func (c *APIClient) GetEndpoints() *Endpoints {
	return c.endpoints
}

// GetListOrganizationsPath returns the path for listing organizations.
// This is useful for tests that need direct access to the endpoint path.
func (c *APIClient) GetListOrganizationsPath() string {
	return c.endpoints.ListOrganizations()
}

// GetVersion gets the deployed identity service version.
func (c *APIClient) GetVersion(ctx context.Context) (*coreapi.ServiceVersionRead, error) {
	path := c.endpoints.Version()

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.DoRequest(ctx, http.MethodGet, path, nil, http.StatusOK)
	if err != nil {
		return nil, fmt.Errorf("getting service version: %w", err)
	}

	var version coreapi.ServiceVersionRead
	if err := json.Unmarshal(respBody, &version); err != nil {
		return nil, fmt.Errorf("unmarshaling service version: %w", err)
	}

	return &version, nil
}

// NewAPIClient creates a new Identity API client.
func NewAPIClient(baseURL string) (*APIClient, error) {
	config, err := LoadTestConfig()
	if err != nil {
		return nil, fmt.Errorf("failed to load test configuration: %w", err)
	}

	if baseURL == "" {
		baseURL = config.BaseURL
	}

	return newAPIClientWithConfig(config, baseURL), nil
}

// NewAPIClientWithConfig creates a new Identity API client with the given config.
func NewAPIClientWithConfig(config *TestConfig) *APIClient {
	return newAPIClientWithConfig(config, config.BaseURL)
}

// ErrNoCACertificate is returned when a CA file holds no PEM certificate.
var ErrNoCACertificate = errors.New("no certificate in CA file")

// NewImpersonatingAPIClient builds a client that authenticates as a system
// account with an mTLS client certificate and impersonates the user with the
// given subject in the test organization, as the organization service does.
// It sends no bearer token: with one, the server authenticates the token and
// not the certificate.  caCertPath names the PEM file of the ingress CA; empty
// means the system roots.
func NewImpersonatingAPIClient(config *TestConfig, certificate tls.Certificate, caCertPath, subject string) (*APIClient, error) {
	return newCertificateAPIClient(config, certificate, caCertPath, subject, true)
}

// NewSystemAccountPrincipalAPIClient builds a client that authenticates as a system
// account with an mTLS client certificate and calls on its own authority, as
// the organization service does for the SSO join.  Its generated calls send
// X-Principal, which names the user with the given subject in the test
// organization, and no X-Impersonate.  caCertPath names the PEM file of the
// ingress CA; empty means the system roots.
func NewSystemAccountPrincipalAPIClient(config *TestConfig, certificate tls.Certificate, caCertPath, subject string) (*APIClient, error) {
	return newCertificateAPIClient(config, certificate, caCertPath, subject, false)
}

// newCertificateAPIClient builds the mTLS client of the two constructors above.
func newCertificateAPIClient(config *TestConfig, certificate tls.Certificate, caCertPath, subject string, impersonate bool) (*APIClient, error) {
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{certificate},
		MinVersion:   tls.VersionTLS12,
	}

	if caCertPath != "" {
		caCert, err := os.ReadFile(caCertPath)
		if err != nil {
			return nil, fmt.Errorf("reading CA file %s: %w", caCertPath, err)
		}

		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caCert) {
			return nil, fmt.Errorf("%w: %s", ErrNoCACertificate, caCertPath)
		}

		tlsConfig.RootCAs = pool
	}

	data, err := json.Marshal(principal.Principal{
		OrganizationIDs: []string{config.OrgID},
		Type:            identityopenapi.User,
		Actor:           subject,
	})
	if err != nil {
		return nil, fmt.Errorf("encoding principal: %w", err)
	}

	clientConfig := *config
	clientConfig.AuthToken = ""

	client := newAPIClientWithConfig(&clientConfig, clientConfig.BaseURL)
	client.transport = &http.Transport{TLSClientConfig: tlsConfig}
	client.principalHeader = base64.RawURLEncoding.EncodeToString(data)
	client.impersonate = impersonate

	return client, nil
}

// common constructor logic.
func newAPIClientWithConfig(config *TestConfig, baseURL string) *APIClient {
	coreClient := coreclient.NewAPIClient(baseURL, config.AuthToken, config.RequestTimeout, &GinkgoLogger{})
	coreClient.SetLogRequests(config.LogRequests)
	coreClient.SetLogResponses(config.LogResponses)

	return &APIClient{
		APIClient: coreClient,
		config:    config,
		baseURL:   baseURL,
		endpoints: NewEndpoints(),
	}
}

// generated builds the code-generated OpenAPI client against the same base URL,
// timeout and bearer token as the hand-rolled methods.  It gives tests the
// generated response structs (JSON200, JSON403, ...) instead of raw bytes.
// A client without its own transport leaves Transport nil, so it picks up any
// http.DefaultTransport the suite has patched for the self-signed ingress CA.
func (c *APIClient) generated() (*identityopenapi.ClientWithResponses, error) {
	authToken := c.config.AuthToken

	client, err := identityopenapi.NewClientWithResponses(
		c.baseURL,
		identityopenapi.WithHTTPClient(&http.Client{Timeout: c.config.RequestTimeout, Transport: c.transport}),
		identityopenapi.WithRequestEditorFn(func(_ context.Context, req *http.Request) error {
			if authToken != "" {
				req.Header.Set("Authorization", "Bearer "+authToken)
			}

			if c.principalHeader != "" {
				req.Header.Set(principal.Header, c.principalHeader)

				if c.impersonate {
					req.Header.Set(principal.ImpersonateHeader, "true")
				}
			}

			return nil
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("creating generated client: %w", err)
	}

	return client, nil
}

// ListOrganizations lists all organizations.
func (c *APIClient) ListOrganizations(ctx context.Context) (identityopenapi.Organizations, error) {
	path := c.endpoints.ListOrganizations()

	return coreclient.ListResource[identityopenapi.OrganizationRead](
		ctx,
		c.APIClient,
		path,
		coreclient.ResponseHandlerConfig{
			ResourceType:   "organizations",
			ResourceID:     "",
			ResourceIDType: "",
		},
	)
}

// ListOrganizationsWithResponse lists organizations with query parameters
// such as include. It returns the typed response, so tests can assert on the
// status code and the body together.
func (c *APIClient) ListOrganizationsWithResponse(ctx context.Context, params *identityopenapi.GetApiV1OrganizationsParams) (*identityopenapi.GetApiV1OrganizationsResponse, error) {
	client, err := c.generated()
	if err != nil {
		return nil, err
	}

	response, err := client.GetApiV1OrganizationsWithResponse(ctx, params)
	if err != nil {
		return nil, fmt.Errorf("listing organizations: %w", err)
	}

	return response, nil
}

// GetOrganization gets detailed information about a specific organization.
func (c *APIClient) GetOrganization(ctx context.Context, orgID string) (*identityopenapi.OrganizationRead, error) {
	path := c.endpoints.GetOrganization(orgID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.DoRequest(ctx, http.MethodGet, path, nil, http.StatusOK)
	if err != nil {
		return nil, fmt.Errorf("getting organization: %w", err)
	}

	var organization identityopenapi.OrganizationRead
	if err := json.Unmarshal(respBody, &organization); err != nil {
		return nil, fmt.Errorf("unmarshaling organization: %w", err)
	}

	return &organization, nil
}

// GetOrganizationWithResponse gets an organization and returns the typed
// response, so tests can assert on the status code and the error body.
func (c *APIClient) GetOrganizationWithResponse(ctx context.Context, orgID string) (*identityopenapi.GetApiV1OrganizationsOrganizationIDResponse, error) {
	client, err := c.generated()
	if err != nil {
		return nil, err
	}

	organizationID, err := ids.ParseOrganizationID(orgID)
	if err != nil {
		return nil, fmt.Errorf("parsing organization ID %q: %w", orgID, err)
	}

	response, err := client.GetApiV1OrganizationsOrganizationIDWithResponse(ctx, organizationID)
	if err != nil {
		return nil, fmt.Errorf("getting organization: %w", err)
	}

	return response, nil
}

// GetOrganizationSSOWithResponse gets an organization's SSO configuration
// and returns the typed response, so tests can assert on the status code and
// the body.
func (c *APIClient) GetOrganizationSSOWithResponse(ctx context.Context, orgID string) (*identityopenapi.GetApiV1OrganizationsOrganizationIDSsoResponse, error) {
	client, err := c.generated()
	if err != nil {
		return nil, err
	}

	organizationID, err := ids.ParseOrganizationID(orgID)
	if err != nil {
		return nil, fmt.Errorf("parsing organization ID %q: %w", orgID, err)
	}

	response, err := client.GetApiV1OrganizationsOrganizationIDSsoWithResponse(ctx, organizationID)
	if err != nil {
		return nil, fmt.Errorf("getting organization sso: %w", err)
	}

	return response, nil
}

// CreateOrganizationSSOWithResponse creates an organization's SSO configuration
// and returns the typed response, so tests can assert on the status code and
// the body.
func (c *APIClient) CreateOrganizationSSOWithResponse(ctx context.Context, orgID string, payload identityopenapi.OrganizationSSOWrite) (*identityopenapi.PostApiV1OrganizationsOrganizationIDSsoResponse, error) {
	client, err := c.generated()
	if err != nil {
		return nil, err
	}

	organizationID, err := ids.ParseOrganizationID(orgID)
	if err != nil {
		return nil, fmt.Errorf("parsing organization ID %q: %w", orgID, err)
	}

	response, err := client.PostApiV1OrganizationsOrganizationIDSsoWithResponse(ctx, organizationID, payload)
	if err != nil {
		return nil, fmt.Errorf("creating organization sso: %w", err)
	}

	return response, nil
}

// UpdateOrganizationSSOWithResponse updates an organization's SSO configuration
// and returns the typed response, so tests can assert on the status code and
// the body.
func (c *APIClient) UpdateOrganizationSSOWithResponse(ctx context.Context, orgID string, payload identityopenapi.OrganizationSSOWrite) (*identityopenapi.PutApiV1OrganizationsOrganizationIDSsoResponse, error) {
	client, err := c.generated()
	if err != nil {
		return nil, err
	}

	organizationID, err := ids.ParseOrganizationID(orgID)
	if err != nil {
		return nil, fmt.Errorf("parsing organization ID %q: %w", orgID, err)
	}

	response, err := client.PutApiV1OrganizationsOrganizationIDSsoWithResponse(ctx, organizationID, payload)
	if err != nil {
		return nil, fmt.Errorf("updating organization sso: %w", err)
	}

	return response, nil
}

// DeleteOrganizationSSOWithResponse deletes an organization's SSO configuration
// and returns the typed response, so tests can assert on the status code and
// the body.
func (c *APIClient) DeleteOrganizationSSOWithResponse(ctx context.Context, orgID string) (*identityopenapi.DeleteApiV1OrganizationsOrganizationIDSsoResponse, error) {
	client, err := c.generated()
	if err != nil {
		return nil, err
	}

	organizationID, err := ids.ParseOrganizationID(orgID)
	if err != nil {
		return nil, fmt.Errorf("parsing organization ID %q: %w", orgID, err)
	}

	response, err := client.DeleteApiV1OrganizationsOrganizationIDSsoWithResponse(ctx, organizationID)
	if err != nil {
		return nil, fmt.Errorf("deleting organization sso: %w", err)
	}

	return response, nil
}

// JoinOrganizationSSOWithResponse sends the SSO join of the person with the
// given subject and returns the typed response, so tests can assert on the
// status code and the body.
func (c *APIClient) JoinOrganizationSSOWithResponse(ctx context.Context, orgID, subject string) (*identityopenapi.PostApiV1OrganizationsOrganizationIDSsoJoinResponse, error) {
	client, err := c.generated()
	if err != nil {
		return nil, err
	}

	organizationID, err := ids.ParseOrganizationID(orgID)
	if err != nil {
		return nil, fmt.Errorf("parsing organization ID %q: %w", orgID, err)
	}

	response, err := client.PostApiV1OrganizationsOrganizationIDSsoJoinWithResponse(ctx, organizationID, identityopenapi.OrganizationSSOJoin{Subject: subject})
	if err != nil {
		return nil, fmt.Errorf("joining organization sso: %w", err)
	}

	return response, nil
}

// ListProjects lists all projects in an organization.
func (c *APIClient) ListProjects(ctx context.Context, orgID string) (identityopenapi.Projects, error) {
	path := c.endpoints.ListProjects(orgID)

	return coreclient.ListResource[identityopenapi.ProjectRead](
		ctx,
		c.APIClient,
		path,
		coreclient.ResponseHandlerConfig{
			ResourceType:   "projects",
			ResourceID:     orgID,
			ResourceIDType: "organization",
		},
	)
}

// GetProject gets detailed information about a specific project.
func (c *APIClient) GetProject(ctx context.Context, orgID, projectID string) (*identityopenapi.ProjectRead, error) {
	path := c.endpoints.GetProject(orgID, projectID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, respBody, err := c.DoRequest(ctx, http.MethodGet, path, nil, http.StatusOK)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return nil, fmt.Errorf("project %s: %w", projectID, coreclient.ErrResourceNotFound)
		}

		return nil, fmt.Errorf("getting project: %w", err)
	}

	var project identityopenapi.ProjectRead
	if err := json.Unmarshal(respBody, &project); err != nil {
		return nil, fmt.Errorf("unmarshaling project: %w", err)
	}

	return &project, nil
}

// ListGroups lists all groups in an organization.
func (c *APIClient) ListGroups(ctx context.Context, orgID string) (identityopenapi.Groups, error) {
	path := c.endpoints.ListGroups(orgID)

	return coreclient.ListResource[identityopenapi.GroupRead](
		ctx,
		c.APIClient,
		path,
		coreclient.ResponseHandlerConfig{
			ResourceType:   "groups",
			ResourceID:     orgID,
			ResourceIDType: "organization",
		},
	)
}

// GetGroup gets detailed information about a specific group.
func (c *APIClient) GetGroup(ctx context.Context, orgID, groupID string) (*identityopenapi.GroupRead, error) {
	path := c.endpoints.GetGroup(orgID, groupID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, respBody, err := c.DoRequest(ctx, http.MethodGet, path, nil, http.StatusOK)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return nil, fmt.Errorf("group %s: %w", groupID, coreclient.ErrResourceNotFound)
		}

		return nil, fmt.Errorf("getting group: %w", err)
	}

	var group identityopenapi.GroupRead
	if err := json.Unmarshal(respBody, &group); err != nil {
		return nil, fmt.Errorf("unmarshaling group: %w", err)
	}

	return &group, nil
}

// CreateGroup creates a new group in an organization.
func (c *APIClient) CreateGroup(ctx context.Context, orgID string, group identityopenapi.GroupWrite) (*identityopenapi.GroupRead, error) {
	path := c.endpoints.ListGroups(orgID)

	body, err := json.Marshal(group)
	if err != nil {
		return nil, fmt.Errorf("marshaling group: %w", err)
	}

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.DoRequest(ctx, http.MethodPost, path, bytes.NewReader(body), http.StatusCreated)
	if err != nil {
		return nil, fmt.Errorf("creating group: %w", err)
	}

	var created identityopenapi.GroupRead
	if err := json.Unmarshal(respBody, &created); err != nil {
		return nil, fmt.Errorf("unmarshaling created group: %w", err)
	}

	return &created, nil
}

// UpdateGroup updates an existing group in an organization.
// Returns nil on success. API returns 200 with empty body.
func (c *APIClient) UpdateGroup(ctx context.Context, orgID, groupID string, group identityopenapi.GroupWrite) error {
	path := c.endpoints.GetGroup(orgID, groupID)

	body, err := json.Marshal(group)
	if err != nil {
		return fmt.Errorf("marshaling group: %w", err)
	}

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, _, err := c.DoRequest(ctx, http.MethodPut, path, bytes.NewReader(body), http.StatusOK)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return fmt.Errorf("group %s: %w", groupID, coreclient.ErrResourceNotFound)
		}

		return fmt.Errorf("updating group: %w", err)
	}

	return nil
}

// UpdateGroupWithResponse updates a group and returns the generated response
// struct.  UpdateGroup collapses everything but success into an error, so use
// this where a test needs the rejection itself: the status code and the typed
// error body (JSON403, JSON404, ...).
func (c *APIClient) UpdateGroupWithResponse(ctx context.Context, orgID, groupID string, group identityopenapi.GroupWrite) (*identityopenapi.PutApiV1OrganizationsOrganizationIDGroupsGroupidResponse, error) {
	client, err := c.generated()
	if err != nil {
		return nil, err
	}

	organizationID, err := ids.ParseOrganizationID(orgID)
	if err != nil {
		return nil, fmt.Errorf("parsing organization ID %q: %w", orgID, err)
	}

	id, err := ids.ParseGroupID(groupID)
	if err != nil {
		return nil, fmt.Errorf("parsing group ID %q: %w", groupID, err)
	}

	response, err := client.PutApiV1OrganizationsOrganizationIDGroupsGroupidWithResponse(ctx, organizationID, id, group)
	if err != nil {
		return nil, fmt.Errorf("updating group: %w", err)
	}

	return response, nil
}

// DeleteGroup deletes a group from an organization.
func (c *APIClient) DeleteGroup(ctx context.Context, orgID, groupID string) error {
	path := c.endpoints.GetGroup(orgID, groupID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	// API returns 200 for synchronous deletes
	resp, _, err := c.DoRequest(ctx, http.MethodDelete, path, nil, http.StatusOK)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return fmt.Errorf("group %s: %w", groupID, coreclient.ErrResourceNotFound)
		}

		return fmt.Errorf("deleting group: %w", err)
	}

	return nil
}

// GetUserinfo returns userinfo claims for the current token.
func (c *APIClient) GetUserinfo(ctx context.Context) (*identityopenapi.Userinfo, error) {
	path := c.endpoints.GetUserinfo()

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.DoRequest(ctx, http.MethodGet, path, nil, http.StatusOK)
	if err != nil {
		return nil, fmt.Errorf("getting userinfo: %w", err)
	}

	var userinfo identityopenapi.Userinfo
	if err := json.Unmarshal(respBody, &userinfo); err != nil {
		return nil, fmt.Errorf("unmarshaling userinfo: %w", err)
	}

	return &userinfo, nil
}

// GetGlobalACL gets the global ACL for the current user.
func (c *APIClient) GetGlobalACL(ctx context.Context) (*identityopenapi.Acl, error) {
	path := c.endpoints.GetGlobalACL()

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.DoRequest(ctx, http.MethodGet, path, nil, http.StatusOK)
	if err != nil {
		return nil, fmt.Errorf("getting global ACL: %w", err)
	}

	var acl identityopenapi.Acl
	if err := json.Unmarshal(respBody, &acl); err != nil {
		return nil, fmt.Errorf("unmarshaling ACL: %w", err)
	}

	return &acl, nil
}

// GetOrganizationACL gets the ACL for a specific organization.
func (c *APIClient) GetOrganizationACL(ctx context.Context, orgID string) (*identityopenapi.Acl, error) {
	path := c.endpoints.GetOrganizationACL(orgID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.DoRequest(ctx, http.MethodGet, path, nil, http.StatusOK)
	if err != nil {
		return nil, fmt.Errorf("getting organization ACL: %w", err)
	}

	var acl identityopenapi.Acl
	if err := json.Unmarshal(respBody, &acl); err != nil {
		return nil, fmt.Errorf("unmarshaling ACL: %w", err)
	}

	return &acl, nil
}

// ListUsers lists all users in an organization.
func (c *APIClient) ListUsers(ctx context.Context, orgID string) (identityopenapi.Users, error) {
	path := c.endpoints.ListUsers(orgID)

	return coreclient.ListResource[identityopenapi.UserRead](
		ctx,
		c.APIClient,
		path,
		coreclient.ResponseHandlerConfig{
			ResourceType:   "users",
			ResourceID:     orgID,
			ResourceIDType: "organization",
		},
	)
}

// ListRoles lists all roles in an organization.
func (c *APIClient) ListRoles(ctx context.Context, orgID string) (identityopenapi.Roles, error) {
	path := c.endpoints.ListRoles(orgID)

	return coreclient.ListResource[identityopenapi.RoleRead](
		ctx,
		c.APIClient,
		path,
		coreclient.ResponseHandlerConfig{
			ResourceType:   "roles",
			ResourceID:     orgID,
			ResourceIDType: "organization",
		},
	)
}

// ListServiceAccounts lists all service accounts in an organization.
func (c *APIClient) ListServiceAccounts(ctx context.Context, orgID string) (identityopenapi.ServiceAccounts, error) {
	path := c.endpoints.ListServiceAccounts(orgID)

	return coreclient.ListResource[identityopenapi.ServiceAccountRead](
		ctx,
		c.APIClient,
		path,
		coreclient.ResponseHandlerConfig{
			ResourceType:   "serviceAccounts",
			ResourceID:     orgID,
			ResourceIDType: "organization",
		},
	)
}

// GetQuotas gets the quotas for an organization.
func (c *APIClient) GetQuotas(ctx context.Context, orgID string) (*identityopenapi.QuotasRead, error) {
	path := c.endpoints.GetQuotas(orgID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.DoRequest(ctx, http.MethodGet, path, nil, http.StatusOK)
	if err != nil {
		return nil, fmt.Errorf("getting quotas: %w", err)
	}

	var quotas identityopenapi.QuotasRead
	if err := json.Unmarshal(respBody, &quotas); err != nil {
		return nil, fmt.Errorf("unmarshaling quotas: %w", err)
	}

	return &quotas, nil
}

// SetQuotas updates the quotas for an organization.
func (c *APIClient) SetQuotas(ctx context.Context, orgID string, quotas identityopenapi.QuotasWrite) (*identityopenapi.QuotasRead, error) {
	path := c.endpoints.GetQuotas(orgID)

	body, err := json.Marshal(quotas)
	if err != nil {
		return nil, fmt.Errorf("marshaling quotas: %w", err)
	}

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.DoRequest(ctx, http.MethodPut, path, bytes.NewReader(body), http.StatusOK)
	if err != nil {
		return nil, fmt.Errorf("setting quotas: %w", err)
	}

	var updated identityopenapi.QuotasRead
	if err := json.Unmarshal(respBody, &updated); err != nil {
		return nil, fmt.Errorf("unmarshaling updated quotas: %w", err)
	}

	return &updated, nil
}

// UpdateOrganization updates an organization.
func (c *APIClient) UpdateOrganization(ctx context.Context, orgID string, org identityopenapi.OrganizationWrite) error {
	return putResourceVoid(c, ctx, c.endpoints.GetOrganization(orgID), orgID, "organization", org)
}

// CreateProject creates a new project in an organization.
func (c *APIClient) CreateProject(ctx context.Context, orgID string, project identityopenapi.ProjectWrite) (*identityopenapi.ProjectRead, error) {
	path := c.endpoints.ListProjects(orgID)

	body, err := json.Marshal(project)
	if err != nil {
		return nil, fmt.Errorf("marshaling project: %w", err)
	}

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.DoRequest(ctx, http.MethodPost, path, bytes.NewReader(body), http.StatusAccepted)
	if err != nil {
		return nil, fmt.Errorf("creating project: %w", err)
	}

	var created identityopenapi.ProjectRead
	if err := json.Unmarshal(respBody, &created); err != nil {
		return nil, fmt.Errorf("unmarshaling created project: %w", err)
	}

	return &created, nil
}

// UpdateProject updates an existing project.
func (c *APIClient) UpdateProject(ctx context.Context, orgID, projectID string, project identityopenapi.ProjectWrite) error {
	return putResourceVoid(c, ctx, c.endpoints.GetProject(orgID, projectID), projectID, "project", project)
}

// UpdateProjectWithResponse updates a project and returns the generated response struct.
func (c *APIClient) UpdateProjectWithResponse(ctx context.Context, orgID, projectID string, project identityopenapi.ProjectWrite) (*identityopenapi.PutApiV1OrganizationsOrganizationIDProjectsProjectIDResponse, error) {
	client, err := c.generated()
	if err != nil {
		return nil, err
	}

	organizationID, err := ids.ParseOrganizationID(orgID)
	if err != nil {
		return nil, fmt.Errorf("parsing organization ID %q: %w", orgID, err)
	}

	id, err := ids.ParseProjectID(projectID)
	if err != nil {
		return nil, fmt.Errorf("parsing project ID %q: %w", projectID, err)
	}

	response, err := client.PutApiV1OrganizationsOrganizationIDProjectsProjectIDWithResponse(ctx, organizationID, id, project)
	if err != nil {
		return nil, fmt.Errorf("updating project: %w", err)
	}

	return response, nil
}

// DeleteProject deletes a project from an organization.
func (c *APIClient) DeleteProject(ctx context.Context, orgID, projectID string) error {
	path := c.endpoints.GetProject(orgID, projectID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, _, err := c.DoRequest(ctx, http.MethodDelete, path, nil, http.StatusAccepted)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return fmt.Errorf("project %s: %w", projectID, coreclient.ErrResourceNotFound)
		}

		return fmt.Errorf("deleting project: %w", err)
	}

	return nil
}

// CreateServiceAccount creates a new service account in an organization.
// The returned ServiceAccountCreate.Status.AccessToken is non-nil and contains
// the one-time access token — it is only present on create and rotate responses.
func (c *APIClient) CreateServiceAccount(ctx context.Context, orgID string, sa identityopenapi.ServiceAccountWrite) (*identityopenapi.ServiceAccountCreate, error) {
	path := c.endpoints.ListServiceAccounts(orgID)

	body, err := json.Marshal(sa)
	if err != nil {
		return nil, fmt.Errorf("marshaling service account: %w", err)
	}

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.DoRequest(ctx, http.MethodPost, path, bytes.NewReader(body), http.StatusCreated)
	if err != nil {
		return nil, fmt.Errorf("creating service account: %w", err)
	}

	var created identityopenapi.ServiceAccountCreate
	if err := json.Unmarshal(respBody, &created); err != nil {
		return nil, fmt.Errorf("unmarshaling created service account: %w", err)
	}

	return &created, nil
}

// putResourceVoid marshals req and PUTs it to path, discarding the response body.
// It maps 404 responses to coreclient.ErrResourceNotFound.
func putResourceVoid[Req any](c *APIClient, ctx context.Context, path, resourceID, resourceKind string, req Req) error {
	body, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("marshaling %s: %w", resourceKind, err)
	}

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, _, err := c.DoRequest(ctx, http.MethodPut, path, bytes.NewReader(body), http.StatusOK)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return fmt.Errorf("%s %s: %w", resourceKind, resourceID, coreclient.ErrResourceNotFound)
		}

		return fmt.Errorf("updating %s: %w", resourceKind, err)
	}

	return nil
}

// putResource marshals req, PUTs it to path, and unmarshals the response into R.
// It maps 404 responses to coreclient.ErrResourceNotFound using resourceKind and resourceID in error messages.
func putResource[Req, R any](c *APIClient, ctx context.Context, path, resourceID, resourceKind string, req Req) (*R, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshaling %s: %w", resourceKind, err)
	}

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, respBody, err := c.DoRequest(ctx, http.MethodPut, path, bytes.NewReader(body), http.StatusOK)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return nil, fmt.Errorf("%s %s: %w", resourceKind, resourceID, coreclient.ErrResourceNotFound)
		}

		return nil, fmt.Errorf("updating %s: %w", resourceKind, err)
	}

	var result R
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("unmarshaling updated %s: %w", resourceKind, err)
	}

	return &result, nil
}

func (c *APIClient) exchangeForm(options *identityopenapi.TokenRequestOptions) url.Values {
	form := url.Values{}

	form.Set("grant_type", tokenExchangeGrantType())
	form.Set("subject_token_type", accessTokenSubjectTokenType())

	if c.config.AuthToken != "" {
		form.Set("subject_token", c.config.AuthToken)
	}

	if options == nil {
		return form
	}

	if options.RequestedTokenType != nil {
		form.Set("requested_token_type", *options.RequestedTokenType)
	}

	if options.Audience != nil {
		form.Set("audience", *options.Audience)
	}

	if options.Resource != nil {
		form.Set("resource", *options.Resource)
	}

	if options.XOrganizationId != nil {
		form.Set("x_organization_id", *options.XOrganizationId)
	}

	if options.XProjectId != nil {
		form.Set("x_project_id", *options.XProjectId)
	}

	return form
}

// doFormRequest sends an application/x-www-form-urlencoded request. The shared
// core test client always applies application/json when a body is present, so
// OAuth2 form endpoints need a local path that sets the correct content type.
func (c *APIClient) doFormRequest(ctx context.Context, path string, form url.Values, expectedStatus int) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(c.config.BaseURL, "/")+path, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, nil, fmt.Errorf("creating form request: %w", err)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	if c.config.AuthToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.config.AuthToken)
	}

	httpClient := &http.Client{Timeout: c.config.RequestTimeout}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("doing form request: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp, nil, fmt.Errorf("reading form response body: %w", err)
	}

	if expectedStatus > 0 && resp.StatusCode != expectedStatus {
		return resp, respBody, fmt.Errorf("expected %d, got %d, body: %s: %w",
			expectedStatus, resp.StatusCode, string(respBody), coreclient.ErrUnexpectedStatusCode)
	}

	return resp, respBody, nil
}

// ExchangePassport exchanges an access token for a passport JWT via the RFC 8693 grant.
// The options parameter is optional; pass nil for an unscoped exchange.
func (c *APIClient) ExchangePassport(ctx context.Context, options *identityopenapi.TokenRequestOptions) (*identityopenapi.Token, error) {
	path := c.endpoints.Token()

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.doFormRequest(ctx, path, c.exchangeForm(options), http.StatusOK)
	if err != nil {
		return nil, fmt.Errorf("exchanging passport: %w", err)
	}

	var result identityopenapi.Token
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("unmarshaling token exchange result: %w", err)
	}

	return &result, nil
}

// ExchangePassportRaw performs a raw token-exchange request returning the HTTP response
// and body bytes. Use this for testing error scenarios where the response may not
// be a valid token result.
func (c *APIClient) ExchangePassportRaw(ctx context.Context, expectedStatus int, options *identityopenapi.TokenRequestOptions) (*http.Response, []byte, error) {
	path := c.endpoints.Token()

	return c.doFormRequest(ctx, path, c.exchangeForm(options), expectedStatus)
}

// ExchangePassportRawForm performs a raw token request with caller-supplied
// form parameters. Use this for protocol-negative tests that need malformed
// or unsupported grant shapes.
func (c *APIClient) ExchangePassportRawForm(ctx context.Context, expectedStatus int, form url.Values) (*http.Response, []byte, error) {
	path := c.endpoints.Token()

	return c.doFormRequest(ctx, path, form, expectedStatus)
}

// ExchangePassportRawPathForm performs a raw token request against a caller
// supplied token path. Use this for protocol tests that include query params.
func (c *APIClient) ExchangePassportRawPathForm(ctx context.Context, expectedStatus int, path string, form url.Values) (*http.Response, []byte, error) {
	return c.doFormRequest(ctx, path, form, expectedStatus)
}

// GetJWKS fetches the OAuth2 JSON Web Key Set.
func (c *APIClient) GetJWKS(ctx context.Context) (*identityopenapi.JwksResponse, error) {
	path := c.endpoints.GetJWKS()

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.DoRequest(ctx, http.MethodGet, path, nil, http.StatusOK)
	if err != nil {
		return nil, fmt.Errorf("getting JWKS: %w", err)
	}

	var result identityopenapi.JwksResponse
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("unmarshaling JWKS: %w", err)
	}

	return &result, nil
}

// UpdateServiceAccount updates an existing service account.
func (c *APIClient) UpdateServiceAccount(ctx context.Context, orgID, saID string, sa identityopenapi.ServiceAccountWrite) (*identityopenapi.ServiceAccountRead, error) {
	return putResource[identityopenapi.ServiceAccountWrite, identityopenapi.ServiceAccountRead](
		c, ctx, c.endpoints.GetServiceAccount(orgID, saID), saID, "service account", sa)
}

// CreateServiceAccountWithResponse creates a service account and returns the
// generated response struct, so a test can assert on a rejection's typed body.
func (c *APIClient) CreateServiceAccountWithResponse(ctx context.Context, orgID string, sa identityopenapi.ServiceAccountWrite) (*identityopenapi.PostApiV1OrganizationsOrganizationIDServiceaccountsResponse, error) {
	client, err := c.generated()
	if err != nil {
		return nil, err
	}

	organizationID, err := ids.ParseOrganizationID(orgID)
	if err != nil {
		return nil, fmt.Errorf("parsing organization ID %q: %w", orgID, err)
	}

	response, err := client.PostApiV1OrganizationsOrganizationIDServiceaccountsWithResponse(ctx, organizationID, sa)
	if err != nil {
		return nil, fmt.Errorf("creating service account: %w", err)
	}

	return response, nil
}

// UpdateServiceAccountWithResponse updates a service account and returns the
// generated response struct, so a test can assert on a rejection's typed body.
func (c *APIClient) UpdateServiceAccountWithResponse(ctx context.Context, orgID, saID string, sa identityopenapi.ServiceAccountWrite) (*identityopenapi.PutApiV1OrganizationsOrganizationIDServiceaccountsServiceAccountIDResponse, error) {
	client, err := c.generated()
	if err != nil {
		return nil, err
	}

	organizationID, err := ids.ParseOrganizationID(orgID)
	if err != nil {
		return nil, fmt.Errorf("parsing organization ID %q: %w", orgID, err)
	}

	id, err := ids.ParseServiceAccountID(saID)
	if err != nil {
		return nil, fmt.Errorf("parsing service account ID %q: %w", saID, err)
	}

	response, err := client.PutApiV1OrganizationsOrganizationIDServiceaccountsServiceAccountIDWithResponse(ctx, organizationID, id, sa)
	if err != nil {
		return nil, fmt.Errorf("updating service account: %w", err)
	}

	return response, nil
}

// CreateUserWithResponse creates a user and returns the generated response
// struct, so a test can assert on a rejection's typed body.
func (c *APIClient) CreateUserWithResponse(ctx context.Context, orgID string, user identityopenapi.UserWrite) (*identityopenapi.PostApiV1OrganizationsOrganizationIDUsersResponse, error) {
	client, err := c.generated()
	if err != nil {
		return nil, err
	}

	organizationID, err := ids.ParseOrganizationID(orgID)
	if err != nil {
		return nil, fmt.Errorf("parsing organization ID %q: %w", orgID, err)
	}

	response, err := client.PostApiV1OrganizationsOrganizationIDUsersWithResponse(ctx, organizationID, user)
	if err != nil {
		return nil, fmt.Errorf("creating user: %w", err)
	}

	return response, nil
}

// DeleteServiceAccount deletes a service account from an organization.
func (c *APIClient) DeleteServiceAccount(ctx context.Context, orgID, saID string) error {
	path := c.endpoints.GetServiceAccount(orgID, saID)
	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, _, err := c.DoRequest(ctx, http.MethodDelete, path, nil, http.StatusOK)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return fmt.Errorf("service account %s: %w", saID, coreclient.ErrResourceNotFound)
		}

		return fmt.Errorf("deleting service account: %w", err)
	}

	return nil
}

// RotateServiceAccount rotates the access token for a service account.
// The returned ServiceAccountCreate.Status.AccessToken contains the new one-time token.
func (c *APIClient) RotateServiceAccount(ctx context.Context, orgID, saID string) (*identityopenapi.ServiceAccountCreate, error) {
	path := c.endpoints.RotateServiceAccount(orgID, saID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, respBody, err := c.DoRequest(ctx, http.MethodPost, path, nil, http.StatusOK)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return nil, fmt.Errorf("service account %s: %w", saID, coreclient.ErrResourceNotFound)
		}

		return nil, fmt.Errorf("rotating service account: %w", err)
	}

	var rotated identityopenapi.ServiceAccountCreate
	if err := json.Unmarshal(respBody, &rotated); err != nil {
		return nil, fmt.Errorf("unmarshaling rotated service account: %w", err)
	}

	return &rotated, nil
}

// CreateUser creates a new user in an organization.
func (c *APIClient) CreateUser(ctx context.Context, orgID string, user identityopenapi.UserWrite) (*identityopenapi.UserRead, error) {
	path := c.endpoints.ListUsers(orgID)

	body, err := json.Marshal(user)
	if err != nil {
		return nil, fmt.Errorf("marshaling user: %w", err)
	}

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.DoRequest(ctx, http.MethodPost, path, bytes.NewReader(body), http.StatusCreated)
	if err != nil {
		return nil, fmt.Errorf("creating user: %w", err)
	}

	var created identityopenapi.UserRead
	if err := json.Unmarshal(respBody, &created); err != nil {
		return nil, fmt.Errorf("unmarshaling created user: %w", err)
	}

	return &created, nil
}

// UpdateUser updates an existing user.
func (c *APIClient) UpdateUser(ctx context.Context, orgID, userID string, user identityopenapi.UserWrite) (*identityopenapi.UserRead, error) {
	return putResource[identityopenapi.UserWrite, identityopenapi.UserRead](
		c, ctx, c.endpoints.GetUser(orgID, userID), userID, "user", user)
}

// UpdateUserWithResponse updates a user and returns the generated response
// struct.  UpdateUser collapses everything but success into an error, so use
// this where a test needs the rejection itself: the status code and the typed
// error body (JSON403, JSON404, ...).
func (c *APIClient) UpdateUserWithResponse(ctx context.Context, orgID, userID string, user identityopenapi.UserWrite) (*identityopenapi.PutApiV1OrganizationsOrganizationIDUsersUserIDResponse, error) {
	client, err := c.generated()
	if err != nil {
		return nil, err
	}

	organizationID, err := ids.ParseOrganizationID(orgID)
	if err != nil {
		return nil, fmt.Errorf("parsing organization ID %q: %w", orgID, err)
	}

	id, err := ids.ParseUserID(userID)
	if err != nil {
		return nil, fmt.Errorf("parsing user ID %q: %w", userID, err)
	}

	response, err := client.PutApiV1OrganizationsOrganizationIDUsersUserIDWithResponse(ctx, organizationID, id, user)
	if err != nil {
		return nil, fmt.Errorf("updating user: %w", err)
	}

	return response, nil
}

// DeleteUser deletes a user from an organization.
func (c *APIClient) DeleteUser(ctx context.Context, orgID, userID string) error {
	path := c.endpoints.GetUser(orgID, userID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, _, err := c.DoRequest(ctx, http.MethodDelete, path, nil, http.StatusOK)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return fmt.Errorf("user %s: %w", userID, coreclient.ErrResourceNotFound)
		}

		return fmt.Errorf("deleting user: %w", err)
	}

	return nil
}

// ListGlobalOauth2Providers lists platform-level OAuth2 providers (not scoped to an organization).
func (c *APIClient) ListGlobalOauth2Providers(ctx context.Context) (identityopenapi.Oauth2Providers, error) {
	path := c.endpoints.ListGlobalOauth2Providers()

	return coreclient.ListResource[identityopenapi.Oauth2ProviderRead](
		ctx,
		c.APIClient,
		path,
		coreclient.ResponseHandlerConfig{
			ResourceType:   "oauth2providers",
			ResourceID:     "",
			ResourceIDType: "",
		},
	)
}

// ListOauth2Providers lists all OAuth2 providers in an organization.
func (c *APIClient) ListOauth2Providers(ctx context.Context, orgID string) (identityopenapi.Oauth2Providers, error) {
	path := c.endpoints.ListOauth2Providers(orgID)

	return coreclient.ListResource[identityopenapi.Oauth2ProviderRead](
		ctx,
		c.APIClient,
		path,
		coreclient.ResponseHandlerConfig{
			ResourceType:   "oauth2providers",
			ResourceID:     orgID,
			ResourceIDType: "organization",
		},
	)
}

// CreateOauth2Provider creates a new OAuth2 provider in an organization.
func (c *APIClient) CreateOauth2Provider(ctx context.Context, orgID string, provider identityopenapi.Oauth2ProviderWrite) (*identityopenapi.Oauth2ProviderRead, error) {
	path := c.endpoints.ListOauth2Providers(orgID)

	body, err := json.Marshal(provider)
	if err != nil {
		return nil, fmt.Errorf("marshaling oauth2provider: %w", err)
	}

	//nolint:bodyclose // DoRequest handles response body closing internally
	_, respBody, err := c.DoRequest(ctx, http.MethodPost, path, bytes.NewReader(body), http.StatusCreated)
	if err != nil {
		return nil, fmt.Errorf("creating oauth2provider: %w", err)
	}

	var created identityopenapi.Oauth2ProviderRead
	if err := json.Unmarshal(respBody, &created); err != nil {
		return nil, fmt.Errorf("unmarshaling created oauth2provider: %w", err)
	}

	return &created, nil
}

// UpdateOauth2Provider updates an existing OAuth2 provider. Returns nil on success.
func (c *APIClient) UpdateOauth2Provider(ctx context.Context, orgID, providerID string, provider identityopenapi.Oauth2ProviderWrite) error {
	return putResourceVoid(c, ctx, c.endpoints.GetOauth2Provider(orgID, providerID), providerID, "oauth2provider", provider)
}

// DeleteOauth2Provider deletes an OAuth2 provider from an organization.
func (c *APIClient) DeleteOauth2Provider(ctx context.Context, orgID, providerID string) error {
	path := c.endpoints.GetOauth2Provider(orgID, providerID)

	//nolint:bodyclose // DoRequest handles response body closing internally
	resp, _, err := c.DoRequest(ctx, http.MethodDelete, path, nil, http.StatusOK)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return fmt.Errorf("oauth2provider %s: %w", providerID, coreclient.ErrResourceNotFound)
		}

		return fmt.Errorf("deleting oauth2provider: %w", err)
	}

	return nil
}
