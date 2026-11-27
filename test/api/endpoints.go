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

package api

import (
	"fmt"
	"net/url"
)

// Endpoints contains API endpoint patterns.
// Add endpoint methods here as you write tests for them.
type Endpoints struct{}

// NewEndpoints creates a new Endpoints instance.
func NewEndpoints() *Endpoints {
	return &Endpoints{}
}

// GetUserinfo returns the endpoint for the userinfo endpoint.
func (e *Endpoints) GetUserinfo() string {
	return "/oauth2/v2/userinfo"
}

// GetOpenIDConfiguration returns the endpoint for the OpenID Connect discovery document.
func (e *Endpoints) GetOpenIDConfiguration() string {
	return "/.well-known/openid-configuration"
}

// GetOpenIDProtectedResource returns the endpoint for the OAuth protected resource document.
func (e *Endpoints) GetOpenIDProtectedResource() string {
	return "/.well-known/openid-protected-resource"
}

// ListOrganizations returns the endpoint for listing all organizations.
func (e *Endpoints) ListOrganizations() string {
	return "/api/v1/organizations"
}

// GetOrganization returns the endpoint for getting a specific organization.
func (e *Endpoints) GetOrganization(orgID string) string {
	return fmt.Sprintf("/api/v1/organizations/%s",
		url.PathEscape(orgID))
}

// ListProjects returns the endpoint for listing all projects in an organization.
func (e *Endpoints) ListProjects(orgID string) string {
	return fmt.Sprintf("/api/v1/organizations/%s/projects",
		url.PathEscape(orgID))
}

// GetProject returns the endpoint for getting a specific project.
func (e *Endpoints) GetProject(orgID, projectID string) string {
	return fmt.Sprintf("/api/v1/organizations/%s/projects/%s",
		url.PathEscape(orgID), url.PathEscape(projectID))
}

// ListGroups returns the endpoint for listing all groups in an organization.
func (e *Endpoints) ListGroups(orgID string) string {
	return fmt.Sprintf("/api/v1/organizations/%s/groups",
		url.PathEscape(orgID))
}

// GetGroup returns the endpoint for getting a specific group.
func (e *Endpoints) GetGroup(orgID, groupID string) string {
	return fmt.Sprintf("/api/v1/organizations/%s/groups/%s",
		url.PathEscape(orgID), url.PathEscape(groupID))
}

// GetGlobalACL returns the endpoint for getting global ACL.
func (e *Endpoints) GetGlobalACL() string {
	return "/api/v1/acl"
}

// GetOrganizationACL returns the endpoint for getting organization ACL.
func (e *Endpoints) GetOrganizationACL(orgID string) string {
	return fmt.Sprintf("/api/v1/organizations/%s/acl",
		url.PathEscape(orgID))
}

// ListUsers returns the endpoint for listing all users in an organization.
func (e *Endpoints) ListUsers(orgID string) string {
	return fmt.Sprintf("/api/v1/organizations/%s/users",
		url.PathEscape(orgID))
}

// ListRoles returns the endpoint for listing all roles in an organization.
func (e *Endpoints) ListRoles(orgID string) string {
	return fmt.Sprintf("/api/v1/organizations/%s/roles",
		url.PathEscape(orgID))
}

// ListServiceAccounts returns the endpoint for listing all service accounts in an organization.
func (e *Endpoints) ListServiceAccounts(orgID string) string {
	return fmt.Sprintf("/api/v1/organizations/%s/serviceaccounts",
		url.PathEscape(orgID))
}

// GetServiceAccount returns the endpoint for a specific service account.
// Used for PUT and DELETE — the server does not expose a GET /serviceaccounts/{saID} route.
func (e *Endpoints) GetServiceAccount(orgID, saID string) string {
	return fmt.Sprintf("/api/v1/organizations/%s/serviceaccounts/%s",
		url.PathEscape(orgID), url.PathEscape(saID))
}

// RotateServiceAccount returns the endpoint for rotating a service account token.
func (e *Endpoints) RotateServiceAccount(orgID, saID string) string {
	return fmt.Sprintf("/api/v1/organizations/%s/serviceaccounts/%s/rotate",
		url.PathEscape(orgID), url.PathEscape(saID))
}

// GetUser returns the endpoint for a specific user.
// Used for PUT and DELETE — the server does not expose a GET /users/{userID} route.
func (e *Endpoints) GetUser(orgID, userID string) string {
	return fmt.Sprintf("/api/v1/organizations/%s/users/%s",
		url.PathEscape(orgID), url.PathEscape(userID))
}

// GetQuotas returns the endpoint for getting quotas for an organization.
func (e *Endpoints) GetQuotas(orgID string) string {
	return fmt.Sprintf("/api/v1/organizations/%s/quotas",
		url.PathEscape(orgID))
}

// Token returns the OAuth2 token endpoint path.
func (e *Endpoints) Token() string {
	return "/oauth2/v2/token"
}

// GetJWKS returns the OAuth2 JWKS endpoint path.
func (e *Endpoints) GetJWKS() string {
	return "/oauth2/v2/jwks"
}

// Version returns the endpoint for reading the deployed service version.
func (e *Endpoints) Version() string {
	return "/api/version"
}

// ListGlobalOauth2Providers returns the endpoint for listing platform-level OAuth2 providers.
func (e *Endpoints) ListGlobalOauth2Providers() string {
	return "/api/v1/oauth2providers"
}

// ListOauth2Providers returns the endpoint for listing OAuth2 providers in an organization.
func (e *Endpoints) ListOauth2Providers(orgID string) string {
	return fmt.Sprintf("/api/v1/organizations/%s/oauth2providers",
		url.PathEscape(orgID))
}

// GetOauth2Provider returns the endpoint for a specific OAuth2 provider.
// Used for PUT and DELETE — the server does not expose a GET /oauth2providers/{providerID} route.
func (e *Endpoints) GetOauth2Provider(orgID, providerID string) string {
	return fmt.Sprintf("/api/v1/organizations/%s/oauth2providers/%s",
		url.PathEscape(orgID), url.PathEscape(providerID))
}

// GetAllocation returns the endpoint for a specific allocation.
func (e *Endpoints) GetAllocation(orgID, projectID, allocationID string) string {
	return fmt.Sprintf("/api/v1/organizations/%s/projects/%s/allocations/%s",
		url.PathEscape(orgID), url.PathEscape(projectID), url.PathEscape(allocationID))
}

// organizationSSO is the path of the SSO configuration of an organization.
// The four SSO routes share it, because the organization ID names the record.
func organizationSSO(orgID string) string {
	return fmt.Sprintf("/api/v1/organizations/%s/sso",
		url.PathEscape(orgID))
}

// GetOrganizationSSO returns the endpoint for getting the SSO configuration of an organization.
func (e *Endpoints) GetOrganizationSSO(orgID string) string {
	return organizationSSO(orgID)
}

// CreateOrganizationSSO returns the endpoint for creating the SSO configuration of an organization.
func (e *Endpoints) CreateOrganizationSSO(orgID string) string {
	return organizationSSO(orgID)
}

// UpdateOrganizationSSO returns the endpoint for updating the SSO configuration of an organization.
func (e *Endpoints) UpdateOrganizationSSO(orgID string) string {
	return organizationSSO(orgID)
}

// DeleteOrganizationSSO returns the endpoint for deleting the SSO configuration of an organization.
func (e *Endpoints) DeleteOrganizationSSO(orgID string) string {
	return organizationSSO(orgID)
}
