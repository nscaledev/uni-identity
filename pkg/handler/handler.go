/*
Copyright 2022-2024 EscherCloud.
Copyright 2024-2025 the Unikorn Authors.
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

//nolint:revive
package handler

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/google/uuid"

	coreapi "github.com/unikorn-cloud/core/pkg/openapi"
	"github.com/unikorn-cloud/core/pkg/server/errors"
	"github.com/unikorn-cloud/core/pkg/server/util"
	"github.com/unikorn-cloud/identity/pkg/authz"
	"github.com/unikorn-cloud/identity/pkg/handler/groups"
	"github.com/unikorn-cloud/identity/pkg/handler/oauth2providers"
	"github.com/unikorn-cloud/identity/pkg/handler/organizations"
	"github.com/unikorn-cloud/identity/pkg/handler/projects"
	"github.com/unikorn-cloud/identity/pkg/handler/quotas"
	"github.com/unikorn-cloud/identity/pkg/handler/roles"
	"github.com/unikorn-cloud/identity/pkg/handler/serviceaccounts"
	"github.com/unikorn-cloud/identity/pkg/handler/sso"
	"github.com/unikorn-cloud/identity/pkg/handler/users"
	"github.com/unikorn-cloud/identity/pkg/ids"
	"github.com/unikorn-cloud/identity/pkg/jose"
	"github.com/unikorn-cloud/identity/pkg/middleware/authorization"
	"github.com/unikorn-cloud/identity/pkg/oauth2"
	oauth2errors "github.com/unikorn-cloud/identity/pkg/oauth2/errors"
	"github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/pkg/rbac"
	"github.com/unikorn-cloud/identity/pkg/userdb"

	"k8s.io/utils/ptr"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

type Handler struct {
	// client accesses Kubernetes directly.
	client client.Client

	// readCache serves the organization list and its includes, and the User
	// lookups of group saves and the organization user list (through userdb
	// and by name). Other handler reads use client, so a resource API reads
	// its own writes.
	readCache client.Reader

	// namespace is the namespace we are running in.
	namespace string

	// issuer allows creation and validation of JWT bearer tokens.
	issuer *jose.JWTIssuer

	// oauth2 is the oauth2 deletgating authenticator.
	oauth2 *oauth2.Authenticator

	// rbac gives access to low level rbac functionality.
	rbac *rbac.RBAC

	// userdb resolves the caller for the organization list and a group save's
	// members, from readCache.  The organization user list reads member Users
	// from readCache too.
	userdb *userdb.UserDatabase

	// options allows behaviour to be defined on the CLI.
	options *Options
}

func New(client client.Client, readCache client.Reader, namespace string, issuer *jose.JWTIssuer, oauth2 *oauth2.Authenticator, userdb *userdb.UserDatabase, rbac *rbac.RBAC, options *Options) (*Handler, error) {
	h := &Handler{
		client:    client,
		readCache: readCache,
		namespace: namespace,
		issuer:    issuer,
		oauth2:    oauth2,
		rbac:      rbac,
		userdb:    userdb,
		options:   options,
	}

	return h, nil
}

/*
func (h *Handler) setCacheable(w http.ResponseWriter) {
	w.Header().Add("Cache-Control", fmt.Sprintf("max-age=%d", h.options.CacheMaxAge/time.Second))
	w.Header().Add("Cache-Control", "private")
}
*/

// primary describes the operation a request is, as opposed to a check it has to
// pass first, so the audit middleware can tell which decision describes the
// request.  A create names no object, because the resource does not exist at
// the point it is authorized, unless its name is deterministic, as for
// OrganizationSSO.
func primary(endpoint string, operation authz.Operation, object uuid.UUID) authz.Target {
	return authz.Target{
		Endpoint:  endpoint,
		Operation: operation,
		Kind:      authz.Primary,
		ObjectID:  object,
	}
}

// subordinate describes a check a request had to pass, not the request itself.
// Subordinate is the zero kind, so this says nothing primary() does not, and
// exists because a reader comparing two call sites MUST be able to see which
// one is the operation.  A read reaching a helper that also serves a mutation
// is where a primary gets attached to a list by accident.
func subordinate(endpoint string, operation authz.Operation, object uuid.UUID) authz.Target {
	return authz.Target{
		Endpoint:  endpoint,
		Operation: operation,
		Kind:      authz.Subordinate,
		ObjectID:  object,
	}
}

func (h *Handler) setUncacheable(w http.ResponseWriter) {
	w.Header().Add("Cache-Control", "no-cache")
}

func (h *Handler) setUncacheableNoStore(w http.ResponseWriter) {
	w.Header().Add("Cache-Control", "no-store")
}

func (h *Handler) GetWellKnownOpenidConfiguration(w http.ResponseWriter, r *http.Request) {
	result := &openapi.OpenidConfiguration{
		Issuer:                h.options.Issuer.URL,
		AuthorizationEndpoint: fmt.Sprintf("%s/oauth2/v2/authorization", h.options.Issuer.URL),
		TokenEndpoint:         fmt.Sprintf("%s/oauth2/v2/token", h.options.Issuer.URL),
		UserinfoEndpoint:      fmt.Sprintf("%s/oauth2/v2/userinfo", h.options.Issuer.URL),
		JwksUri:               fmt.Sprintf("%s/oauth2/v2/jwks", h.options.Issuer.URL),
		ScopesSupported: []openapi.Scope{
			openapi.ScopeEmail,
			openapi.ScopeOpenid,
			openapi.ScopeProfile,
		},
		ClaimsSupported: []openapi.Claim{
			openapi.ClaimAud,
			openapi.ClaimEmail,
			openapi.ClaimEmailVerified,
			openapi.ClaimExp,
			openapi.ClaimFamilyName,
			openapi.ClaimGivenName,
			openapi.ClaimIat,
			openapi.ClaimIss,
			openapi.ClaimLocale,
			openapi.ClaimName,
			openapi.ClaimPicture,
			openapi.ClaimSub,
		},
		ResponseTypesSupported: []openapi.ResponseType{
			openapi.ResponseTypeCode,
			openapi.ResponseTypeIdToken,
		},
		ResponseModesSupported: []openapi.ResponseMode{
			openapi.Query,
		},
		TokenEndpointAuthMethodsSupported: []openapi.AuthMethod{
			openapi.ClientSecretBasic,
			openapi.ClientSecretPost,
			openapi.TlsClientAuth,
		},
		GrantTypesSupported: []openapi.GrantType{
			openapi.AuthorizationCode,
			openapi.ClientCredentials,
			openapi.RefreshToken,
			openapi.UrnIetfParamsOauthGrantTypeTokenExchange,
		},
		IdTokenSigningAlgValuesSupported: []openapi.SigningAlgorithm{
			openapi.ES512,
		},
		CodeChallengeMethodsSupported: []openapi.CodeChallengeMethod{
			openapi.Plain,
			openapi.S256,
		},
	}

	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) GetWellKnownOpenidProtectedResource(w http.ResponseWriter, r *http.Request) {
	result := &coreapi.OpenidProtectedResource{
		Resource: "https://" + r.Host,
		AuthorizationServers: coreapi.AuthorizationServerList{
			"https://" + r.Host,
		},
		ScopesSupported: coreapi.ScopeList{
			"openapi",
			"email",
			"profile",
		},
		BearerMethodsSupported: coreapi.BearerMethodList{
			coreapi.Header,
		},
	}

	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) GetOauth2V2Authorization(w http.ResponseWriter, r *http.Request) {
	h.oauth2.Authorization(w, r)
}

func (h *Handler) PostOauth2V2Authorization(w http.ResponseWriter, r *http.Request) {
	h.oauth2.Authorization(w, r)
}

func (h *Handler) PostOauth2V2Login(w http.ResponseWriter, r *http.Request) {
	h.oauth2.Login(w, r)
}

func (h *Handler) PostOauth2V2Token(w http.ResponseWriter, r *http.Request) {
	result, err := h.oauth2.Token(w, r)
	if err != nil {
		oauth2errors.HandleError(w, r, err)
		return
	}

	// See OIDC 1.0 Section 3.1.3.3.
	h.setUncacheableNoStore(w)
	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) GetOauth2V2Userinfo(w http.ResponseWriter, r *http.Request) {
	header := r.Header.Get("Authorization")
	if header == "" {
		errors.HandleError(w, r, errors.AccessDenied(r, "authorization header not set"))
		return
	}

	parts := strings.Split(header, " ")

	if len(parts) != 2 {
		errors.HandleError(w, r, errors.OAuth2InvalidRequest("authorization header malformed"))
		return
	}

	if !strings.EqualFold(parts[0], "bearer") {
		errors.HandleError(w, r, errors.OAuth2InvalidRequest("authorization scheme not allowed"))
		return
	}

	res, err := h.oauth2.GetUserinfoFromBearer(r.Context(), r, parts[1])
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusOK, res.Userinfo)
}

func (h *Handler) PostOauth2V2Userinfo(w http.ResponseWriter, r *http.Request) {
	if header := r.Header.Get("Authorization"); header != "" {
		parts := strings.Split(header, " ")

		if len(parts) != 2 {
			errors.HandleError(w, r, errors.AccessDenied(r, "authorization header malformed"))
			return
		}

		if !strings.EqualFold(parts[0], "bearer") {
			errors.HandleError(w, r, errors.AccessDenied(r, "authorization scheme not allowed"))
			return
		}

		res, err := h.oauth2.GetUserinfoFromBearer(r.Context(), r, parts[1])
		if err != nil {
			errors.HandleError(w, r, err)
			return
		}

		h.setUncacheable(w)
		util.WriteJSONResponse(w, r, http.StatusOK, res.Userinfo)

		return
	}

	if err := r.ParseForm(); err != nil {
		errors.HandleError(w, r, errors.AccessDenied(r, "unable to parse form data").WithError(err))
		return
	}

	res, err := h.oauth2.GetUserinfoFromBearer(r.Context(), r, r.Form.Get("access_token"))
	if err != nil {
		errors.HandleError(w, r, errors.AccessDenied(r, "access token is invalid").WithError(err))
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusOK, res.Userinfo)
}

func (h *Handler) GetOauth2V2Jwks(w http.ResponseWriter, r *http.Request) {
	result, _, err := h.issuer.GetJSONWebKeySet(r.Context())
	if err != nil {
		errors.HandleError(w, r, fmt.Errorf("%w: unable to generate json web key set", err))
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) GetOidcCallback(w http.ResponseWriter, r *http.Request) {
	h.oauth2.Callback(w, r)
}

func (h *Handler) GetApiV1Oauth2providers(w http.ResponseWriter, r *http.Request) {
	result, err := oauth2providers.New(h.client, h.namespace).ListGlobal(r.Context())
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) GetApiV1Acl(w http.ResponseWriter, r *http.Request) {
	// The middleware will populate this from the URL, and thus not have access to any
	// scoping information, so just return anything at the global scope.
	// TODO: we may want to consider just returning everything across all organizations.
	result := rbac.FromContext(r.Context())

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) GetApiV1OrganizationsOrganizationIDAcl(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter) {
	result := rbac.FromContext(r.Context())

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) GetApiV1OrganizationsOrganizationIDRoles(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter) {
	if err := rbac.AllowOrganizationScopeID(r.Context(), "identity:roles", openapi.Read, organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := roles.New(h.client, h.namespace).List(r.Context(), organizationID)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) GetApiV1OrganizationsOrganizationIDOauth2providers(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter) {
	if err := rbac.AllowOrganizationScopeID(r.Context(), "identity:oauth2providers", openapi.Read, organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := oauth2providers.New(h.client, h.namespace).List(r.Context(), organizationID)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) PostApiV1OrganizationsOrganizationIDOauth2providers(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter) {
	if err := rbac.AllowOrganizationScopeOn(r.Context(), primary("identity:oauth2providers", authz.Create, uuid.Nil), organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	request := &openapi.Oauth2ProviderWrite{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := oauth2providers.New(h.client, h.namespace).Create(r.Context(), organizationID, request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusCreated, result)
}

func (h *Handler) PutApiV1OrganizationsOrganizationIDOauth2providersProviderID(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter, providerID openapi.Oauth2ProvderIDParameter) {
	if err := rbac.AllowOrganizationScopeOn(r.Context(), primary("identity:oauth2providers", authz.Update, uuid.UUID(providerID)), organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	request := &openapi.Oauth2ProviderWrite{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	if err := oauth2providers.New(h.client, h.namespace).Update(r.Context(), organizationID, providerID.String(), request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) DeleteApiV1OrganizationsOrganizationIDOauth2providersProviderID(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter, providerID openapi.Oauth2ProvderIDParameter) {
	if err := rbac.AllowOrganizationScopeOn(r.Context(), primary("identity:oauth2providers", authz.Delete, uuid.UUID(providerID)), organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	if err := oauth2providers.New(h.client, h.namespace).Delete(r.Context(), organizationID, providerID.String()); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) GetApiV1Organizations(w http.ResponseWriter, r *http.Request, params openapi.GetApiV1OrganizationsParams) {
	result, err := organizations.New(h.client, h.namespace).List(r.Context(), h.readCache, h.userdb, params.Email)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	if err := h.includeOrganizationExtras(r.Context(), result, ptr.Deref(params.Include, nil)); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) PostApiV1Organizations(w http.ResponseWriter, r *http.Request) {
	if err := rbac.AllowGlobalScopeOn(r.Context(), primary("identity:organizations", authz.Create, uuid.Nil)); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	request := &openapi.OrganizationWrite{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := organizations.New(h.client, h.namespace).Create(r.Context(), request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusAccepted, result)
}

func (h *Handler) GetApiV1OrganizationsOrganizationID(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter) {
	if err := rbac.AllowOrganizationScopeID(r.Context(), "identity:organizations", openapi.Read, organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := organizations.New(h.client, h.namespace).Get(r.Context(), organizationID)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) PutApiV1OrganizationsOrganizationID(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter) {
	if err := rbac.AllowOrganizationScopeOn(r.Context(), primary("identity:organizations", authz.Update, uuid.UUID(organizationID)), organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	request := &openapi.OrganizationWrite{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	if err := organizations.New(h.client, h.namespace).Update(r.Context(), organizationID, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) DeleteApiV1OrganizationsOrganizationID(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter) {
	if err := rbac.AllowGlobalScopeOn(r.Context(), primary("identity:organizations", authz.Delete, uuid.UUID(organizationID))); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	if err := organizations.New(h.client, h.namespace).Delete(r.Context(), organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	w.WriteHeader(http.StatusAccepted)
}

func (h *Handler) GetApiV1OrganizationsOrganizationIDGroups(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter) {
	if err := rbac.AllowOrganizationScopeID(r.Context(), "identity:groups", openapi.Read, organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := groups.New(h.client, h.namespace, h.options.Issuer, h.userdb).List(r.Context(), organizationID)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) PostApiV1OrganizationsOrganizationIDGroups(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter) {
	if err := rbac.AllowOrganizationScopeOn(r.Context(), primary("identity:groups", authz.Create, uuid.Nil), organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	request := &openapi.GroupWrite{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := groups.New(h.client, h.namespace, h.options.Issuer, h.userdb).Create(r.Context(), organizationID, request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusCreated, result)
}

func (h *Handler) GetApiV1OrganizationsOrganizationIDGroupsGroupid(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter, groupID openapi.GroupidParameter) {
	if err := rbac.AllowOrganizationScopeID(r.Context(), "identity:groups", openapi.Read, organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := groups.New(h.client, h.namespace, h.options.Issuer, h.userdb).Get(r.Context(), organizationID, groupID.String())
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) DeleteApiV1OrganizationsOrganizationIDGroupsGroupid(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter, groupID openapi.GroupidParameter) {
	if err := rbac.AllowOrganizationScopeOn(r.Context(), primary("identity:groups", authz.Delete, uuid.UUID(groupID)), organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	if err := groups.New(h.client, h.namespace, h.options.Issuer, h.userdb).Delete(r.Context(), organizationID, groupID.String()); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) PutApiV1OrganizationsOrganizationIDGroupsGroupid(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter, groupID openapi.GroupidParameter) {
	if err := rbac.AllowOrganizationScopeOn(r.Context(), primary("identity:groups", authz.Update, uuid.UUID(groupID)), organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	request := &openapi.GroupWrite{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	if err := groups.New(h.client, h.namespace, h.options.Issuer, h.userdb).Update(r.Context(), organizationID, groupID.String(), request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	w.WriteHeader(http.StatusOK)
}

// projectVisible reports whether the caller can read the project with the
// given ID in the organization. An ID that does not parse is not visible.
// The project list and the organization list count both use this rule.
func projectVisible(ctx context.Context, organizationID ids.OrganizationID, id string) bool {
	projectID, err := ids.ParseProjectID(id)
	if err != nil {
		return false
	}

	return rbac.PermitsProjectScopeID(ctx, "identity:projects", openapi.Read, organizationID, projectID)
}

func (h *Handler) GetApiV1OrganizationsOrganizationIDProjects(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter) {
	result, err := projects.New(h.client, h.namespace).List(r.Context(), organizationID)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	ctx := r.Context()

	// Apply RBAC after listing as a filter.
	result = slices.DeleteFunc(result, func(resource openapi.ProjectRead) bool {
		return !projectVisible(ctx, organizationID, resource.Metadata.Id)
	})

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) PostApiV1OrganizationsOrganizationIDProjects(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter) {
	if err := rbac.AllowOrganizationScopeOn(r.Context(), primary("identity:projects", authz.Create, uuid.Nil), organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	request := &openapi.ProjectWrite{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := projects.New(h.client, h.namespace).Create(r.Context(), organizationID, request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusAccepted, result)
}

func (h *Handler) GetApiV1OrganizationsOrganizationIDProjectsProjectID(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter, projectID openapi.ProjectIDParameter) {
	if err := rbac.AllowProjectScopeID(r.Context(), "identity:projects", openapi.Read, organizationID, projectID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := projects.New(h.client, h.namespace).Get(r.Context(), organizationID, projectID.String())
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) PutApiV1OrganizationsOrganizationIDProjectsProjectID(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter, projectID openapi.ProjectIDParameter) {
	if err := rbac.AllowProjectScopeOn(r.Context(), primary("identity:projects", authz.Update, uuid.UUID(projectID)), organizationID, projectID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	request := &openapi.ProjectWrite{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	if err := projects.New(h.client, h.namespace).Update(r.Context(), organizationID, projectID, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) DeleteApiV1OrganizationsOrganizationIDProjectsProjectID(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter, projectID openapi.ProjectIDParameter) {
	if err := rbac.AllowProjectScopeOn(r.Context(), primary("identity:projects", authz.Delete, uuid.UUID(projectID)), organizationID, projectID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	if err := projects.New(h.client, h.namespace).Delete(r.Context(), organizationID, projectID.String()); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	w.WriteHeader(http.StatusAccepted)
}

func (h *Handler) PutApiV1OrganizationsOrganizationIDProjectsProjectIDReferencesReference(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter, projectID openapi.ProjectIDParameter, reference openapi.ReferenceParameter) {
	if err := rbac.AllowProjectScopeOn(r.Context(), primary("identity:projects/references", authz.Create, uuid.UUID(projectID)), organizationID, projectID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	if err := projects.New(h.client, h.namespace).ReferenceCreate(r.Context(), organizationID, projectID.String(), reference); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	w.WriteHeader(http.StatusCreated)
}

func (h *Handler) DeleteApiV1OrganizationsOrganizationIDProjectsProjectIDReferencesReference(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter, projectID openapi.ProjectIDParameter, reference openapi.ReferenceParameter) {
	if err := rbac.AllowProjectScopeOn(r.Context(), primary("identity:projects/references", authz.Delete, uuid.UUID(projectID)), organizationID, projectID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	if err := projects.New(h.client, h.namespace).ReferenceDelete(r.Context(), organizationID, projectID.String(), reference); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) serviceAccountsClient() *serviceaccounts.Client {
	return serviceaccounts.New(h.client, h.namespace, h.options.Issuer, h.oauth2, &h.options.ServiceAccounts)
}

// allowServiceAccountOrSelfAccess allows either access to a service account via the usual RBAC
// interfaces, or allows the service account to access itself.  This allows for fully transparent
// rotation without any end user interaction, think Let's Encrypt's automatic certificate issuing.
func allowServiceAccountOrSelfAccess(ctx context.Context, target authz.Target, organizationID ids.OrganizationID, serviceAccountID string) error {
	info, err := authorization.FromContext(ctx)
	if err != nil {
		return fmt.Errorf("%w: unable to get authorization info", err)
	}

	// A service account acting on itself short circuits RBAC, so the decision
	// has to be recorded here or the operation leaves no trace at all.  A
	// credential rotating itself is exactly the event worth keeping.
	if info.ServiceAccount && (serviceAccountID == "" || info.Userinfo.Sub == serviceAccountID) {
		authz.Record(ctx, authz.Decision{
			Target:  target,
			Scope:   authz.Scope{OrganizationID: organizationID},
			Allowed: true,
		})

		return nil
	}

	return rbac.AllowOrganizationScopeOn(ctx, target, organizationID)
}

// filterServiceAccounts is used when reading service accounts to only return the service account
// for a service accounts access token.
func filterServiceAccounts(ctx context.Context, organizationID ids.OrganizationID, serviceAccounts *openapi.ServiceAccounts) error {
	// If the actor has full access don't modify.
	if rbac.PermitsOrganizationScopeID(ctx, "identity:serviceaccounts", openapi.Read, organizationID) {
		return nil
	}

	// Otherwise it's a service account without full read privileges, so we allow it
	// to read itself in order to acquire its ID via introspection for rotation.
	info, err := authorization.FromContext(ctx)
	if err != nil {
		return fmt.Errorf("%w: unable to get authorization info", err)
	}

	if !info.ServiceAccount {
		return nil
	}

	*serviceAccounts = slices.DeleteFunc(*serviceAccounts, func(serviceAccount openapi.ServiceAccountRead) bool {
		return serviceAccount.Metadata.Id != info.Userinfo.Sub
	})

	return nil
}

func (h *Handler) GetApiV1OrganizationsOrganizationIDServiceaccounts(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter) {
	// NOTE: this allows regular RBAC based access or a service account to self discover its ID.
	if err := allowServiceAccountOrSelfAccess(r.Context(), subordinate("identity:serviceaccounts", authz.Read, uuid.Nil), organizationID, ""); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.serviceAccountsClient().List(r.Context(), organizationID)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	if err := filterServiceAccounts(r.Context(), organizationID, &result); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) PostApiV1OrganizationsOrganizationIDServiceaccounts(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter) {
	if err := rbac.AllowOrganizationScopeOn(r.Context(), primary("identity:serviceaccounts", authz.Create, uuid.Nil), organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	request := &openapi.ServiceAccountWrite{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.serviceAccountsClient().Create(r.Context(), organizationID, request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusCreated, result)
}

func (h *Handler) PutApiV1OrganizationsOrganizationIDServiceaccountsServiceAccountID(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter, serviceAccountID openapi.ServiceAccountIDParameter) {
	if err := rbac.AllowOrganizationScopeOn(r.Context(), primary("identity:serviceaccounts", authz.Update, uuid.UUID(serviceAccountID)), organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	request := &openapi.ServiceAccountWrite{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.serviceAccountsClient().Update(r.Context(), organizationID, serviceAccountID.String(), request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) DeleteApiV1OrganizationsOrganizationIDServiceaccountsServiceAccountID(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter, serviceAccountID openapi.ServiceAccountIDParameter) {
	if err := rbac.AllowOrganizationScopeOn(r.Context(), primary("identity:serviceaccounts", authz.Delete, uuid.UUID(serviceAccountID)), organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	if err := h.serviceAccountsClient().Delete(r.Context(), organizationID, serviceAccountID.String()); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) PostApiV1OrganizationsOrganizationIDServiceaccountsServiceAccountIDRotate(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter, serviceAccountID openapi.ServiceAccountIDParameter) {
	// NOTE: this allows regular RBAC based access or a service account to self rotate.
	if err := allowServiceAccountOrSelfAccess(r.Context(),
		primary("identity:serviceaccounts", authz.Action(openapi.Update, "rotate"), uuid.UUID(serviceAccountID)),
		organizationID, serviceAccountID.String()); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.serviceAccountsClient().Rotate(r.Context(), organizationID, serviceAccountID.String())
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) usersClient() *users.Client {
	return users.New(h.client, h.readCache, h.namespace, h.options.Issuer)
}

func (h *Handler) GetApiV1OrganizationsOrganizationIDUsers(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter) {
	if err := rbac.AllowOrganizationScopeID(r.Context(), "identity:users", openapi.Read, organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.usersClient().List(r.Context(), organizationID)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) PostApiV1OrganizationsOrganizationIDUsers(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter) {
	if err := rbac.AllowOrganizationScopeOn(r.Context(), primary("identity:users", authz.Create, uuid.Nil), organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	request := &openapi.UserWrite{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.usersClient().Create(r.Context(), organizationID, request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	// A user's name is its subject.  metadata.name is required by the schema,
	// so a user carries a sentinel there, and the subject is not known until
	// the resource has been written.
	authz.Name(r.Context(), result.Spec.Subject)

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusCreated, result)
}

func (h *Handler) DeleteApiV1OrganizationsOrganizationIDUsersUserID(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter, userID openapi.UserIDParameter) {
	if err := rbac.AllowOrganizationScopeOn(r.Context(), primary("identity:users", authz.Delete, uuid.UUID(userID)), organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	if err := h.usersClient().Delete(r.Context(), organizationID, userID.String()); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) PutApiV1OrganizationsOrganizationIDUsersUserID(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter, userID openapi.UserIDParameter) {
	if err := rbac.AllowOrganizationScopeOn(r.Context(), primary("identity:users", authz.Update, uuid.UUID(userID)), organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	request := &openapi.UserWrite{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.usersClient().Update(r.Context(), organizationID, userID.String(), request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	authz.Name(r.Context(), result.Spec.Subject)

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) quotasClient() *quotas.Client {
	return quotas.New(h.client, h.namespace)
}

func (h *Handler) GetApiV1OrganizationsOrganizationIDQuotas(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter) {
	if err := rbac.AllowOrganizationScopeID(r.Context(), "identity:quotas", openapi.Read, organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.quotasClient().Get(r.Context(), organizationID)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) PutApiV1OrganizationsOrganizationIDQuotas(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter) {
	if err := rbac.AllowOrganizationScopeOn(r.Context(), primary("identity:quotas", authz.Update, uuid.UUID(organizationID)), organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	request := &openapi.QuotasWrite{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.quotasClient().Update(r.Context(), organizationID, request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) ssoClient() *sso.Client {
	return sso.New(h.client, h.namespace)
}

// The SSO scope is its own endpoint: scope matching is exact, so an
// identity:organizations grant never reaches it.
const ssoEndpoint = "identity:organizations/sso"

// writeSSO reads the request body, runs the write and replies with its result.
// The caller has already passed the scope check and the caller guard.
func (h *Handler) writeSSO(w http.ResponseWriter, r *http.Request, organizationID ids.OrganizationID, status int, write func(context.Context, ids.OrganizationID, *openapi.OrganizationSSOWrite) (*openapi.OrganizationSSORead, error)) {
	request := &openapi.OrganizationSSOWrite{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := write(r.Context(), organizationID, request)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, status, result)
}

func (h *Handler) GetApiV1OrganizationsOrganizationIDSso(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter) {
	if err := rbac.AllowOrganizationScopeID(r.Context(), ssoEndpoint, openapi.Read, organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	if err := sso.AllowCaller(r.Context(), false); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	result, err := h.ssoClient().Get(r.Context(), organizationID)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, http.StatusOK, result)
}

func (h *Handler) PostApiV1OrganizationsOrganizationIDSso(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter) {
	// The record's name derives from the organization, so even the create
	// decision names the object, and every audit record of one organization's
	// SSO configuration carries one resource ID.
	if err := rbac.AllowOrganizationScopeOn(r.Context(), primary(ssoEndpoint, authz.Create, sso.ID(organizationID)), organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	if err := sso.AllowCaller(r.Context(), true); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.writeSSO(w, r, organizationID, http.StatusCreated, h.ssoClient().Create)
}

func (h *Handler) PutApiV1OrganizationsOrganizationIDSso(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter) {
	if err := rbac.AllowOrganizationScopeOn(r.Context(), primary(ssoEndpoint, authz.Update, sso.ID(organizationID)), organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	if err := sso.AllowCaller(r.Context(), true); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.writeSSO(w, r, organizationID, http.StatusOK, h.ssoClient().Update)
}

func (h *Handler) DeleteApiV1OrganizationsOrganizationIDSso(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter) {
	if err := rbac.AllowOrganizationScopeOn(r.Context(), primary(ssoEndpoint, authz.Delete, sso.ID(organizationID)), organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	if err := sso.AllowCaller(r.Context(), true); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	if err := h.ssoClient().Delete(r.Context(), organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	h.setUncacheable(w)
	w.WriteHeader(http.StatusOK)
}

// PostApiV1OrganizationsOrganizationIDSsoJoin adds a person who logs in through
// the SSO connection of the organization for the first time.  The decision
// names the SSO record, so the audit record does not take the ID of the
// OrganizationUser from the response body, and it gets the folded subject as
// its name after the subject check.
func (h *Handler) PostApiV1OrganizationsOrganizationIDSsoJoin(w http.ResponseWriter, r *http.Request, organizationID openapi.OrganizationIDParameter) {
	if err := rbac.AllowOrganizationScopeOn(r.Context(), primary(ssoEndpoint, authz.Action(openapi.Create, "join"), sso.ID(organizationID)), organizationID); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	if err := sso.AllowJoinCaller(r.Context()); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	request := &openapi.OrganizationSSOJoin{}

	if err := util.ReadJSONBody(r, request); err != nil {
		errors.HandleError(w, r, err)
		return
	}

	subject, err := users.CheckSubject(request.Subject)
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	authz.Name(r.Context(), subject)

	result, created, err := h.ssoClient().Join(r.Context(), organizationID, subject, h.usersClient())
	if err != nil {
		errors.HandleError(w, r, err)
		return
	}

	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}

	h.setUncacheable(w)
	util.WriteJSONResponse(w, r, status, result)
}
