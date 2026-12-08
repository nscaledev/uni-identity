//go:build integration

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

package region_test

import (
	"net/http"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"

	"github.com/unikorn-cloud/core/pkg/server/errors"
	"github.com/unikorn-cloud/identity/pkg/middleware/authorization"
	"github.com/unikorn-cloud/identity/pkg/middleware/openapi/local"
	"github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/pkg/principal"
	"github.com/unikorn-cloud/identity/pkg/rbac"
	"github.com/unikorn-cloud/identity/test/api"
)

// EnvirACLMiddleware serves /api/v1/acl for Envir's states, and the organization list and a single
// organization for ai-gateway's,
// with production authentication and RBAC in place of the mock ACL: the bearer the state issued is
// validated and the caller's ACL computed from the groups, roles and projects it seeded. Other consumers' states set no Envir bearer, so
// their requests keep the mock ACL.
func EnvirACLMiddleware(authorizer *local.Authorizer) func(http.Handler) http.Handler {
	scheme := &openapi3.SecurityScheme{Type: "oauth2"}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			endpoints := api.NewEndpoints()
			// ai-gateway's organization list resolves the caller's user from the authenticated token,
			// and its single-organization read is allowed by the caller's RBAC, so both run through
			// production authentication like the ACL.
			authenticated := r.URL.Path == endpoints.GetGlobalACL() || r.URL.Path == endpoints.ListOrganizations() ||
				isGetOrganization(r)

			if !authenticated || envirBearer.get() == "" {
				next.ServeHTTP(w, r)
				return
			}

			info, err := authorizer.Authorize(&openapi3filter.AuthenticationInput{
				SecurityScheme:         scheme,
				RequestValidationInput: &openapi3filter.RequestValidationInput{Request: r},
			})
			if err != nil {
				errors.HandleError(w, r, err)
				return
			}

			ctx := authorization.NewContext(r.Context(), info)

			acl, err := authorizer.GetACL(ctx, "")
			if err != nil {
				errors.HandleError(w, r, err)
				return
			}

			next.ServeHTTP(w, r.WithContext(rbac.NewContext(ctx, acl)))
		})
	}
}

// MockACLMiddleware injects a mock ACL into the request context for contract testing.
// This allows the handler to bypass RBAC checks without requiring real authentication.
// For contract testing with parameterized states, organization IDs come from the consumer contract,
// so we create a permissive ACL that extracts the organization ID from the request path.
func MockACLMiddleware(_ []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Create endpoints that grant full access to all identity resources
			endpoints := openapi.AclEndpoints{
				{Name: "identity:organizations", Operations: openapi.AclOperations{openapi.Create, openapi.Read, openapi.Update, openapi.Delete}},
				{Name: "identity:projects", Operations: openapi.AclOperations{openapi.Create, openapi.Read, openapi.Update, openapi.Delete}},
				{Name: "identity:allocations", Operations: openapi.AclOperations{openapi.Create, openapi.Read, openapi.Update, openapi.Delete}},
				{Name: "identity:users", Operations: openapi.AclOperations{openapi.Create, openapi.Read, openapi.Update, openapi.Delete}},
				{Name: "identity:groups", Operations: openapi.AclOperations{openapi.Create, openapi.Read, openapi.Update, openapi.Delete}},
				{Name: "identity:roles", Operations: openapi.AclOperations{openapi.Create, openapi.Read, openapi.Update, openapi.Delete}},
				{Name: "identity:serviceaccounts", Operations: openapi.AclOperations{openapi.Create, openapi.Read, openapi.Update, openapi.Delete}},
			}

			// Extract organization ID from request path
			// Pattern: /api/v1/organizations/{orgID}/...
			orgID := extractOrganizationID(r.URL.Path)
			if orgID == "" {
				// Fallback to a default org if extraction fails
				orgID = "test-org"
			}

			// Create a single organization with the extracted/default ID
			organizations := openapi.AclOrganizationList{
				{
					Id:        orgID,
					Endpoints: &endpoints,
				},
			}

			mockACL := &openapi.Acl{
				Organizations: &organizations,
			}

			// Inject the mock ACL into the request context
			ctx := rbac.NewContext(r.Context(), mockACL)

			// Inject mock authorization info (required for SetIdentityMetadata)
			authInfo := &authorization.Info{
				Userinfo: &openapi.Userinfo{
					Sub: "test-user", // Mock user subject
				},
			}
			ctx = authorization.NewContext(ctx, authInfo)

			// Inject mock principal info (required for SetIdentityMetadata)
			principalInfo := &principal.Principal{
				Type:           openapi.User,
				Actor:          "test-user",
				OrganizationID: orgID,
			}
			ctx = principal.NewContext(ctx, principalInfo)

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// extractOrganizationID extracts the organization ID from the request path.
// Expected pattern: /api/v1/organizations/{orgID}/...
func extractOrganizationID(path string) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		if part == "organizations" && i+1 < len(parts) {
			return parts[i+1]
		}
	}

	return ""
}

// isGetOrganization reports whether r reads one organization: GET /api/v1/organizations/{id}.
func isGetOrganization(r *http.Request) bool {
	id, ok := strings.CutPrefix(r.URL.Path, api.NewEndpoints().ListOrganizations()+"/")

	return r.Method == http.MethodGet && ok && id != "" && !strings.Contains(id, "/")
}
