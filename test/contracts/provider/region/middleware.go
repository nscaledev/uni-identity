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
	openapimiddleware "github.com/unikorn-cloud/identity/pkg/middleware/openapi"
	"github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/pkg/principal"
	"github.com/unikorn-cloud/identity/pkg/rbac"
	"github.com/unikorn-cloud/identity/test/api"
)

// EnvirACLMiddleware replaces the mock ACL with production authentication and RBAC on the routes
// matched by isAuthenticatedRoute, when an Envir or ai-gateway state has issued a bearer. It validates
// the bearer and computes the caller's ACL from the groups, roles, projects and global role bindings
// the state seeded. Other consumers' states issue no bearer, so their requests keep the mock ACL.
func EnvirACLMiddleware(authorizer openapimiddleware.Authorizer) func(http.Handler) http.Handler {
	scheme := &openapi3.SecurityScheme{Type: "oauth2"}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !isAuthenticatedRoute(r) || envirBearer.get() == "" {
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

			// As in production, scope the ACL to the organization in the path. The ACL and list
			// routes have none, so the ID is empty.
			acl, err := authorizer.GetACL(ctx, extractOrganizationID(r.URL.Path))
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
// Expected pattern: /api/v1/organizations/{orgID}, with or without a nested path after it.
func extractOrganizationID(path string) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		if part == "organizations" && i+1 < len(parts) {
			return parts[i+1]
		}
	}

	return ""
}

// isAuthenticatedRoute reports whether r is a route that Envir's or ai-gateway's states test with
// production authentication and RBAC:
//   - Envir's /api/v1/acl
//   - ai-gateway's organization list, which looks up the caller's user from the token
//   - ai-gateway's read of a single organization, which the caller's RBAC must allow
func isAuthenticatedRoute(r *http.Request) bool {
	endpoints := api.NewEndpoints()

	return r.URL.Path == endpoints.GetGlobalACL() || r.URL.Path == endpoints.ListOrganizations() || isGetOrganization(r)
}

// isGetOrganization reports whether r is GET /api/v1/organizations/{id}.
func isGetOrganization(r *http.Request) bool {
	id, ok := strings.CutPrefix(r.URL.Path, api.NewEndpoints().ListOrganizations()+"/")

	return r.Method == http.MethodGet && ok && id != "" && !strings.Contains(id, "/")
}
