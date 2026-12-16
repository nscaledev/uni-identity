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

package openapi_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/require"

	"github.com/unikorn-cloud/core/pkg/openapi/helpers"
	"github.com/unikorn-cloud/core/pkg/server/middleware/routeresolver"
	"github.com/unikorn-cloud/identity/pkg/middleware/audit"
	"github.com/unikorn-cloud/identity/pkg/middleware/openapi"
	identityapi "github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/pkg/principal"
)

const ssoPath = "/api/v1/organizations/" + membershipOrganizationID + "/sso"

// ssoDelete serves the real identity schema with a stand-in SSO delete handler
// that succeeds.  With outermost, audit runs outside the validator; otherwise
// it runs inside, the order identity itself uses.
func ssoDelete(t *testing.T, authorizer openapi.Authorizer, outermost bool) (http.Handler, *auditSink) {
	t.Helper()

	schema, err := helpers.NewSchema(identityapi.GetSwagger)
	require.NoError(t, err)

	sink := &auditSink{}

	options := &openapi.Options{}

	flags := pflag.NewFlagSet("audit", pflag.ContinueOnError)
	options.AddFlags(flags)

	require.NoError(t, flags.Parse(nil))

	auditor := audit.New("identity", "test", sink).Middleware
	validator := openapi.NewValidator(options, authorizer).Middleware

	r := chi.NewRouter()
	r.Use(routeresolver.New(schema).Middleware)

	if outermost {
		r.Use(auditor, validator)
	} else {
		r.Use(validator, auditor)
	}

	r.Delete("/api/v1/organizations/{organizationID}/sso", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	return r, sink
}

// An SSO write is the org-service system account acting for a person.  In
// both middleware orders, the record names the system account as the actor and
// the person as its principal.  The same call without impersonation keeps the
// actor it always had, and so does a token caller that sends X-Impersonate over
// mTLS, as RBAC honours it from a system account only.
func TestImpersonatedSSOWriteNamesThePersonAndTheSystemAccount(t *testing.T) {
	t.Parallel()

	impersonated := &audit.Actor{
		Subject:   serviceActor,
		Principal: &audit.Principal{Subject: userActor, Type: string(identityapi.User)},
	}

	for _, test := range []struct {
		name        string
		authorizer  openapi.Authorizer
		outermost   bool
		bearer      bool
		impersonate bool
		refused     bool
		actor       *audit.Actor
	}{
		{"inside the validator", allowAllAuthorizer{}, false, false, true, false, impersonated},
		{"outermost, acl lookup refused", refusingACLAuthorizer{}, true, false, true, true, impersonated},
		{"inside the validator, not impersonated", allowAllAuthorizer{}, false, false, false, false, &audit.Actor{Subject: serviceActor}},
		{"outermost, token caller over mtls", allowAllAuthorizer{}, true, true, true, false, &audit.Actor{Subject: userActor}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			handler, sink := ssoDelete(t, test.authorizer, test.outermost)

			r := httptest.NewRequest(http.MethodDelete, ssoPath, nil)
			addCertificateHeader(t, r, true)
			addPrincipalHeader(t, r)

			if test.bearer {
				addAuthorizationHeader(t, r)
			}

			if test.impersonate {
				r.Header.Set(principal.ImpersonateHeader, "true")
			}

			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)

			if test.refused {
				require.GreaterOrEqual(t, w.Code, http.StatusBadRequest)
			} else {
				require.Equal(t, http.StatusOK, w.Code)
			}

			records := sink.all()
			require.Len(t, records, 1)
			require.Equal(t, test.actor, records[0].Actor)
			require.Equal(t, w.Code, records[0].Result.Status)
		})
	}
}
