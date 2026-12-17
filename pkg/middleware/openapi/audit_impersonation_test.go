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
// that succeeds.  Audit runs inside the validator, the order identity itself
// uses.
func ssoDelete(t *testing.T) (http.Handler, *auditSink) {
	t.Helper()

	schema, err := helpers.NewSchema(identityapi.GetSwagger)
	require.NoError(t, err)

	sink := &auditSink{}

	options := &openapi.Options{}

	flags := pflag.NewFlagSet("audit", pflag.ContinueOnError)
	options.AddFlags(flags)

	require.NoError(t, flags.Parse(nil))

	r := chi.NewRouter()
	r.Use(routeresolver.New(schema).Middleware)
	r.Use(openapi.NewValidator(options, allowAllAuthorizer{}).Middleware)
	r.Use(audit.New("identity", "test", sink).Middleware)

	r.Delete("/api/v1/organizations/{organizationID}/sso", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	return r, sink
}

// An SSO write is the org-service system account acting for a person.  It
// authenticates with its certificate alone, and the record names the system
// account as the actor and the person as its principal.
func TestImpersonatedSSOWriteNamesThePersonAndTheSystemAccount(t *testing.T) {
	t.Parallel()

	handler, sink := ssoDelete(t)

	r := httptest.NewRequest(http.MethodDelete, ssoPath, nil)
	addCertificateHeader(t, r, true)
	addPrincipalHeader(t, r)
	r.Header.Set(principal.ImpersonateHeader, "true")

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)

	require.Equal(t, http.StatusOK, w.Code)

	records := sink.all()
	require.Len(t, records, 1)
	require.Equal(t, &audit.Actor{
		Subject:   serviceActor,
		Principal: &audit.Principal{Subject: userActor, Type: string(identityapi.User)},
	}, records[0].Actor)
}
