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
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	coreconfig "github.com/unikorn-cloud/core/pkg/testing/config"
)

// The kind suite uses a client and a server made from the same document, so
// it passes wherever that document puts the entity tag. This test reads the
// If-Match header on the wire. An empty entity tag must leave the header
// out: an empty header value is a different request, so the check is on
// presence.
func TestAPIClientSendsTheEntityTagInIfMatch(t *testing.T) {
	t.Parallel()

	type request struct {
		method        string
		hasIfMatch    bool
		ifMatchValues []string
	}

	requests := make(chan request, 4)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values, ok := r.Header["If-Match"]

		requests <- request{method: r.Method, hasIfMatch: ok, ifMatchValues: values}

		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)

	orgID := "6f1d9c5e-0b8a-4a57-9a3c-2f1e7d4b8c90"
	config := &TestConfig{
		BaseConfig: coreconfig.BaseConfig{BaseURL: server.URL},
		OrgID:      orgID,
	}

	client, err := NewImpersonatingAPIClient(config, tls.Certificate{}, "", "ci-user@nscale.test")
	require.NoError(t, err)

	for _, tag := range []string{"\"tag\"", ""} {
		_, err = client.UpdateOrganizationSSOWithResponse(t.Context(), orgID, tag, NewOrganizationSSOPayload())
		require.NoError(t, err)

		_, err = client.DeleteOrganizationSSOWithResponse(t.Context(), orgID, tag)
		require.NoError(t, err)

		want := request{}
		if tag != "" {
			want = request{hasIfMatch: true, ifMatchValues: []string{tag}}
		}

		for _, method := range []string{http.MethodPut, http.MethodDelete} {
			want.method = method
			require.Equal(t, want, <-requests)
		}
	}
}
