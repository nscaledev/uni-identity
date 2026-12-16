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
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	coreconfig "github.com/unikorn-cloud/core/pkg/testing/config"
	identityopenapi "github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/pkg/principal"
)

// The server decodes X-Principal with unpadded base64url and refuses any
// principal type but user or service, so the client must encode exactly that.
// The encoded JSON is 76 bytes, which standard base64 pads with "==", so a
// padded encoding shows as a trailing "=".
func TestNewImpersonatingAPIClientEncodesAUserPrincipal(t *testing.T) {
	t.Parallel()

	config := &TestConfig{
		BaseConfig: coreconfig.BaseConfig{AuthToken: "bearer-must-not-be-sent"},
		OrgID:      "org-1234",
	}

	client, err := NewImpersonatingAPIClient(config, tls.Certificate{}, "", "ci-user@nscale.test")
	require.NoError(t, err)

	require.Empty(t, client.config.AuthToken)
	require.Equal(t, "bearer-must-not-be-sent", config.AuthToken)
	require.NotNil(t, client.transport)
	require.False(t, strings.HasSuffix(client.impersonatedPrincipal, "="))

	data, err := base64.RawURLEncoding.DecodeString(client.impersonatedPrincipal)
	require.NoError(t, err)

	var decoded principal.Principal

	require.NoError(t, json.Unmarshal(data, &decoded))
	require.Equal(t, principal.Principal{OrganizationIDs: []string{"org-1234"}, Type: identityopenapi.User, Actor: "ci-user@nscale.test"}, decoded)
}
