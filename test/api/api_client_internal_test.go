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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

// Three "?" bytes are 0x3F3F3F, which base64 splits into the sextets 15, 51,
// 60 and 63.  Sextet 63 is "_" in the URL alphabet and "/" in the standard
// one.  Six consecutive "?" bytes always contain one aligned group of three,
// whatever the offset of the actor in the JSON, so the header must hold "_".
func TestNewImpersonatingAPIClientEncodesWithTheURLAlphabet(t *testing.T) {
	t.Parallel()

	config := &TestConfig{OrgID: "org-1234"}
	actor := "??????@nscale.test"

	client, err := NewImpersonatingAPIClient(config, tls.Certificate{}, "", actor)
	require.NoError(t, err)

	require.Contains(t, client.impersonatedPrincipal, "_")
	require.NotContains(t, client.impersonatedPrincipal, "/")
	require.NotContains(t, client.impersonatedPrincipal, "+")

	data, err := base64.RawURLEncoding.DecodeString(client.impersonatedPrincipal)
	require.NoError(t, err)

	var decoded principal.Principal

	require.NoError(t, json.Unmarshal(data, &decoded))
	require.Equal(t, principal.Principal{OrganizationIDs: []string{"org-1234"}, Type: identityopenapi.User, Actor: actor}, decoded)
}

func writeCACertificate(t *testing.T) (string, *x509.Certificate) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	path := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))

	return path, certificate
}

func TestNewImpersonatingAPIClientTrustsTheCAFile(t *testing.T) {
	t.Parallel()

	path, certificate := writeCACertificate(t)

	client, err := NewImpersonatingAPIClient(&TestConfig{OrgID: "org-1234"}, tls.Certificate{}, path, "ci-user@nscale.test")
	require.NoError(t, err)

	transport, ok := client.transport.(*http.Transport)
	require.True(t, ok)

	expected := x509.NewCertPool()
	expected.AddCert(certificate)

	require.NotNil(t, transport.TLSClientConfig.RootCAs)
	require.True(t, transport.TLSClientConfig.RootCAs.Equal(expected))
}

func TestNewImpersonatingAPIClientRejectsACAFileWithoutACertificate(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(path, []byte("not a certificate"), 0o600))

	client, err := NewImpersonatingAPIClient(&TestConfig{OrgID: "org-1234"}, tls.Certificate{}, path, "ci-user@nscale.test")
	require.ErrorIs(t, err, ErrNoCACertificate)
	require.Nil(t, client)
}
