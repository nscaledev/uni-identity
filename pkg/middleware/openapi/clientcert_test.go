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
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	coreapi "github.com/unikorn-cloud/core/pkg/openapi"
	"github.com/unikorn-cloud/core/pkg/server/errors"
	"github.com/unikorn-cloud/identity/pkg/middleware/authorization"
	"github.com/unikorn-cloud/identity/pkg/middleware/openapi"
	"github.com/unikorn-cloud/identity/pkg/middleware/openapi/mock"
	identityapi "github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/pkg/util"
)

const (
	// relayerCN is the common name of a listed relayer.
	relayerCN = "unikorn-region"
	// relayedCN is the common name of a relayed certificate.
	relayedCN = "unikorn-relayed-service"
	// outsiderCN is the common name of a direct caller that is not a relayer.
	outsiderCN = "unikorn-outsider"
)

// testCA is a client CA that issues the certificates of the relay tests.
type testCA struct {
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "unikorn-test-client-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return &testCA{certificate: certificate, key: key}
}

// certificatePEM returns the PEM text of the CA certificate.
func (ca *testCA) certificatePEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.certificate.Raw})
}

// issue returns a leaf certificate that the CA signed, as escaped PEM text, the form
// that the ingress header and the relay header carry.
func (ca *testCA) issue(t *testing.T, commonName string, notAfter time.Time, usages ...x509.ExtKeyUsage) string {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	serial, err := rand.Int(rand.Reader, big.NewInt(math.MaxInt64))
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-2 * time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  usages,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, ca.certificate, &key.PublicKey, ca.key)
	require.NoError(t, err)

	return url.QueryEscape(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
}

// writeCAFile writes the data to a file in a test directory and returns its path.
func writeCAFile(t *testing.T, data ...[]byte) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "ca.crt")
	require.NoError(t, os.WriteFile(path, bytes.Join(data, nil), 0o600))

	return path
}

// relayOptions returns validator options with the CA file and the relayer list.
func relayOptions(caFile string, relayers ...string) *openapi.Options {
	return &openapi.Options{
		ClientCertificateRelayers: relayers,
		ClientCertificateCAFile:   caFile,
	}
}

// setDirectCertificate sets the ingress headers of a verified client certificate.
func setDirectCertificate(r *http.Request, certificate string) {
	r.Header.Set("Ssl-Client-Cert", certificate)
	r.Header.Set("Ssl-Client-Verify", "SUCCESS")
}

// requireRefused checks for a 401 that names the refusing rule and no cause, and that
// never reached the handler.
func requireRefused(t *testing.T, w *httptest.ResponseRecorder, h *handler, reason string) {
	t.Helper()

	require.Equal(t, http.StatusUnauthorized, w.Result().StatusCode)
	require.NotEmpty(t, w.Header().Get(errors.AuthenticateHeader))
	require.Nil(t, h.authinfo)

	bodyText := w.Body.String()

	body := &coreapi.Error{}
	require.NoError(t, json.Unmarshal([]byte(bodyText), body))
	require.Equal(t, reason, body.ErrorDescription)

	response := w.Header().Get(errors.AuthenticateHeader) + bodyText

	for _, cause := range []string{"x509:", "client CA", ".crt"} {
		require.NotContains(t, response, cause)
	}
}

func TestClientCertificateRelaySystemAccount(t *testing.T) {
	t.Parallel()

	ca := newTestCA(t)
	validUntil := time.Now().Add(time.Hour)

	tests := []struct {
		name   string
		usages []x509.ExtKeyUsage
	}{
		{
			name:   "client authentication usage",
			usages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		},
		{
			// cert-manager issues the service certificates with no extended key usage.
			name: "no extended key usage",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			c := gomock.NewController(t)
			authorizer := mock.NewMockAuthorizer(c)
			authorizer.EXPECT().GetACL(gomock.Any(), gomock.Any()).Return(&identityapi.Acl{}, nil)

			h := &handler{}
			m := getMuxWithOptions(t, relayOptions(writeCAFile(t, ca.certificatePEM()), relayerCN), authorizer, h)

			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, authenticatedURL, nil)
			setDirectCertificate(r, ca.issue(t, relayerCN, validUntil))
			r.Header.Set(authorization.ClientCertificateHeader, ca.issue(t, relayedCN, validUntil, test.usages...))
			addPrincipalHeader(t, r)

			w := httptest.NewRecorder()
			m.ServeHTTP(w, r)

			require.Equal(t, http.StatusOK, w.Result().StatusCode)
			h.validate(t, relayedCN, "")
		})
	}
}

func TestClientCertificateRelayBoundToken(t *testing.T) {
	t.Parallel()

	ca := newTestCA(t)
	validUntil := time.Now().Add(time.Hour)
	relayed := ca.issue(t, relayedCN, validUntil, x509.ExtKeyUsageClientAuth)

	c := gomock.NewController(t)
	authorizer := mock.NewMockAuthorizer(c)
	authorizer.EXPECT().Authorize(gomock.Any()).DoAndReturn(func(input *openapi3filter.AuthenticationInput) (*authorization.Info, error) {
		seen, err := authorization.ClientCertFromContext(input.RequestValidationInput.Request.Context())
		require.NoError(t, err)
		require.Equal(t, relayed, seen)

		return authInfoFixture(identityapi.Service), nil
	})
	authorizer.EXPECT().GetACL(gomock.Any(), gomock.Any()).Return(&identityapi.Acl{}, nil)

	h := &handler{}
	m := getMuxWithOptions(t, relayOptions(writeCAFile(t, ca.certificatePEM()), relayerCN), authorizer, h)

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, authenticatedURL, nil)
	setDirectCertificate(r, ca.issue(t, relayerCN, validUntil))
	r.Header.Set(authorization.ClientCertificateHeader, relayed)
	addPrincipalHeader(t, r)
	addAuthorizationHeader(t, r)

	w := httptest.NewRecorder()
	m.ServeHTTP(w, r)

	require.Equal(t, http.StatusOK, w.Result().StatusCode)
	h.validate(t, userActor, "")
}

func TestClientCertificateRelayRefused(t *testing.T) {
	t.Parallel()

	ca := newTestCA(t)
	otherCA := newTestCA(t)
	caFile := writeCAFile(t, ca.certificatePEM())
	validUntil := time.Now().Add(time.Hour)
	relayer := ca.issue(t, relayerCN, validUntil)
	relayed := ca.issue(t, relayedCN, validUntil, x509.ExtKeyUsageClientAuth)

	tests := []struct {
		name    string
		options *openapi.Options
		direct  string
		relayed string
		bearer  bool
		reason  string
	}{
		{
			name:    "direct caller not on the list",
			options: relayOptions(caFile, relayerCN),
			direct:  ca.issue(t, outsiderCN, validUntil),
			relayed: relayed,
			reason:  "caller is not a client certificate relayer",
		},
		{
			name:    "direct caller not on the list with a bearer token",
			options: relayOptions(caFile, relayerCN),
			direct:  ca.issue(t, outsiderCN, validUntil),
			relayed: relayed,
			bearer:  true,
			reason:  "caller is not a client certificate relayer",
		},
		{
			// Rule 6 applies before rule 7, so the reason does not show the CA check.
			name:    "direct caller not on the list with a relayed certificate from another CA",
			options: relayOptions(caFile, relayerCN),
			direct:  ca.issue(t, outsiderCN, validUntil),
			relayed: otherCA.issue(t, relayedCN, validUntil, x509.ExtKeyUsageClientAuth),
			reason:  "caller is not a client certificate relayer",
		},
		{
			name:    "no direct certificate",
			options: relayOptions(caFile, relayerCN),
			relayed: relayed,
			reason:  "relayed client certificate without a verified client certificate",
		},
		{
			name:    "no direct certificate with a bearer token",
			options: relayOptions(caFile, relayerCN),
			relayed: relayed,
			bearer:  true,
			reason:  "relayed client certificate without a verified client certificate",
		},
		{
			name:    "relayed certificate does not parse",
			options: relayOptions(caFile, relayerCN),
			direct:  relayer,
			relayed: "cat",
			reason:  "relayed client certificate does not parse",
		},
		{
			name:    "direct certificate does not parse",
			options: relayOptions(caFile, relayerCN),
			direct:  "cat",
			relayed: relayed,
			reason:  "client certificate does not parse",
		},
		{
			name:    "relayed common name on the list, direct common name not on the list",
			options: relayOptions(caFile, relayerCN),
			direct:  ca.issue(t, outsiderCN, validUntil),
			relayed: ca.issue(t, relayerCN, validUntil, x509.ExtKeyUsageClientAuth),
			reason:  "caller is not a client certificate relayer",
		},
		{
			name:    "direct common name differs from a listed name in case only",
			options: relayOptions(caFile, relayerCN),
			direct:  ca.issue(t, "Unikorn-Region", validUntil),
			relayed: relayed,
			reason:  "caller is not a client certificate relayer",
		},
		{
			name:    "empty relayer list",
			options: relayOptions(caFile),
			direct:  relayer,
			relayed: relayed,
			reason:  "caller is not a client certificate relayer",
		},
		{
			name:    "empty list entry and empty direct common name",
			options: relayOptions(caFile, relayerCN, ""),
			direct:  ca.issue(t, "", validUntil),
			relayed: relayed,
			reason:  "caller is not a client certificate relayer",
		},
		{
			name:    "list entry with spaces around a listed name",
			options: relayOptions(caFile, " "+relayerCN+" "),
			direct:  relayer,
			relayed: relayed,
			reason:  "caller is not a client certificate relayer",
		},
		{
			name:    "relayed certificate from another CA",
			options: relayOptions(caFile, relayerCN),
			direct:  relayer,
			relayed: otherCA.issue(t, relayedCN, validUntil, x509.ExtKeyUsageClientAuth),
			reason:  "relayed client certificate does not verify",
		},
		{
			name:    "expired relayed certificate",
			options: relayOptions(caFile, relayerCN),
			direct:  relayer,
			relayed: ca.issue(t, relayedCN, time.Now().Add(-time.Hour), x509.ExtKeyUsageClientAuth),
			reason:  "relayed client certificate does not verify",
		},
		{
			name:    "relayed certificate for server authentication only",
			options: relayOptions(caFile, relayerCN),
			direct:  relayer,
			relayed: ca.issue(t, relayedCN, validUntil, x509.ExtKeyUsageServerAuth),
			reason:  "relayed client certificate does not verify",
		},
		{
			name:    "no CA file is configured",
			options: relayOptions("", relayerCN),
			direct:  relayer,
			relayed: relayed,
			reason:  "relayed client certificate does not verify",
		},
		{
			name:    "the CA file does not exist",
			options: relayOptions(filepath.Join(t.TempDir(), "absent.crt"), relayerCN),
			direct:  relayer,
			relayed: relayed,
			reason:  "relayed client certificate does not verify",
		},
		{
			name:    "the CA file holds no certificate",
			options: relayOptions(writeCAFile(t, []byte("not a certificate\n")), relayerCN),
			direct:  relayer,
			relayed: relayed,
			reason:  "relayed client certificate does not verify",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			c := gomock.NewController(t)
			authorizer := mock.NewMockAuthorizer(c)

			h := &handler{}
			m := getMuxWithOptions(t, test.options, authorizer, h)

			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, authenticatedURL, nil)

			if test.direct != "" {
				setDirectCertificate(r, test.direct)
			}

			r.Header.Set(authorization.ClientCertificateHeader, test.relayed)
			addPrincipalHeader(t, r)

			if test.bearer {
				addAuthorizationHeader(t, r)
			}

			w := httptest.NewRecorder()
			m.ServeHTTP(w, r)

			requireRefused(t, w, h, test.reason)
		})
	}
}

func TestClientCertificateRelayUnverified(t *testing.T) {
	t.Parallel()

	ca := newTestCA(t)
	validUntil := time.Now().Add(time.Hour)

	c := gomock.NewController(t)
	authorizer := mock.NewMockAuthorizer(c)

	h := &handler{}
	m := getMuxWithOptions(t, relayOptions(writeCAFile(t, ca.certificatePEM()), relayerCN), authorizer, h)

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, authenticatedURL, nil)
	r.Header.Set("Ssl-Client-Cert", ca.issue(t, relayerCN, validUntil))
	r.Header.Set(authorization.ClientCertificateHeader, ca.issue(t, relayedCN, validUntil, x509.ExtKeyUsageClientAuth))
	addPrincipalHeader(t, r)

	w := httptest.NewRecorder()
	m.ServeHTTP(w, r)

	validateError(t, w, errors.IsBadRequest)

	body := &coreapi.Error{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), body))
	require.Equal(t, "certificate propagation failure", body.ErrorDescription)
}

func TestClientCertificateRelayCAFileWithBrokenBlock(t *testing.T) {
	t.Parallel()

	ca := newTestCA(t)
	validUntil := time.Now().Add(time.Hour)
	broken := []byte("-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----\n")

	c := gomock.NewController(t)
	authorizer := mock.NewMockAuthorizer(c)
	authorizer.EXPECT().GetACL(gomock.Any(), gomock.Any()).Return(&identityapi.Acl{}, nil)

	h := &handler{}
	m := getMuxWithOptions(t, relayOptions(writeCAFile(t, broken, ca.certificatePEM()), relayerCN), authorizer, h)

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, authenticatedURL, nil)
	setDirectCertificate(r, ca.issue(t, relayerCN, validUntil))
	r.Header.Set(authorization.ClientCertificateHeader, ca.issue(t, relayedCN, validUntil, x509.ExtKeyUsageClientAuth))
	addPrincipalHeader(t, r)

	w := httptest.NewRecorder()
	m.ServeHTTP(w, r)

	require.Equal(t, http.StatusOK, w.Result().StatusCode)
	h.validate(t, relayedCN, "")
}

func TestClientCertificateNoRelayHeaderWithoutCAFile(t *testing.T) {
	t.Parallel()

	ca := newTestCA(t)
	validUntil := time.Now().Add(time.Hour)

	c := gomock.NewController(t)
	authorizer := mock.NewMockAuthorizer(c)
	authorizer.EXPECT().GetACL(gomock.Any(), gomock.Any()).Return(&identityapi.Acl{}, nil)

	h := &handler{}
	m := getMuxWithOptions(t, relayOptions(filepath.Join(t.TempDir(), "absent.crt"), relayerCN), authorizer, h)

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, authenticatedURL, nil)
	setDirectCertificate(r, ca.issue(t, outsiderCN, validUntil))
	addPrincipalHeader(t, r)

	w := httptest.NewRecorder()
	m.ServeHTTP(w, r)

	require.Equal(t, http.StatusOK, w.Result().StatusCode)
	h.validate(t, outsiderCN, "")
}

func TestClientCertificateEmptyRelayHeader(t *testing.T) {
	t.Parallel()

	ca := newTestCA(t)
	validUntil := time.Now().Add(time.Hour)

	c := gomock.NewController(t)
	authorizer := mock.NewMockAuthorizer(c)
	authorizer.EXPECT().GetACL(gomock.Any(), gomock.Any()).Return(&identityapi.Acl{}, nil)

	h := &handler{}
	m := getMuxWithOptions(t, relayOptions(""), authorizer, h)

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, authenticatedURL, nil)
	setDirectCertificate(r, ca.issue(t, outsiderCN, validUntil))
	r.Header.Set(authorization.ClientCertificateHeader, "")
	addPrincipalHeader(t, r)

	w := httptest.NewRecorder()
	m.ServeHTTP(w, r)

	require.Equal(t, http.StatusOK, w.Result().StatusCode)
	h.validate(t, outsiderCN, "")
}

func TestClientCertificateRelayOwnCertificate(t *testing.T) {
	t.Parallel()

	ca := newTestCA(t)
	validUntil := time.Now().Add(time.Hour)

	c := gomock.NewController(t)
	authorizer := mock.NewMockAuthorizer(c)
	authorizer.EXPECT().GetACL(gomock.Any(), gomock.Any()).Return(&identityapi.Acl{}, nil)

	h := &handler{}
	m := getMuxWithOptions(t, relayOptions(""), authorizer, h)

	direct := ca.issue(t, outsiderCN, validUntil)
	own := strings.ReplaceAll(direct, "%0A", "%0a")
	require.NotEqual(t, direct, own)

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, authenticatedURL, nil)
	setDirectCertificate(r, direct)
	r.Header.Set(authorization.ClientCertificateHeader, own)
	addPrincipalHeader(t, r)

	w := httptest.NewRecorder()
	m.ServeHTTP(w, r)

	require.Equal(t, http.StatusOK, w.Result().StatusCode)
	h.validate(t, outsiderCN, "")
}

func TestClientCertificateRelayOwnCertificateBoundToken(t *testing.T) {
	t.Parallel()

	ca := newTestCA(t)
	validUntil := time.Now().Add(time.Hour)
	direct := ca.issue(t, outsiderCN, validUntil)
	own := strings.ReplaceAll(direct, "%0A", "%0a")
	require.NotEqual(t, direct, own)

	c := gomock.NewController(t)
	authorizer := mock.NewMockAuthorizer(c)
	authorizer.EXPECT().Authorize(gomock.Any()).DoAndReturn(func(input *openapi3filter.AuthenticationInput) (*authorization.Info, error) {
		seen, err := authorization.ClientCertFromContext(input.RequestValidationInput.Request.Context())
		require.NoError(t, err)
		require.Equal(t, direct, seen)

		return authInfoFixture(identityapi.Service), nil
	})
	authorizer.EXPECT().GetACL(gomock.Any(), gomock.Any()).Return(&identityapi.Acl{}, nil)

	h := &handler{}
	m := getMuxWithOptions(t, relayOptions(""), authorizer, h)

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, authenticatedURL, nil)
	setDirectCertificate(r, direct)
	r.Header.Set(authorization.ClientCertificateHeader, own)
	addPrincipalHeader(t, r)
	addAuthorizationHeader(t, r)

	w := httptest.NewRecorder()
	m.ServeHTTP(w, r)

	require.Equal(t, http.StatusOK, w.Result().StatusCode)
	h.validate(t, userActor, "")
}

func TestClientCertificateRelayRefusedOnEveryRoute(t *testing.T) {
	t.Parallel()

	ca := newTestCA(t)
	relayed := ca.issue(t, relayedCN, time.Now().Add(time.Hour), x509.ExtKeyUsageClientAuth)

	tests := []struct {
		name string
		url  string
	}{
		{
			name: "route without authentication",
			url:  publicURL,
		},
		{
			name: "request that fails OpenAPI validation",
			url:  requiredParameterURL,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			c := gomock.NewController(t)
			authorizer := mock.NewMockAuthorizer(c)

			h := &handler{}
			m := getMuxWithOptions(t, relayOptions(writeCAFile(t, ca.certificatePEM()), relayerCN), authorizer, h)

			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, test.url, nil)
			r.Header.Set(authorization.ClientCertificateHeader, relayed)

			w := httptest.NewRecorder()
			m.ServeHTTP(w, r)

			requireRefused(t, w, h, "relayed client certificate without a verified client certificate")
		})
	}
}

func TestClientCertificateRelayRefusalKeepsCause(t *testing.T) {
	t.Parallel()

	ca := newTestCA(t)
	validUntil := time.Now().Add(time.Hour)

	tests := []struct {
		name   string
		caFile string
		cause  error
	}{
		{
			name:   "no path",
			caFile: "",
			cause:  openapi.ErrClientCA,
		},
		{
			name:   "absent file",
			caFile: filepath.Join(t.TempDir(), "absent.crt"),
			cause:  os.ErrNotExist,
		},
		{
			name:   "file with no certificate",
			caFile: writeCAFile(t, []byte("not a certificate")),
			cause:  openapi.ErrClientCA,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			options := relayOptions(test.caFile, relayerCN)
			options.ACLCacheSize = 1

			validator := openapi.NewValidator(options, mock.NewMockAuthorizer(gomock.NewController(t)))

			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, authenticatedURL, nil)
			setDirectCertificate(r, ca.issue(t, relayerCN, validUntil))
			r.Header.Set(authorization.ClientCertificateHeader, ca.issue(t, relayedCN, validUntil, x509.ExtKeyUsageClientAuth))

			_, err := validator.ClientCertificate(r)
			require.True(t, errors.IsAccessDenied(err))
			require.ErrorIs(t, err, openapi.ErrClientCA)
			require.ErrorIs(t, err, test.cause)
		})
	}
}

func TestClientCertificateRelayRefusalKeepsCertificateCause(t *testing.T) {
	t.Parallel()

	ca := newTestCA(t)
	validUntil := time.Now().Add(time.Hour)
	relayer := ca.issue(t, relayerCN, validUntil)
	relayed := ca.issue(t, relayedCN, validUntil, x509.ExtKeyUsageClientAuth)

	tests := []struct {
		name     string
		direct   string
		verified bool
		relayed  string
	}{
		{
			name:    "direct certificate that the ingress did not verify",
			direct:  relayer,
			relayed: relayed,
		},
		{
			name:     "direct certificate does not parse",
			direct:   "cat",
			verified: true,
			relayed:  relayed,
		},
		{
			name:     "relayed certificate does not parse",
			direct:   relayer,
			verified: true,
			relayed:  "cat",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			options := relayOptions(writeCAFile(t, ca.certificatePEM()), relayerCN)
			options.ACLCacheSize = 1

			validator := openapi.NewValidator(options, mock.NewMockAuthorizer(gomock.NewController(t)))

			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, authenticatedURL, nil)
			r.Header.Set("Ssl-Client-Cert", test.direct)

			if test.verified {
				r.Header.Set("Ssl-Client-Verify", "SUCCESS")
			}

			r.Header.Set(authorization.ClientCertificateHeader, test.relayed)

			_, err := validator.ClientCertificate(r)
			require.ErrorIs(t, err, util.ErrClientCertificateError)
		})
	}
}

func TestClientCertificateNoRelayHeaderUnparsedCertificate(t *testing.T) {
	t.Parallel()

	options := relayOptions("")
	options.ACLCacheSize = 1

	validator := openapi.NewValidator(options, mock.NewMockAuthorizer(gomock.NewController(t)))

	// With no relay header, the reader does not parse the direct certificate.
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, authenticatedURL, nil)
	setDirectCertificate(r, "not-a-certificate")

	certificate, err := validator.ClientCertificate(r)
	require.NoError(t, err)
	require.Equal(t, "not-a-certificate", certificate)
}

func TestClientCertificateRelayCAFileChanges(t *testing.T) {
	t.Parallel()

	ca := newTestCA(t)
	newCA := newTestCA(t)
	validUntil := time.Now().Add(time.Hour)
	caFile := writeCAFile(t, ca.certificatePEM())
	direct := ca.issue(t, relayerCN, validUntil)
	relayed := newCA.issue(t, relayedCN, validUntil, x509.ExtKeyUsageClientAuth)

	c := gomock.NewController(t)
	authorizer := mock.NewMockAuthorizer(c)
	authorizer.EXPECT().GetACL(gomock.Any(), gomock.Any()).Return(&identityapi.Acl{}, nil).Times(1)

	h := &handler{}
	m := getMuxWithOptions(t, relayOptions(caFile, relayerCN), authorizer, h)

	newRequest := func() *http.Request {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, authenticatedURL, nil)
		setDirectCertificate(r, direct)
		r.Header.Set(authorization.ClientCertificateHeader, relayed)
		addPrincipalHeader(t, r)

		return r
	}

	w := httptest.NewRecorder()
	m.ServeHTTP(w, newRequest())
	requireRefused(t, w, h, "relayed client certificate does not verify")

	require.NoError(t, os.WriteFile(caFile, newCA.certificatePEM(), 0o600))

	w = httptest.NewRecorder()
	m.ServeHTTP(w, newRequest())

	require.Equal(t, http.StatusOK, w.Result().StatusCode)
	h.validate(t, relayedCN, "")
}

func TestClientCertificateNoRelayHeaderOtherCA(t *testing.T) {
	t.Parallel()

	ca := newTestCA(t)
	otherCA := newTestCA(t)
	validUntil := time.Now().Add(time.Hour)

	c := gomock.NewController(t)
	authorizer := mock.NewMockAuthorizer(c)
	authorizer.EXPECT().GetACL(gomock.Any(), gomock.Any()).Return(&identityapi.Acl{}, nil)

	h := &handler{}
	m := getMuxWithOptions(t, relayOptions(writeCAFile(t, otherCA.certificatePEM()), relayerCN), authorizer, h)

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, authenticatedURL, nil)
	setDirectCertificate(r, ca.issue(t, outsiderCN, validUntil))
	addPrincipalHeader(t, r)

	w := httptest.NewRecorder()
	m.ServeHTTP(w, r)

	require.Equal(t, http.StatusOK, w.Result().StatusCode)
	h.validate(t, outsiderCN, "")
}

func TestClientCertificateFlags(t *testing.T) {
	t.Parallel()

	t.Run("flags set the relayers and the CA file", func(t *testing.T) {
		t.Parallel()

		o := &openapi.Options{}
		f := pflag.NewFlagSet("test", pflag.ContinueOnError)
		o.AddFlags(f)

		require.NoError(t, f.Parse([]string{
			"--client-certificate-relayers=unikorn-region,nks-core",
			"--client-certificate-ca-file=/var/run/client-ca/ca.crt",
		}))
		require.Equal(t, []string{"unikorn-region", "nks-core"}, o.ClientCertificateRelayers)
		require.Equal(t, "/var/run/client-ca/ca.crt", o.ClientCertificateCAFile)
	})

	t.Run("there is no relayer and no CA file by default", func(t *testing.T) {
		t.Parallel()

		o := &openapi.Options{}
		f := pflag.NewFlagSet("test", pflag.ContinueOnError)
		o.AddFlags(f)

		require.NoError(t, f.Parse(nil))
		require.Empty(t, o.ClientCertificateRelayers)
		require.Empty(t, o.ClientCertificateCAFile)
	})
}
