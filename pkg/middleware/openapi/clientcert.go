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

package openapi

import (
	"bytes"
	"crypto/x509"
	goerrors "errors"
	"fmt"
	"net/http"
	"os"
	"slices"

	"github.com/unikorn-cloud/core/pkg/server/errors"
	"github.com/unikorn-cloud/identity/pkg/middleware/authorization"
	"github.com/unikorn-cloud/identity/pkg/util"
)

// errClientCA is the cause of a refusal when the client CA file is not usable.
var errClientCA = goerrors.New("client CA error")

// clientCertificate returns the client certificate that the request acts with, as the
// escaped PEM text of its header, or an empty string when the request has none.  The
// direct certificate is the one that the ingress verified.  The relay header is
// authorization.ClientCertificateHeader, and the relayed certificate is the one in it.
// The relayed certificate is honoured only when the direct certificate has a common
// name on the relayer list and the client CA signed the relayed certificate.  A relay
// header that holds the direct certificate itself is a direct call.  Each other request
// with a relay header is refused: 400 when the ingress did not verify the direct
// certificate, else 401.  The reason of a refusal names the failed rule, never the
// cause: the cause goes to the log through WithError.  A refusal never falls back to
// the direct certificate, because that would authorize the call as the relayer.
func (v *Validator) clientCertificate(r *http.Request) (string, error) {
	// Rule 1: a client certificate that the ingress did not verify is a bad request.
	direct, err := util.GetClientCertificateHeader(r.Header)
	if err != nil && !goerrors.Is(err, util.ErrClientCertificateNotPresent) {
		return "", errors.OAuth2InvalidRequest("certificate propagation failure").WithError(err)
	}

	// Rule 2: with no relay header, the request acts with its direct certificate, if any.
	relayed := r.Header.Get(authorization.ClientCertificateHeader)
	if relayed == "" {
		return direct, nil
	}

	// Rule 3: only a caller with a verified client certificate can relay one.
	if direct == "" {
		return "", errors.AccessDenied(r, "relayed client certificate without a verified client certificate")
	}

	return relayedClientCertificate(r, direct, relayed, v.options.ClientCertificateRelayers, v.options.ClientCertificateCAFile)
}

// relayedClientCertificate applies rules 4 to 8 to a request that carries a direct
// certificate and a relay header.
func relayedClientCertificate(r *http.Request, direct, relayed string, relayers []string, caFile string) (string, error) {
	// Rule 4: both certificates must parse.
	directCertificate, err := util.GetClientCertificate(direct)
	if err != nil {
		return "", errors.AccessDenied(r, "client certificate does not parse").WithError(err)
	}

	relayedCertificate, err := util.GetClientCertificate(relayed)
	if err != nil {
		return "", errors.AccessDenied(r, "relayed client certificate does not parse").WithError(err)
	}

	// Rule 5: a relay header that holds the certificate of the caller itself is a
	// direct call.  Compare the DER bytes, because callers escape the PEM text in
	// different ways.
	if bytes.Equal(directCertificate.Raw, relayedCertificate.Raw) {
		return direct, nil
	}

	// Rule 6: the caller must be a listed relayer.  The match is exact, and an empty
	// common name never matches, also when the list has an empty entry.
	relayer := directCertificate.Subject.CommonName
	if relayer == "" || !slices.Contains(relayers, relayer) {
		return "", errors.AccessDenied(r, "caller is not a client certificate relayer")
	}

	// Rule 7: the client CA must sign the relayed certificate for client authentication.
	if err := verifyClientCertificate(relayedCertificate, caFile); err != nil {
		return "", errors.AccessDenied(r, "relayed client certificate does not verify").WithError(err)
	}

	// Rule 8: the request acts with the relayed certificate.
	return relayed, nil
}

// verifyClientCertificate checks that the client CA in caFile signed the certificate
// for client authentication.  It reads the file at each call, so a renewed CA applies
// at the next call and no copy in memory can expire.  A file that gives one certificate
// or more is used; a block in it that does not parse is ignored.
func verifyClientCertificate(certificate *x509.Certificate, caFile string) error {
	if caFile == "" {
		return fmt.Errorf("%w: no client CA file is configured", errClientCA)
	}

	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return fmt.Errorf("%w: %w", errClientCA, err)
	}

	roots := x509.NewCertPool()

	if !roots.AppendCertsFromPEM(caPEM) {
		return fmt.Errorf("%w: client CA file %q holds no certificate", errClientCA, caFile)
	}

	// The ingress verifies at depth 1 against the same file, so there are no
	// intermediates.  A zero CurrentTime is the current time.
	options := x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	_, err = certificate.Verify(options)

	return err
}
