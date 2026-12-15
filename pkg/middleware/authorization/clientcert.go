/*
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

package authorization

import (
	"context"
	"fmt"
	"net/http"

	"github.com/unikorn-cloud/core/pkg/errors"
)

type clientCertKeyType int

const (
	clientCertKey clientCertKeyType = iota
)

// NewContextWithClientCert puts the client certificate that the request acts with
// into the context.  The value is the escaped PEM text of the ingress header or of an
// accepted relay header, verbatim, so a client can relay it as is.
func NewContextWithClientCert(ctx context.Context, clientCert string) context.Context {
	return context.WithValue(ctx, clientCertKey, clientCert)
}

func ClientCertFromContext(ctx context.Context) (string, error) {
	if value := ctx.Value(clientCertKey); value != nil {
		if clientCert, ok := value.(string); ok {
			return clientCert, nil
		}
	}

	return "", fmt.Errorf("%w: client certificate is not defined", errors.ErrInvalidContext)
}

// ClientCertificateHeader carries the client certificate of another service when a
// service calls on behalf of that service.  The validator in pkg/middleware/openapi is
// the only reader, and it honours the header only from a listed relayer;
// InjectClientCert is the only writer.
const ClientCertificateHeader = "Unikorn-Client-Certificate"

// InjectClientCert is called by clients to relay the client certificate in the
// context to the next server.  That server honours it only when it lists this
// service as a relayer and its client CA signed the certificate.
func InjectClientCert(ctx context.Context, header http.Header) {
	clientCert, err := ClientCertFromContext(ctx)
	if err == nil {
		header.Set(ClientCertificateHeader, clientCert)
	}
}
