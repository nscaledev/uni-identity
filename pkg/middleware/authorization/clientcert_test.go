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

package authorization_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unikorn-cloud/identity/pkg/middleware/authorization"
)

// TestInjectClientCert checks the header name on the wire, which every relaying service
// sends, so the expected name is a literal and not the constant.
func TestInjectClientCert(t *testing.T) {
	t.Parallel()

	header := http.Header{}
	authorization.InjectClientCert(authorization.NewContextWithClientCert(t.Context(), "relayed-text"), header)

	require.Equal(t, "relayed-text", header.Get("Unikorn-Client-Certificate"))
}
