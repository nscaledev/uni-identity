/*
Copyright 2025 the Unikorn Authors.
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

package principal_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/pkg/principal"
)

func TestImpersonatedFromContext(t *testing.T) {
	t.Parallel()

	p := &principal.Principal{Type: openapi.User, Actor: "alice@example.com"}

	t.Run("impersonated", func(t *testing.T) {
		t.Parallel()

		ctx := principal.NewImpersonateContext(principal.NewContext(t.Context(), p))

		require.Same(t, p, principal.ImpersonatedFromContext(ctx))
	})

	t.Run("attributed only", func(t *testing.T) {
		t.Parallel()

		require.Nil(t, principal.ImpersonatedFromContext(principal.NewContext(t.Context(), p)))
	})

	t.Run("flag without principal", func(t *testing.T) {
		t.Parallel()

		require.Nil(t, principal.ImpersonatedFromContext(principal.NewImpersonateContext(t.Context())))
	})
}
