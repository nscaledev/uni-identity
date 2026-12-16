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

package authorization_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unikorn-cloud/identity/pkg/middleware/authorization"
	"github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/pkg/principal"
)

func TestCanImpersonate(t *testing.T) {
	t.Parallel()

	withType := func(accountType openapi.AuthClaimsAcctype) *authorization.Info {
		return &authorization.Info{Userinfo: &openapi.Userinfo{
			HttpsunikornCloudOrgauthz: &openapi.AuthClaims{Acctype: accountType},
		}}
	}

	require.True(t, withType(openapi.System).CanImpersonate())
	require.False(t, withType(openapi.Service).CanImpersonate())
	require.False(t, withType(openapi.User).CanImpersonate())
	require.False(t, (&authorization.Info{}).CanImpersonate())
	require.False(t, (&authorization.Info{Userinfo: &openapi.Userinfo{}}).CanImpersonate())
	require.False(t, (&authorization.Info{SystemAccount: true}).CanImpersonate())
}

func TestHolderImpersonated(t *testing.T) {
	t.Parallel()

	p := &principal.Principal{Type: openapi.User, Actor: "alice@example.com"}

	ctx, holder := authorization.NewHolderContext(t.Context())
	require.Nil(t, holder.Impersonated())

	authorization.HoldImpersonated(ctx, p)
	require.Same(t, p, holder.Impersonated())
	require.Nil(t, holder.Info())

	// Without a holder it does nothing, and must not panic.
	authorization.HoldImpersonated(t.Context(), p)
}
