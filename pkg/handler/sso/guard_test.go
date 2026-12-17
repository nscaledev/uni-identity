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

package sso_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unikorn-cloud/core/pkg/server/errors"
	"github.com/unikorn-cloud/identity/pkg/handler/sso"
	"github.com/unikorn-cloud/identity/pkg/middleware/authorization"
	"github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/pkg/principal"
)

func TestAllowCaller(t *testing.T) {
	t.Parallel()

	const actor = "alice@example.com"

	systemInfo := &authorization.Info{SystemAccount: true, Userinfo: &openapi.Userinfo{Sub: "org-service"}}
	alice := &principal.Principal{Type: openapi.User, Actor: actor}

	tests := []struct {
		name string
		ctx  func(context.Context) context.Context
		// noInfo marks the context that has no authorization info: the error
		// is not a 403 on either operation.
		noInfo      bool
		forbidRead  bool
		forbidWrite bool
	}{
		{
			name:   "no authorization info",
			ctx:    func(ctx context.Context) context.Context { return ctx },
			noInfo: true,
		},
		{
			name: "user",
			ctx: func(base context.Context) context.Context {
				return authorization.NewContext(base, &authorization.Info{Userinfo: &openapi.Userinfo{Sub: actor}})
			},
			forbidRead:  true,
			forbidWrite: true,
		},
		{
			name: "service account",
			ctx: func(base context.Context) context.Context {
				return authorization.NewContext(base, &authorization.Info{ServiceAccount: true, Userinfo: &openapi.Userinfo{Sub: "sa"}})
			},
			forbidRead:  true,
			forbidWrite: true,
		},
		{
			name: "system account without impersonation",
			ctx: func(base context.Context) context.Context {
				return authorization.NewContext(base, systemInfo)
			},
			forbidWrite: true,
		},
		{
			name: "system account, impersonate signal, no principal",
			ctx: func(base context.Context) context.Context {
				return principal.NewImpersonateContext(authorization.NewContext(base, systemInfo))
			},
			forbidWrite: true,
		},
		{
			name: "system account, principal actor, no impersonate signal",
			ctx: func(base context.Context) context.Context {
				return principal.NewContext(authorization.NewContext(base, systemInfo), alice)
			},
			forbidWrite: true,
		},
		{
			name: "system account, impersonate signal, empty actor",
			ctx: func(base context.Context) context.Context {
				ctx := authorization.NewContext(base, systemInfo)
				ctx = principal.NewContext(ctx, &principal.Principal{Type: openapi.User})

				return principal.NewImpersonateContext(ctx)
			},
			forbidWrite: true,
		},
		{
			name: "system account, impersonate signal, service account principal",
			ctx: func(base context.Context) context.Context {
				ctx := authorization.NewContext(base, systemInfo)
				ctx = principal.NewContext(ctx, &principal.Principal{Type: openapi.Service, Actor: "ci-robot"})

				return principal.NewImpersonateContext(ctx)
			},
			forbidWrite: true,
		},
		{
			name: "system account, impersonate signal, principal actor",
			ctx: func(base context.Context) context.Context {
				ctx := authorization.NewContext(base, systemInfo)
				ctx = principal.NewContext(ctx, alice)

				return principal.NewImpersonateContext(ctx)
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			for _, write := range []bool{false, true} {
				err := sso.AllowCaller(test.ctx(t.Context()), write)

				switch {
				case test.noInfo:
					require.Error(t, err)
					require.False(t, errors.IsForbidden(err))
				case (write && test.forbidWrite) || (!write && test.forbidRead):
					require.Error(t, err)
					require.True(t, errors.IsForbidden(err))
				default:
					require.NoError(t, err)
				}
			}
		})
	}
}

// TestAllowCallerWriteRefusalNamesTheRule checks that a system account write
// without an impersonated user gets a 403 that names the rule it breaks.
func TestAllowCallerWriteRefusalNamesTheRule(t *testing.T) {
	t.Parallel()

	info := &authorization.Info{SystemAccount: true, Userinfo: &openapi.Userinfo{Sub: "org-service"}}
	ctx := principal.NewContext(authorization.NewContext(t.Context(), info), &principal.Principal{Type: openapi.Service, Actor: "ci-robot"})

	err := sso.AllowCaller(principal.NewImpersonateContext(ctx), true)
	require.Error(t, err)
	require.True(t, errors.IsForbidden(err))
	require.Contains(t, err.Error(), "impersonates a user")
}
