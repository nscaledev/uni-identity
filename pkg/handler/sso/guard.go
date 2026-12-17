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

package sso

import (
	"context"
	"fmt"

	"github.com/unikorn-cloud/core/pkg/server/errors"
	"github.com/unikorn-cloud/identity/pkg/middleware/authorization"
	"github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/pkg/principal"
)

// AllowCaller admits only a system account whose role holds the SSO scope.
// The scope check, which runs first, enforces the role, and this guard
// enforces the account class.  A write also needs the system account to
// impersonate a user: the X-Impersonate signal and a principal of type user
// with an actor.  Identity then builds the ACL as the intersection of the
// user's grants and the global grants of the system account role.  A read
// also admits a system account call on its own authority.  Every other
// caller, a direct user or service account or an impersonated service account
// included, gets 403.  Handlers call it after the scope check, so a refused
// call still carries its primary decision, and before any lookup.
func AllowCaller(ctx context.Context, write bool) error {
	info, err := authorization.FromContext(ctx)
	if err != nil {
		return fmt.Errorf("%w: unable to get authorization info", err)
	}

	if !info.SystemAccount {
		return errors.HTTPForbidden("the SSO API admits only a system account whose role holds the SSO scope")
	}

	if !write || impersonatedUser(ctx) {
		return nil
	}

	return errors.HTTPForbidden("an SSO write must come from a system account that impersonates a user")
}

// impersonatedUser reports a call that impersonates a user principal with an
// actor.  An impersonated service-account principal is not a user.
func impersonatedUser(ctx context.Context) bool {
	if !principal.ImpersonateFromContext(ctx) {
		return false
	}

	p, err := principal.FromContext(ctx)

	return err == nil && p.Type == openapi.User && p.Actor != ""
}
