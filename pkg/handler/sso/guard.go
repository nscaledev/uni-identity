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
	"github.com/unikorn-cloud/identity/pkg/principal"
)

// AllowCaller admits only the organization service.  A write needs a system
// account call that impersonates a user (the X-Impersonate signal and a
// principal actor); identity then builds the ACL as the intersection of the
// user's grants and the service's global grants.  A read also admits a system
// account call on its own authority.  Every other caller, a direct user or
// service account included, gets 403.  Handlers call it after the scope check,
// so a refused call still carries its primary decision, and before any lookup.
func AllowCaller(ctx context.Context, write bool) error {
	info, err := authorization.FromContext(ctx)
	if err != nil {
		return fmt.Errorf("%w: unable to get authorization info", err)
	}

	if !info.SystemAccount {
		return errors.HTTPForbidden("the SSO API admits only the organization service")
	}

	if !write || impersonated(ctx) {
		return nil
	}

	return errors.HTTPForbidden("an SSO write must impersonate the requesting user")
}

// impersonated reports a call that impersonates a principal with an actor.
func impersonated(ctx context.Context) bool {
	if !principal.ImpersonateFromContext(ctx) {
		return false
	}

	p, err := principal.FromContext(ctx)

	return err == nil && p.Actor != ""
}
