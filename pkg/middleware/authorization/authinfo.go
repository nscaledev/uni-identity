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

package authorization

import (
	"context"
	"fmt"
	"sync/atomic"

	"github.com/unikorn-cloud/core/pkg/errors"
	"github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/pkg/principal"
)

// Info contains all the information we can derive from an
// access token.
type Info struct {
	// Token is a copy of the access token made available to handlers.
	Token string
	// Userinfo is a parsed version of the token, used primarily for
	// auditing etc.
	Userinfo *openapi.Userinfo
	// ClientID optionally records the oauth2 client that initiated
	// the session, and can be used to route errors to the correct
	// endpoint.
	ClientID string
	// SystemAccount means this belongs to a system account that is
	// authenticated with X.509.
	SystemAccount bool
	// ServiceAccount means this belongs explicitly to a service account.
	ServiceAccount bool
	// SrcIss is the issuer URL (verbatim, as the IdP emits it) that authenticated
	// the principal (PassportSourceUNI sentinel for UNI-local). The platform-admin
	// fast-path matches (SrcIss, Subject); an unset value must never match an
	// external admin entry (fail closed).
	SrcIss string
	// Groups is the set of IdP group names that the presented external access
	// token carries in its configured groups claim (see
	// BearerTrustSpec.GroupsClaim). It is nil for UNI-local tokens, system
	// accounts, and issuers with no claim configured. Only the identity
	// process populates it, in the local authorizer and in passport exchange.
	// The remote authorizer used downstream always leaves it nil: passports
	// deliberately do not carry groups, and neither does the X-Principal
	// header, which the caller asserts.
	Groups []string
}

// CanImpersonate reports whether the caller's account type is system, the only
// account type whose X-Impersonate RBAC honours.  It reads the account type
// and not SystemAccount, which the remote authorizer does not set.
func (i *Info) CanImpersonate() bool {
	if i.Userinfo == nil || i.Userinfo.HttpsunikornCloudOrgauthz == nil {
		return false
	}

	return i.Userinfo.HttpsunikornCloudOrgauthz.Acctype == openapi.System
}

type keyType int

//nolint:gochecknoglobals
var key keyType

func NewContext(ctx context.Context, info *Info) context.Context {
	return context.WithValue(ctx, key, info)
}

func FromContext(ctx context.Context) (*Info, error) {
	if value := ctx.Value(key); value != nil {
		if info, ok := value.(*Info); ok {
			return info, nil
		}
	}

	return nil, fmt.Errorf("%w: authorization info is not defined", errors.ErrInvalidContext)
}

// Holder carries the caller out of authentication to a middleware that runs
// outside it, such as audit.  Authentication adds the caller to a context
// that only reaches inward, so an outer middleware cannot read it there; it
// installs a holder first and reads that afterwards.  For an impersonated
// call it also carries the principal the call acts for.  Atomic, as an inner
// handler may hold from another goroutine.
type Holder struct {
	info         atomic.Pointer[Info]
	impersonated atomic.Pointer[principal.Principal]
}

// Info returns the caller, or nil if none was authenticated.
func (h *Holder) Info() *Info {
	return h.info.Load()
}

// Impersonated returns the principal an impersonated call acts for, or nil if
// the call is not impersonated.
func (h *Holder) Impersonated() *principal.Principal {
	return h.impersonated.Load()
}

type holderKeyType int

//nolint:gochecknoglobals
var holderKey holderKeyType

// NewHolderContext installs an empty holder.
func NewHolderContext(ctx context.Context) (context.Context, *Holder) {
	holder := &Holder{}

	return context.WithValue(ctx, holderKey, holder), holder
}

// Hold records the caller in the context's holder, and does nothing when
// there is none.
func Hold(ctx context.Context, info *Info) {
	if holder, ok := ctx.Value(holderKey).(*Holder); ok {
		holder.info.Store(info)
	}
}

// HoldImpersonated records the principal an impersonated call acts for in the
// context's holder, and does nothing when there is none.
func HoldImpersonated(ctx context.Context, p *principal.Principal) {
	if holder, ok := ctx.Value(holderKey).(*Holder); ok {
		holder.impersonated.Store(p)
	}
}
