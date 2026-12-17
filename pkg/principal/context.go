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

package principal

import (
	"context"
	"fmt"

	"github.com/unikorn-cloud/core/pkg/errors"
)

type principalKeyType int

const (
	principalKey principalKeyType = iota
	impersonateKey
)

func NewContext(ctx context.Context, principal *Principal) context.Context {
	return context.WithValue(ctx, principalKey, principal)
}

func FromContext(ctx context.Context) (*Principal, error) {
	if value := ctx.Value(principalKey); value != nil {
		if principal, ok := value.(*Principal); ok {
			return principal, nil
		}
	}

	return nil, fmt.Errorf("%w: principal is not defined", errors.ErrInvalidContext)
}

// NewImpersonateContext marks the context as carrying an impersonated principal,
// meaning downstream RBAC should be resolved against the principal's actor rather
// than the calling service's system account role.
func NewImpersonateContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, impersonateKey, true)
}

// ImpersonateFromContext reports whether the request carries an impersonation signal.
func ImpersonateFromContext(ctx context.Context) bool {
	v, _ := ctx.Value(impersonateKey).(bool)
	return v
}

// ImpersonatedFromContext returns the principal an impersonated request acts
// for, and nil when the request is not impersonated.
func ImpersonatedFromContext(ctx context.Context) *Principal {
	if !ImpersonateFromContext(ctx) {
		return nil
	}

	p, err := FromContext(ctx)
	if err != nil {
		return nil
	}

	return p
}
