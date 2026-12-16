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
	"errors"
	"fmt"

	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/identity/pkg/handler/common"
)

var (
	// ErrGroupNotFound is the cause when the default group is not in the
	// namespace of the organization: it does not exist, or another
	// organization holds it.
	ErrGroupNotFound = errors.New("default group is not in this organization")

	// ErrRoleUnresolved is the cause when a role of the default group does not
	// resolve, so the authority that it confers cannot be checked.
	ErrRoleUnresolved = errors.New("default group role does not resolve")

	// ErrRoleNotReadOnly is the cause when a role of the default group grants
	// an operation other than read.
	ErrRoleNotReadOnly = errors.New("default group role grants more than read")
)

// ValidateDefaultGroupRoles refuses a default group whose roles grant more
// than read.  Every entry, of every service, in the organization-scope and the
// project-scope map of a role may list only read.  Group membership confers
// both maps (accumulateProjectPermissions in pkg/rbac/rbac.go), and never the
// global one, so the global map is not inspected.  The join that adds an SSO
// user to the default group must use this same function, so that the write
// accepts exactly the groups that the join can grant.  The error wraps
// ErrRoleNotReadOnly and names the role, the operation, the endpoint and the
// scope; callers keep that detail out of the response.
func ValidateDefaultGroupRoles(roles []unikornv1.Role) error {
	for i := range roles {
		role := &roles[i]

		blocks := []struct {
			scope   string
			entries []unikornv1.RoleScope
		}{
			{scope: "organization", entries: role.Spec.Scopes.Organization},
			{scope: "project", entries: role.Spec.Scopes.Project},
		}

		for _, block := range blocks {
			for _, entry := range block.entries {
				for _, operation := range entry.Operations {
					if operation != unikornv1.Read {
						return fmt.Errorf("%w: role %q grants %s on %s at %s scope", ErrRoleNotReadOnly, common.RoleDisplayName(role), operation, entry.Name, block.scope)
					}
				}
			}
		}
	}

	return nil
}
