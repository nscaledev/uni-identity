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
	"fmt"
	"strings"

	"github.com/unikorn-cloud/core/pkg/server/errors"
	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/identity/pkg/handler/common"
)

// ValidateDefaultGroupRoles refuses a default group whose roles can change the
// organization.  Every identity: endpoint in the organization-scope and the
// project-scope map of a role may list only read.  Group membership confers
// both maps (accumulateProjectPermissions in pkg/rbac/rbac.go), and never the
// global one, so the global map is not inspected.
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
				if !strings.HasPrefix(entry.Name, "identity:") {
					continue
				}

				for _, operation := range entry.Operations {
					if operation != unikornv1.Read {
						return errors.OAuth2InvalidRequest(fmt.Sprintf("default group role %q grants %s on %s at %s scope; a default group may only read identity endpoints", common.RoleDisplayName(role), operation, entry.Name, block.scope))
					}
				}
			}
		}
	}

	return nil
}
