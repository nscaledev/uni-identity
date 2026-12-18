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
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/unikorn-cloud/core/pkg/constants"
	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/identity/pkg/handler/sso"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"sigs.k8s.io/yaml"
)

func newRole(displayName string, scopes unikornv1.RoleScopes) unikornv1.Role {
	return unikornv1.Role{
		ObjectMeta: metav1.ObjectMeta{
			Name:   uuid.NewString(),
			Labels: map[string]string{constants.NameLabel: displayName},
		},
		Spec: unikornv1.RoleSpec{Scopes: scopes},
	}
}

func TestValidateDefaultGroupRoles(t *testing.T) {
	t.Parallel()

	allOperations := []unikornv1.Operation{unikornv1.Create, unikornv1.Read, unikornv1.Update, unikornv1.Delete}
	readOnly := []unikornv1.Operation{unikornv1.Read}

	tests := []struct {
		name     string
		role     unikornv1.Role
		messages []string
	}{
		{
			name: "owner role of the organization service",
			role: newRole("public-administrator", unikornv1.RoleScopes{
				Organization: []unikornv1.RoleScope{{Name: "identity:serviceaccounts", Operations: allOperations}},
			}),
			messages: []string{`"public-administrator"`, "identity:serviceaccounts"},
		},
		{
			name: "project scope write only",
			role: newRole("project-cleaner", unikornv1.RoleScopes{
				Organization: []unikornv1.RoleScope{{Name: "identity:organizations", Operations: readOnly}},
				Project:      []unikornv1.RoleScope{{Name: "identity:projects", Operations: []unikornv1.Operation{unikornv1.Read, unikornv1.Delete}}},
			}),
			messages: []string{`"project-cleaner"`, "grants delete on identity:projects at project scope"},
		},
		{
			name: "global write only",
			role: newRole("global-writer", unikornv1.RoleScopes{
				Global:       []unikornv1.RoleScope{{Name: "identity:users", Operations: allOperations}},
				Organization: []unikornv1.RoleScope{{Name: "identity:organizations", Operations: readOnly}},
			}),
		},
		{
			name: "write on an endpoint outside the identity namespace",
			role: newRole("lookalike", unikornv1.RoleScopes{
				Organization: []unikornv1.RoleScope{{Name: "identityx:foo", Operations: []unikornv1.Operation{unikornv1.Create}}},
			}),
			messages: []string{`"lookalike"`, "grants create on identityx:foo at organization scope"},
		},
		{
			name: "read only role named administrator",
			role: newRole("administrator", unikornv1.RoleScopes{
				Organization: []unikornv1.RoleScope{{Name: "identity:organizations", Operations: readOnly}},
			}),
		},
		{
			name: "region write at project scope",
			role: newRole("region-writer", unikornv1.RoleScopes{
				Organization: []unikornv1.RoleScope{{Name: "identity:organizations", Operations: readOnly}},
				Project:      []unikornv1.RoleScope{{Name: "region:networks:v2", Operations: []unikornv1.Operation{unikornv1.Read, unikornv1.Create}}},
			}),
			messages: []string{`"region-writer"`, "grants create on region:networks:v2 at project scope"},
		},
		{
			name: "image write at organization scope",
			role: newRole("image-writer", unikornv1.RoleScopes{
				Organization: []unikornv1.RoleScope{{Name: "region:images", Operations: []unikornv1.Operation{unikornv1.Read, unikornv1.Delete}}},
			}),
			messages: []string{`"image-writer"`, "grants delete on region:images at organization scope"},
		},
		{
			name: "read only on every service",
			role: newRole("everywhere-reader", unikornv1.RoleScopes{
				Organization: []unikornv1.RoleScope{{Name: "identity:organizations", Operations: readOnly}, {Name: "region:images", Operations: readOnly}},
				Project:      []unikornv1.RoleScope{{Name: "region:networks:v2", Operations: readOnly}, {Name: "compute:instances", Operations: readOnly}},
			}),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			err := sso.ValidateDefaultGroupRoles([]unikornv1.Role{test.role})

			if len(test.messages) == 0 {
				require.NoError(t, err)
				return
			}

			require.Error(t, err)
			require.ErrorIs(t, err, sso.ErrRoleNotReadOnly)

			for _, message := range test.messages {
				require.ErrorContains(t, err, message)
			}
		})
	}
}

// endpointOperations mirrors the map-of-lists shape under each scope block of
// the chart values: endpoint name to granted operations.
type endpointOperations map[string][]string

type chartRole struct {
	Scopes struct {
		Global       endpointOperations `json:"global"`
		Organization endpointOperations `json:"organization"`
		Project      endpointOperations `json:"project"`
	} `json:"scopes"`
}

type chartValues struct {
	Roles map[string]chartRole `json:"roles"`
}

func toRoleScopes(in endpointOperations) []unikornv1.RoleScope {
	if len(in) == 0 {
		return nil
	}

	scopes := make([]unikornv1.RoleScope, 0, len(in))

	for name, operations := range in {
		ops := make([]unikornv1.Operation, len(operations))
		for i, operation := range operations {
			ops[i] = unikornv1.Operation(operation)
		}

		scopes = append(scopes, unikornv1.RoleScope{Name: name, Operations: ops})
	}

	return scopes
}

// TestValidateDefaultGroupRolesSeededRoles pins the rule against the roles the
// chart seeds, so a later change to a seeded role fails here.
func TestValidateDefaultGroupRolesSeededRoles(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Clean("../../../charts/identity/values.yaml"))
	require.NoError(t, err)

	var values chartValues

	require.NoError(t, yaml.Unmarshal(raw, &values))

	role := func(key string) unikornv1.Role {
		chart, ok := values.Roles[key]
		require.True(t, ok, "chart role %s is missing", key)

		return newRole(key, unikornv1.RoleScopes{
			Global:       toRoleScopes(chart.Scopes.Global),
			Organization: toRoleScopes(chart.Scopes.Organization),
			Project:      toRoleScopes(chart.Scopes.Project),
		})
	}

	for _, key := range []string{"reader", "auditor"} {
		require.NoError(t, sso.ValidateDefaultGroupRoles([]unikornv1.Role{role(key)}), key)
	}

	// The intended org-service join will add an SSO user to the default group
	// with the authority of org-service, and will accept exactly the groups
	// that pass this rule.
	// The seeded user role writes on region, storage, kubernetes and compute,
	// so the join cannot grant it, and the SSO write refuses it.
	for _, key := range []string{"user", "project-administrator", "administrator"} {
		err := sso.ValidateDefaultGroupRoles([]unikornv1.Role{role(key)})
		require.ErrorIs(t, err, sso.ErrRoleNotReadOnly, key)
		require.ErrorContains(t, err, `"`+key+`"`)
	}

	// The rule inspects every role, not the first.
	err = sso.ValidateDefaultGroupRoles([]unikornv1.Role{role("reader"), role("administrator")})
	require.ErrorIs(t, err, sso.ErrRoleNotReadOnly)
}
