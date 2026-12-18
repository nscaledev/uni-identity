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

package v1alpha1_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	unikornv1core "github.com/unikorn-cloud/core/pkg/apis/unikorn/v1alpha1"
	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"

	"sigs.k8s.io/yaml"
)

const organizationSSOCRDPath = "../../../../charts/identity/crds/identity.unikorn-cloud.org_organizationssos.yaml"

// loadOrganizationSSOSchema returns the root schema of the only version of the CRD.
func loadOrganizationSSOSchema(t *testing.T) map[string]any {
	t.Helper()

	data, err := os.ReadFile(organizationSSOCRDPath)
	require.NoError(t, err)

	var crd map[string]any

	require.NoError(t, yaml.Unmarshal(data, &crd))

	versions, ok := crd["spec"].(map[string]any)["versions"].([]any)
	require.True(t, ok)
	require.Len(t, versions, 1)

	schema, ok := versions[0].(map[string]any)["schema"].(map[string]any)["openAPIV3Schema"].(map[string]any)
	require.True(t, ok)

	return schema
}

// loadOrganizationSSOSpecSchema returns the schema of the spec field.
func loadOrganizationSSOSpecSchema(t *testing.T) map[string]any {
	t.Helper()

	schema := loadOrganizationSSOSchema(t)

	spec, ok := schema["properties"].(map[string]any)["spec"].(map[string]any)
	require.True(t, ok)

	return spec
}

func marshalKeys(t *testing.T, v any) map[string]any {
	t.Helper()

	data, err := json.Marshal(v)
	require.NoError(t, err)

	var keys map[string]any

	require.NoError(t, json.Unmarshal(data, &keys))

	return keys
}

func mapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))

	for k := range m {
		keys = append(keys, k)
	}

	return keys
}

func TestOrganizationSSOSpecKeys(t *testing.T) {
	t.Parallel()

	expected := []string{"tags", "connectionID", "connectionName", "state", "defaultGroupID", "sharedWithOrganizationIDs"}

	str := "value"

	full := unikornv1.OrganizationSSOSpec{
		Tags:                      unikornv1core.TagList{{Name: "name", Value: "value"}},
		ConnectionID:              &str,
		ConnectionName:            &str,
		State:                     unikornv1.OrganizationSSOStateEnabled,
		DefaultGroupID:            &str,
		SharedWithOrganizationIDs: []string{str},
	}

	require.ElementsMatch(t, expected, mapKeys(marshalKeys(t, full)))

	spec := loadOrganizationSSOSpecSchema(t)

	properties, ok := spec["properties"].(map[string]any)
	require.True(t, ok)
	require.ElementsMatch(t, expected, mapKeys(properties))
}

func TestOrganizationSSOStateIsRequired(t *testing.T) {
	t.Parallel()

	require.Contains(t, marshalKeys(t, unikornv1.OrganizationSSOSpec{}), "state")

	spec := loadOrganizationSSOSpecSchema(t)

	require.Equal(t, []any{"state"}, spec["required"])
}

func TestOrganizationSSOStateEnum(t *testing.T) {
	t.Parallel()

	spec := loadOrganizationSSOSpecSchema(t)

	state, ok := spec["properties"].(map[string]any)["state"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, []any{"none", "trial", "enabled", "enforced"}, state["enum"])

	require.Equal(t, "none", string(unikornv1.OrganizationSSOStateNone))
	require.Equal(t, "trial", string(unikornv1.OrganizationSSOStateTrial))
	require.Equal(t, "enabled", string(unikornv1.OrganizationSSOStateEnabled))
	require.Equal(t, "enforced", string(unikornv1.OrganizationSSOStateEnforced))
}

// TestOrganizationSSOConnectionIDRule checks that the CRD carries the rule
// that refuses a state other than none without a connection ID, with the same
// condition as the API.
func TestOrganizationSSOConnectionIDRule(t *testing.T) {
	t.Parallel()

	spec := loadOrganizationSSOSpecSchema(t)

	rules := []any{
		map[string]any{
			"rule":    "self.state == 'none' || (has(self.connectionID) && size(self.connectionID) > 0)",
			"message": "connectionID is required when the state is trial, enabled or enforced",
		},
	}

	require.Equal(t, rules, spec["x-kubernetes-validations"])
}
