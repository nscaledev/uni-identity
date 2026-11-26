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
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unikorn-cloud/identity/pkg/handler/sso"
	"github.com/unikorn-cloud/identity/pkg/ids"
)

func TestNameIsDeterministicPerOrganization(t *testing.T) {
	t.Parallel()

	a, err := ids.ParseOrganizationID("2f0e6c3a-1b7d-4c55-9a8e-3d2b1c0a9f87")
	require.NoError(t, err)

	b, err := ids.ParseOrganizationID("9c4d2e1f-0a3b-4c5d-8e7f-6a5b4c3d2e1f")
	require.NoError(t, err)

	first, second := sso.Name(a), sso.Name(a)

	require.Equal(t, first, second)
	require.NotEqual(t, sso.Name(a), sso.Name(b))
	require.Equal(t, sso.Name(a), sso.ID(a).String())

	// UUIDv5 of the organization ID under namespace b1e211f8-e6b9-4119-9020-e5b378aeb3a4, rehashed twice over the raw bytes until the first character is a letter.
	// A change of the namespace or the derivation would orphan every stored record.
	require.Equal(t, "e8bd4829-ef1e-519a-a01d-7bff69d6eaa3", sso.Name(a))
}
