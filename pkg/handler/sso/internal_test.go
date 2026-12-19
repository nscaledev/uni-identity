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
	"testing"

	"github.com/stretchr/testify/require"
)

var errStoreDown = errors.New("store down")

// TestRefusedDefaultGroup pins which errors are a refusal of the default-group
// rule and which are a failed read.
func TestRefusedDefaultGroup(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "group not found", err: fmt.Errorf("%w: x", ErrGroupNotFound), want: true},
		{name: "role unresolved", err: fmt.Errorf("%w: x", ErrRoleUnresolved), want: true},
		{name: "role not read only", err: fmt.Errorf("%w: x", ErrRoleNotReadOnly), want: true},
		{name: "failed read", err: errStoreDown, want: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tt.want, refusedDefaultGroup(tt.err))
		})
	}
}
