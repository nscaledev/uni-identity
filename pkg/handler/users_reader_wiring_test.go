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

package handler_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/unikorn-cloud/identity/pkg/ids"
	"github.com/unikorn-cloud/identity/pkg/openapi"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

// The organization user list reads each member's User from the cache; the User
// is not in the live store here, so a users client over the live client sees
// the member with no User and fails.
func TestUserListHandlerReadsMemberUsersFromTheCache(t *testing.T) {
	t.Parallel()

	user := wiringUser("user-alice", wiringSubject)

	h := wiringHandler(t, []client.Object{wiringOrganization(), wiringMember("orguser-alice", user.Name)}, []client.Object{user})

	w := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(wiringContext(t), http.MethodGet, "/", nil)

	h.GetApiV1OrganizationsOrganizationIDUsers(w, r, ids.MustParseOrganizationID(wiringOrgID))

	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var result openapi.Users

	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
	require.Len(t, result, 1)
	assert.Equal(t, wiringSubject, result[0].Spec.Subject)
}
