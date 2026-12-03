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
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/unikorn-cloud/core/pkg/constants"
	coreopenapi "github.com/unikorn-cloud/core/pkg/openapi"
	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/identity/pkg/handler"
	handlercommon "github.com/unikorn-cloud/identity/pkg/handler/common"
	"github.com/unikorn-cloud/identity/pkg/ids"
	"github.com/unikorn-cloud/identity/pkg/middleware/authorization"
	"github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/pkg/principal"
	"github.com/unikorn-cloud/identity/pkg/rbac"
	"github.com/unikorn-cloud/identity/pkg/userdb"
	"github.com/unikorn-cloud/identity/pkg/userdb/userdbtest"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

const (
	wiringNamespace = "wiring-namespace"
	wiringOrgID     = "00000000-0000-4000-8000-000000000001"
	wiringOrgNS     = "wiring-org-ns"
	wiringGroupID   = "00000000-0000-4000-8000-000000000002"
	wiringIssuer    = "https://identity.example.com"
	wiringSubject   = "alice@example.com"
)

// wiringHandler returns a Handler over a live client that serves no field
// index, as the API server does for a custom resource, and a cache that serves
// every index.  A handler that gives a reader to the user database or the
// users client MUST give it the cache.  See the userdb README's "Readers"
// section.
func wiringHandler(t *testing.T, live, cache []client.Object) *handler.Handler {
	t.Helper()

	scheme := runtime.NewScheme()
	require.NoError(t, unikornv1.AddToScheme(scheme))

	liveClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(live...).Build()
	cacheClient := userdbtest.NewClientBuilder(scheme).WithObjects(cache...).Build()

	options := &handler.Options{Issuer: handlercommon.IssuerValue{URL: wiringIssuer, Hostname: "identity.example.com"}}

	h, err := handler.New(liveClient, cacheClient, wiringNamespace, nil, nil, userdb.NewUserDatabase(cacheClient, wiringNamespace), nil, options)
	require.NoError(t, err)

	return h
}

func wiringContext(t *testing.T) context.Context {
	t.Helper()

	ctx := authorization.NewContext(t.Context(), &authorization.Info{
		Userinfo: &openapi.Userinfo{Sub: "test-subject"},
	})

	ctx = principal.NewContext(ctx, &principal.Principal{Actor: "test-principal", OrganizationID: wiringOrgID})

	operations := openapi.AclOperations{openapi.Create, openapi.Read, openapi.Update, openapi.Delete}
	endpoints := openapi.AclEndpoints{
		{Name: "identity:groups", Operations: operations},
		{Name: "identity:users", Operations: operations},
	}
	organizations := openapi.AclOrganizationList{{Id: wiringOrgID, Endpoints: &endpoints}}

	return rbac.NewContext(ctx, &openapi.Acl{Organizations: &organizations})
}

func wiringOrganization() *unikornv1.Organization {
	return &unikornv1.Organization{
		ObjectMeta: metav1.ObjectMeta{Namespace: wiringNamespace, Name: wiringOrgID},
		Status:     unikornv1.OrganizationStatus{Namespace: wiringOrgNS},
	}
}

func wiringUser(name, subject string) *unikornv1.User {
	return &unikornv1.User{
		ObjectMeta: metav1.ObjectMeta{Namespace: wiringNamespace, Name: name},
		Spec:       unikornv1.UserSpec{Subject: subject, State: unikornv1.UserStateActive},
	}
}

func wiringMember(name, userName string) *unikornv1.OrganizationUser {
	return &unikornv1.OrganizationUser{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: wiringOrgNS,
			Name:      name,
			Labels: map[string]string{
				constants.OrganizationLabel: wiringOrgID,
				constants.UserLabel:         userName,
			},
		},
		Spec: unikornv1.OrganizationUserSpec{State: unikornv1.UserStateActive},
	}
}

func wiringGroup() *unikornv1.Group {
	return &unikornv1.Group{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: wiringOrgNS,
			Name:      wiringGroupID,
			Labels:    map[string]string{constants.OrganizationLabel: wiringOrgID},
		},
	}
}

// A group save names a member whose User has a random (legacy) name, so it is
// found only through a cache index.  A user database over the live client
// cannot serve that index.
func TestGroupSaveHandlersResolveMembersFromTheCache(t *testing.T) {
	t.Parallel()

	user := wiringUser("legacy-random-name", wiringSubject)
	member := wiringMember("orguser-alice", user.Name)

	body, err := json.Marshal(openapi.GroupWrite{
		Metadata: coreopenapi.ResourceWriteMetadata{Name: "group"},
		Spec: openapi.GroupSpec{
			RoleIDs:           openapi.StringList{},
			ServiceAccountIDs: openapi.StringList{},
			Subjects:          &[]openapi.Subject{{Id: wiringSubject, Issuer: wiringIssuer, Email: ptr.To(wiringSubject)}},
		},
	})
	require.NoError(t, err)

	tests := map[string]func(h *handler.Handler, w http.ResponseWriter, r *http.Request){
		"update": func(h *handler.Handler, w http.ResponseWriter, r *http.Request) {
			h.PutApiV1OrganizationsOrganizationIDGroupsGroupid(w, r, ids.MustParseOrganizationID(wiringOrgID), openapi.GroupidParameter(uuid.MustParse(wiringGroupID)))
		},
		"create": func(h *handler.Handler, w http.ResponseWriter, r *http.Request) {
			h.PostApiV1OrganizationsOrganizationIDGroups(w, r, ids.MustParseOrganizationID(wiringOrgID))
		},
	}

	for name, call := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			h := wiringHandler(t, []client.Object{wiringOrganization(), wiringGroup(), user, member}, []client.Object{user})

			w := httptest.NewRecorder()
			r := httptest.NewRequestWithContext(wiringContext(t), http.MethodPost, "/", bytes.NewReader(body))

			call(h, w, r)

			assert.Less(t, w.Code, http.StatusMultipleChoices, w.Body.String())
		})
	}
}
