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

package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	"github.com/stretchr/testify/require"

	"github.com/unikorn-cloud/core/pkg/constants"
	coreopenapi "github.com/unikorn-cloud/core/pkg/openapi"
	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/identity/pkg/authz"
	"github.com/unikorn-cloud/identity/pkg/handler/sso"
	"github.com/unikorn-cloud/identity/pkg/ids"
	"github.com/unikorn-cloud/identity/pkg/middleware/authorization"
	"github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/pkg/principal"
	"github.com/unikorn-cloud/identity/pkg/rbac"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

const (
	ssoIdentityNamespace     = "identity"
	ssoOrganizationNamespace = "organization-sso"
	ssoOrganization          = "6f1c2d3e-4a5b-4c6d-8e7f-0a1b2c3d4e5f"
	ssoUnprovisioned         = "7a2b3c4d-5e6f-4a7b-9c8d-1e2f3a4b5c6d"
	ssoUnknownOrganization   = "9e8d7c6b-5a4f-4e3d-8c2b-1a0f9e8d7c6b"
	ssoUserGroup             = "3c9d8e7f-6a5b-4c3d-8e2f-1a0b9c8d7e6f"
	ssoAdministratorGroup    = "4d0e9f8a-7b6c-4d5e-9f3a-2b1c0d9e8f7a"
	ssoDanglingGroup         = "5a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
	ssoMissingGroup          = "8b7a6c5d-4e3f-4a2b-9c1d-0e9f8a7b6c5d"
	ssoUserRole              = "5e1f0a9b-8c7d-4e6f-8a4b-3c2d1e0f9a8b"
	ssoAdministratorRole     = "6f2a1b0c-9d8e-4f7a-9b5c-4d3e2f1a0b9c"
	ssoMissingRole           = "0c9b8a7d-6e5f-4a3b-8c2d-1e0f9a8b7c6d"
	ssoEndpointName          = "identity:organizations/sso"

	ssoOtherOrganization          = "3b4c5d6e-7f8a-4b9c-8d0e-1f2a3b4c5d6f"
	ssoOtherOrganizationNamespace = "organization-sso-other"
	ssoRegionWriterGroup          = "1f2e3d4c-5b6a-4978-8a9b-0c1d2e3f4a5b"
	ssoForeignGroup               = "2a3b4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6e"
	ssoRegionWriterRole           = "7a8b9c0d-1e2f-4a3b-8c4d-5e6f7a8b9c0e"
)

// errSSOStoreUnavailable is the failure that the interceptors inject.
var errSSOStoreUnavailable = errors.New("store unavailable")

// ssoCaller names who reaches the handler.
type ssoCaller int

const (
	// ssoImpersonated is org-service impersonating alice.
	ssoImpersonated ssoCaller = iota
	// ssoSystemAccount is org-service on its own authority.
	ssoSystemAccount
	// ssoDirectUser is alice calling identity directly with a bearer token.
	ssoDirectUser
	// ssoImpersonatedServiceAccount is org-service impersonating a service
	// account.
	ssoImpersonatedServiceAccount
)

func ssoString(s string) *string {
	return &s
}

func ssoOrganizationID(t *testing.T, id string) ids.OrganizationID {
	t.Helper()

	organizationID, err := ids.ParseOrganizationID(id)
	require.NoError(t, err)

	return organizationID
}

func ssoGroupID(t *testing.T, id string) *openapi.GroupId {
	t.Helper()

	groupID, err := ids.ParseGroupID(id)
	require.NoError(t, err)

	return &groupID
}

// ssoGlobalACL grants operations on one endpoint at global scope, as a grant
// that cascades to every organization does.
func ssoGlobalACL(endpoint string, operations ...openapi.AclOperation) *openapi.Acl {
	return &openapi.Acl{
		Global: &openapi.AclEndpoints{
			{Name: endpoint, Operations: operations},
		},
	}
}

func ssoFullACL() *openapi.Acl {
	return ssoGlobalACL(ssoEndpointName, openapi.Create, openapi.Read, openapi.Update, openapi.Delete)
}

// ssoOrganizationACL grants every operation on the SSO endpoint at the scope of
// one organization only.
func ssoOrganizationACL(organization string) *openapi.Acl {
	endpoints := openapi.AclEndpoints{{Name: ssoEndpointName, Operations: openapi.AclOperations{openapi.Create, openapi.Read, openapi.Update, openapi.Delete}}}

	return &openapi.Acl{Organizations: &openapi.AclOrganizationList{{Id: organization, Endpoints: &endpoints}}}
}

// ssoOtherACL grants every operation on an endpoint that is not the SSO one.
func ssoOtherACL() *openapi.Acl {
	return ssoGlobalACL("identity:organizations", openapi.Create, openapi.Read, openapi.Update, openapi.Delete)
}

func ssoContext(t *testing.T, caller ssoCaller, acl *openapi.Acl) (context.Context, *authz.Recorder) {
	t.Helper()

	recorder := &authz.Recorder{}
	ctx := authz.NewContext(rbac.NewContext(t.Context(), acl), recorder)

	switch caller {
	case ssoImpersonated:
		ctx = authorization.NewContext(ctx, &authorization.Info{SystemAccount: true, Userinfo: &openapi.Userinfo{Sub: "org-service"}})
		ctx = principal.NewContext(ctx, &principal.Principal{Type: openapi.User, Actor: "alice@example.com"})
		ctx = principal.NewImpersonateContext(ctx)
	case ssoSystemAccount:
		ctx = authorization.NewContext(ctx, &authorization.Info{SystemAccount: true, Userinfo: &openapi.Userinfo{Sub: "org-service"}})
	case ssoDirectUser:
		ctx = authorization.NewContext(ctx, &authorization.Info{Userinfo: &openapi.Userinfo{Sub: "alice@example.com"}})
		ctx = principal.NewContext(ctx, &principal.Principal{Type: openapi.User, Actor: "alice@example.com"})
	case ssoImpersonatedServiceAccount:
		ctx = authorization.NewContext(ctx, &authorization.Info{SystemAccount: true, Userinfo: &openapi.Userinfo{Sub: "org-service"}})
		ctx = principal.NewContext(ctx, &principal.Principal{Type: openapi.Service, Actor: "robot"})
		ctx = principal.NewImpersonateContext(ctx)
	}

	return ctx, recorder
}

func ssoRole(id, displayName string, scopes unikornv1.RoleScopes) *unikornv1.Role {
	return &unikornv1.Role{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ssoIdentityNamespace,
			Name:      id,
			Labels:    map[string]string{constants.NameLabel: displayName},
		},
		Spec: unikornv1.RoleSpec{Scopes: scopes},
	}
}

func ssoGroup(id string, roleIDs ...string) *unikornv1.Group {
	return &unikornv1.Group{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ssoOrganizationNamespace,
			Name:      id,
			Labels: map[string]string{
				constants.NameLabel:         "group-" + id[:8],
				constants.OrganizationLabel: ssoOrganization,
			},
		},
		Spec: unikornv1.GroupSpec{RoleIDs: roleIDs},
	}
}

// ssoForeignGroupObject is a group with a read-only role in another
// organization: only its organization makes it unfit as a default group.
func ssoForeignGroupObject() *unikornv1.Group {
	group := ssoGroup(ssoForeignGroup, ssoUserRole)
	group.Namespace = ssoOtherOrganizationNamespace
	group.Labels[constants.OrganizationLabel] = ssoOtherOrganization

	return group
}

// ssoObjects is the fixture estate: a provisioned and an unprovisioned
// organization, a reader, an administrator and a region writer role, four groups
// of the organization and one group of another organization.
func ssoObjects() []client.Object {
	return []client.Object{
		&unikornv1.Organization{
			ObjectMeta: metav1.ObjectMeta{Namespace: ssoIdentityNamespace, Name: ssoOrganization},
			Status:     unikornv1.OrganizationStatus{Namespace: ssoOrganizationNamespace},
		},
		&unikornv1.Organization{
			ObjectMeta: metav1.ObjectMeta{Namespace: ssoIdentityNamespace, Name: ssoUnprovisioned},
		},
		ssoRole(ssoUserRole, "reader", unikornv1.RoleScopes{
			Organization: []unikornv1.RoleScope{{Name: "identity:organizations", Operations: []unikornv1.Operation{unikornv1.Read}}},
			Project:      []unikornv1.RoleScope{{Name: "identity:projects", Operations: []unikornv1.Operation{unikornv1.Read}}},
		}),
		ssoRole(ssoAdministratorRole, "administrator", unikornv1.RoleScopes{
			Organization: []unikornv1.RoleScope{{Name: "identity:users", Operations: []unikornv1.Operation{unikornv1.Create, unikornv1.Read, unikornv1.Update, unikornv1.Delete}}},
		}),
		ssoRole(ssoRegionWriterRole, "region-writer", unikornv1.RoleScopes{
			Organization: []unikornv1.RoleScope{{Name: "identity:organizations", Operations: []unikornv1.Operation{unikornv1.Read}}},
			Project:      []unikornv1.RoleScope{{Name: "region:networks:v2", Operations: []unikornv1.Operation{unikornv1.Create, unikornv1.Read, unikornv1.Update, unikornv1.Delete}}},
		}),
		ssoGroup(ssoUserGroup, ssoUserRole),
		ssoGroup(ssoAdministratorGroup, ssoAdministratorRole),
		ssoGroup(ssoDanglingGroup, ssoMissingRole),
		ssoGroup(ssoRegionWriterGroup, ssoRegionWriterRole),
		ssoForeignGroupObject(),
	}
}

// newSSOHandler returns a handler over a fake store, and the store itself so a
// test can read what the handler wrote without the interceptor.
func newSSOHandler(t *testing.T, funcs *interceptor.Funcs, objects ...client.Object) (*Handler, client.Client) {
	t.Helper()

	scheme := runtime.NewScheme()
	require.NoError(t, unikornv1.AddToScheme(scheme))

	store := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build()

	var cli client.Client = store

	if funcs != nil {
		cli = interceptor.NewClient(store, *funcs)
	}

	return &Handler{client: cli, namespace: ssoIdentityNamespace}, store
}

func ssoRequest(ctx context.Context, t *testing.T, method string, body *openapi.OrganizationSSOWrite) (*httptest.ResponseRecorder, *http.Request) {
	t.Helper()

	var reader io.Reader = http.NoBody

	if body != nil {
		data, err := json.Marshal(body)
		require.NoError(t, err)

		reader = bytes.NewReader(data)
	}

	r := httptest.NewRequestWithContext(ctx, method, "/api/v1/organizations/"+ssoOrganization+"/sso", reader)
	r.Header.Set("Content-Type", "application/json")

	return httptest.NewRecorder(), r
}

// ssoCall runs one route as one caller and returns the response and the audit
// recorder of that call.  A PUT or a DELETE sends the entity tag of the stored
// record, as a caller that has just read it.
func ssoCall(t *testing.T, h *Handler, caller ssoCaller, acl *openapi.Acl, method, organization string, body *openapi.OrganizationSSOWrite) (*httptest.ResponseRecorder, *authz.Recorder) {
	t.Helper()

	return ssoCallTag(t, h, caller, acl, method, organization, ssoFreshTag(t, h, organization), body)
}

// ssoCallTag is ssoCall with an explicit If-Match value for a PUT or a DELETE.
func ssoCallTag(t *testing.T, h *Handler, caller ssoCaller, acl *openapi.Acl, method, organization, ifMatch string, body *openapi.OrganizationSSOWrite) (*httptest.ResponseRecorder, *authz.Recorder) {
	t.Helper()

	ctx, recorder := ssoContext(t, caller, acl)
	w, r := ssoRequest(ctx, t, method, body)
	organizationID := ssoOrganizationID(t, organization)

	switch method {
	case http.MethodGet:
		h.GetApiV1OrganizationsOrganizationIDSso(w, r, organizationID)
	case http.MethodPost:
		h.PostApiV1OrganizationsOrganizationIDSso(w, r, organizationID)
	case http.MethodPut:
		h.PutApiV1OrganizationsOrganizationIDSso(w, r, organizationID, openapi.PutApiV1OrganizationsOrganizationIDSsoParams{IfMatch: ifMatch})
	case http.MethodDelete:
		h.DeleteApiV1OrganizationsOrganizationIDSso(w, r, organizationID, openapi.DeleteApiV1OrganizationsOrganizationIDSsoParams{IfMatch: ifMatch})
	default:
		t.Fatalf("unsupported method %s", method)
	}

	return w, recorder
}

// ssoFreshTag is the entity tag of the stored record of an organization, or an
// empty string when it has none.
func ssoFreshTag(t *testing.T, h *Handler, organization string) string {
	t.Helper()

	record := &unikornv1.OrganizationSSO{}

	err := h.client.Get(t.Context(), client.ObjectKey{Namespace: ssoOrganizationNamespace, Name: sso.Name(ssoOrganizationID(t, organization))}, record)
	if kerrors.IsNotFound(err) {
		return ""
	}

	require.NoError(t, err)

	return sso.ETag(record)
}

// ssoLabels are the labels that identity sets on the record of the test
// organization.
func ssoLabels() map[string]string {
	return map[string]string{
		constants.NameLabel:         "sso",
		constants.OrganizationLabel: ssoOrganization,
	}
}

// ssoRecord is a stored trial record of the test organization with UID uid-1
// at generation 3, so its entity tag is "uid-1/3".  The fake client sets
// neither by itself.
func ssoRecord(t *testing.T, labels map[string]string) *unikornv1.OrganizationSSO {
	t.Helper()

	return &unikornv1.OrganizationSSO{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:  ssoOrganizationNamespace,
			Name:       sso.Name(ssoOrganizationID(t, ssoOrganization)),
			UID:        "uid-1",
			Generation: 3,
			Labels:     labels,
		},
		Spec: unikornv1.OrganizationSSOSpec{
			State:        unikornv1.OrganizationSSOStateTrial,
			ConnectionID: ssoString("con_1"),
		},
	}
}

// ssoOtherRecord is a stored record of the other organization, with the
// labels that identity sets.
func ssoOtherRecord(state unikornv1.OrganizationSSOState, connectionID string) *unikornv1.OrganizationSSO {
	return &unikornv1.OrganizationSSO{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ssoOtherOrganizationNamespace,
			Name:      sso.Name(ids.MustParseOrganizationID(ssoOtherOrganization)),
			Labels: map[string]string{
				constants.NameLabel:         "sso",
				constants.OrganizationLabel: ssoOtherOrganization,
			},
		},
		Spec: unikornv1.OrganizationSSOSpec{
			State:        state,
			ConnectionID: ssoString(connectionID),
		},
	}
}

// ssoConnection reads the reach of the connection from a GET of the test
// organization.
func ssoConnection(t *testing.T, h *Handler) openapi.OrganizationSSOConnection {
	t.Helper()

	w, _ := ssoCall(t, h, ssoSystemAccount, ssoFullACL(), http.MethodGet, ssoOrganization, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	out := ssoRead(t, w)
	require.NotNil(t, out.Status)

	return out.Status.Connection
}

// ssoServed is one served organization of the reach.
func ssoServed(t *testing.T, organization string, state openapi.OrganizationSSOState) openapi.OrganizationSSOServedOrganization {
	t.Helper()

	return openapi.OrganizationSSOServedOrganization{Id: ssoOrganizationID(t, organization), State: state}
}

func ssoRead(t *testing.T, w *httptest.ResponseRecorder) openapi.OrganizationSSORead {
	t.Helper()

	var out openapi.OrganizationSSORead

	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))

	return out
}

func ssoError(t *testing.T, w *httptest.ResponseRecorder) coreopenapi.Error {
	t.Helper()

	var out coreopenapi.Error

	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))

	return out
}

func ssoStored(t *testing.T, store client.Client) (*unikornv1.OrganizationSSO, error) {
	t.Helper()

	record := &unikornv1.OrganizationSSO{}
	err := store.Get(t.Context(), client.ObjectKey{Namespace: ssoOrganizationNamespace, Name: sso.Name(ssoOrganizationID(t, ssoOrganization))}, record)

	return record, err
}

func ssoTrial(connectionID string) *openapi.OrganizationSSOWrite {
	return &openapi.OrganizationSSOWrite{
		Spec: openapi.OrganizationSSOSpec{
			State:        openapi.OrganizationSSOStateTrial,
			ConnectionId: ssoString(connectionID),
		},
	}
}

// ssoPrimary returns the one primary decision of a call.
func ssoPrimary(t *testing.T, recorder *authz.Recorder) authz.Decision {
	t.Helper()

	primaries := authz.Primaries(recorder.Decisions())
	require.Len(t, primaries, 1)

	return primaries[0]
}

// ssoCreate creates the record as the organization service would.
func ssoCreate(t *testing.T, h *Handler, body *openapi.OrganizationSSOWrite) {
	t.Helper()

	w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPost, ssoOrganization, body)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
}

// ssoRequireError asserts a status and the error code of a body that decodes whole, so a second JSON value after the first fails.
func ssoRequireError(t *testing.T, w *httptest.ResponseRecorder, status int, code coreopenapi.ErrorError) coreopenapi.Error {
	t.Helper()

	require.Equal(t, status, w.Code, w.Body.String())

	out := ssoError(t, w)
	require.Equal(t, code, out.Error)

	return out
}

func ssoRequireNoRecord(t *testing.T, store client.Client) {
	t.Helper()

	_, err := ssoStored(t, store)
	require.True(t, kerrors.IsNotFound(err), "expected no stored record, got %v", err)
}

func ssoRequireConnection(t *testing.T, store client.Client, connectionID string) {
	t.Helper()

	record, err := ssoStored(t, store)
	require.NoError(t, err)
	require.NotNil(t, record.Spec.ConnectionID)
	require.Equal(t, connectionID, *record.Spec.ConnectionID)
}

func TestSSOGet(t *testing.T) {
	t.Parallel()

	t.Run("When the record exists it returns the full record uncached", func(t *testing.T) {
		t.Parallel()

		h, _ := newSSOHandler(t, nil, ssoObjects()...)
		ssoCreate(t, h, &openapi.OrganizationSSOWrite{
			Spec: openapi.OrganizationSSOSpec{
				State:          openapi.OrganizationSSOStateEnabled,
				ConnectionId:   ssoString("con_1"),
				ConnectionName: ssoString("corp"),
				DefaultGroupId: ssoGroupID(t, ssoUserGroup),
			},
		})

		w, recorder := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodGet, ssoOrganization, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		require.Equal(t, "no-cache", w.Header().Get("Cache-Control"))
		require.Empty(t, authz.Primaries(recorder.Decisions()))

		out := ssoRead(t, w)
		require.Equal(t, sso.Name(ssoOrganizationID(t, ssoOrganization)), out.Metadata.Id)
		require.Equal(t, ssoOrganization, out.Metadata.OrganizationId)
		require.Equal(t, openapi.OrganizationSSOStateEnabled, out.Spec.State)
		require.Equal(t, ssoString("con_1"), out.Spec.ConnectionId)
		require.Equal(t, ssoString("corp"), out.Spec.ConnectionName)
		require.Equal(t, ssoGroupID(t, ssoUserGroup), out.Spec.DefaultGroupId)
	})

	t.Run("When the stored default group ID is not a group ID it returns a server error", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, nil, ssoObjects()...)
		ssoCreate(t, h, ssoTrial("con_1"))

		// Only a direct write of the CRD can store such a value: the API
		// validates the group ID on every write.
		record, err := ssoStored(t, store)
		require.NoError(t, err)

		record.Spec.DefaultGroupID = ssoString("not-a-group-id")
		require.NoError(t, store.Update(t.Context(), record))

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodGet, ssoOrganization, nil)
		ssoRequireError(t, w, http.StatusInternalServerError, coreopenapi.ServerError)
	})

	t.Run("When the grant is on the organization only it returns the record", func(t *testing.T) {
		t.Parallel()

		h, _ := newSSOHandler(t, nil, ssoObjects()...)
		ssoCreate(t, h, ssoTrial("con_1"))

		w, _ := ssoCall(t, h, ssoImpersonated, ssoOrganizationACL(ssoOrganization), http.MethodGet, ssoOrganization, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		require.Equal(t, ssoString("con_1"), ssoRead(t, w).Spec.ConnectionId)
	})

	t.Run("When the caller holds only read it returns the record", func(t *testing.T) {
		t.Parallel()

		h, _ := newSSOHandler(t, nil, ssoObjects()...)
		ssoCreate(t, h, ssoTrial("con_1"))

		w, _ := ssoCall(t, h, ssoImpersonated, ssoGlobalACL(ssoEndpointName, openapi.Read), http.MethodGet, ssoOrganization, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		require.Equal(t, ssoString("con_1"), ssoRead(t, w).Spec.ConnectionId)
	})

	t.Run("When the organization service calls on its own authority it returns the record", func(t *testing.T) {
		t.Parallel()

		h, _ := newSSOHandler(t, nil, ssoObjects()...)
		ssoCreate(t, h, ssoTrial("con_1"))

		w, _ := ssoCall(t, h, ssoSystemAccount, ssoFullACL(), http.MethodGet, ssoOrganization, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		require.Equal(t, ssoString("con_1"), ssoRead(t, w).Spec.ConnectionId)
	})

	t.Run("When the scope is not granted it refuses without the record", func(t *testing.T) {
		t.Parallel()

		h, _ := newSSOHandler(t, nil, ssoObjects()...)
		ssoCreate(t, h, ssoTrial("con_1"))

		w, _ := ssoCall(t, h, ssoImpersonated, ssoOtherACL(), http.MethodGet, ssoOrganization, nil)
		ssoRequireError(t, w, http.StatusForbidden, coreopenapi.Forbidden)
		require.NotContains(t, w.Body.String(), "spec")
	})

	t.Run("When a user calls directly it refuses without the record", func(t *testing.T) {
		t.Parallel()

		h, _ := newSSOHandler(t, nil, ssoObjects()...)
		ssoCreate(t, h, ssoTrial("con_1"))

		w, _ := ssoCall(t, h, ssoDirectUser, ssoFullACL(), http.MethodGet, ssoOrganization, nil)
		ssoRequireError(t, w, http.StatusForbidden, coreopenapi.Forbidden)
		require.NotContains(t, w.Body.String(), "spec")
	})

	t.Run("When no record exists it returns not found", func(t *testing.T) {
		t.Parallel()

		h, _ := newSSOHandler(t, nil, ssoObjects()...)

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodGet, ssoOrganization, nil)
		ssoRequireError(t, w, http.StatusNotFound, coreopenapi.NotFound)
	})
}

func TestSSOUnprovisionedOrganization(t *testing.T) {
	t.Parallel()

	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		t.Run("When the organization is not provisioned "+method+" returns not found", func(t *testing.T) {
			t.Parallel()

			// A real API server refuses every namespaced read with an empty
			// namespace, the group read of the default-group check included,
			// where the fake reports not found.  So the handler must not send
			// one.
			h, _ := newSSOHandler(t, &interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if key.Namespace == "" {
						return errSSOStoreUnavailable
					}

					return c.Get(ctx, key, obj, opts...)
				},
				Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
					if obj.GetNamespace() == "" {
						return errSSOStoreUnavailable
					}

					return c.Delete(ctx, obj, opts...)
				},
			}, ssoObjects()...)

			var body *openapi.OrganizationSSOWrite

			if method == http.MethodPut {
				body = ssoTrial("con_1")
				body.Spec.DefaultGroupId = ssoGroupID(t, ssoUserGroup)
			}

			w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), method, ssoUnprovisioned, body)
			ssoRequireError(t, w, http.StatusNotFound, coreopenapi.NotFound)
		})
	}
}

func TestSSOWriteScope(t *testing.T) {
	t.Parallel()

	t.Run("When the grant is on the organization only it admits every write on that organization", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, nil, ssoObjects()...)
		acl := ssoOrganizationACL(ssoOrganization)

		w, _ := ssoCall(t, h, ssoImpersonated, acl, http.MethodPost, ssoOrganization, ssoTrial("con_1"))
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

		w, _ = ssoCall(t, h, ssoImpersonated, acl, http.MethodPut, ssoOrganization, ssoTrial("con_2"))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		ssoRequireConnection(t, store, "con_2")

		w, _ = ssoCall(t, h, ssoImpersonated, acl, http.MethodDelete, ssoOrganization, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		ssoRequireNoRecord(t, store)
	})
}

// ssoRefusedWrites runs POST, PUT and DELETE as one caller and asserts that each
// is refused with a 403 whose whole body decodes as one error, and leaves the store as it was.
func ssoRefusedWrites(t *testing.T, caller ssoCaller, acl *openapi.Acl) {
	t.Helper()

	t.Run("POST creates nothing", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, nil, ssoObjects()...)

		w, _ := ssoCall(t, h, caller, acl, http.MethodPost, ssoOrganization, ssoTrial("con_1"))
		ssoRequireError(t, w, http.StatusForbidden, coreopenapi.Forbidden)
		ssoRequireNoRecord(t, store)
	})

	t.Run("PUT keeps the connection", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, nil, ssoObjects()...)
		ssoCreate(t, h, ssoTrial("con_1"))

		w, _ := ssoCall(t, h, caller, acl, http.MethodPut, ssoOrganization, ssoTrial("con_2"))
		ssoRequireError(t, w, http.StatusForbidden, coreopenapi.Forbidden)
		ssoRequireConnection(t, store, "con_1")
	})

	t.Run("DELETE keeps the record", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, nil, ssoObjects()...)
		ssoCreate(t, h, ssoTrial("con_1"))

		w, _ := ssoCall(t, h, caller, acl, http.MethodDelete, ssoOrganization, nil)
		ssoRequireError(t, w, http.StatusForbidden, coreopenapi.Forbidden)
		ssoRequireConnection(t, store, "con_1")
	})
}

func TestSSOWriteRefusals(t *testing.T) {
	t.Parallel()

	t.Run("When the SSO scope is not granted", func(t *testing.T) {
		t.Parallel()

		ssoRefusedWrites(t, ssoImpersonated, ssoOtherACL())
	})

	t.Run("When the organization service writes on its own authority", func(t *testing.T) {
		t.Parallel()

		ssoRefusedWrites(t, ssoSystemAccount, ssoFullACL())
	})

	t.Run("When a user writes directly", func(t *testing.T) {
		t.Parallel()

		ssoRefusedWrites(t, ssoDirectUser, ssoFullACL())
	})
}

func TestSSORefusedCallerKeepsItsDecision(t *testing.T) {
	t.Parallel()

	id := sso.ID(ssoOrganizationID(t, ssoOrganization))

	operations := map[string]authz.Operation{
		http.MethodPost:   authz.Create,
		http.MethodPut:    authz.Update,
		http.MethodDelete: authz.Delete,
	}

	for _, caller := range []ssoCaller{ssoDirectUser, ssoSystemAccount} {
		for method, operation := range operations {
			t.Run("When the guard refuses "+method+" the scope decision is recorded as allowed", func(t *testing.T) {
				t.Parallel()

				h, _ := newSSOHandler(t, nil, ssoObjects()...)
				ssoCreate(t, h, ssoTrial("con_1"))

				w, recorder := ssoCall(t, h, caller, ssoFullACL(), method, ssoOrganization, ssoTrial("con_2"))
				ssoRequireError(t, w, http.StatusForbidden, coreopenapi.Forbidden)

				decision := ssoPrimary(t, recorder)
				require.Equal(t, operation, decision.Operation)
				require.Equal(t, id, decision.ObjectID)
				require.True(t, decision.Allowed)
			})
		}
	}
}

func TestSSOGetConnection(t *testing.T) {
	t.Parallel()

	t.Run("When only the organization names the connection the GET serves the organization", func(t *testing.T) {
		t.Parallel()

		h, _ := newSSOHandler(t, nil, ssoObjects()...)
		ssoCreate(t, h, ssoTrial("con_1"))

		connection := ssoConnection(t, h)
		require.Equal(t, openapi.On, connection.State)
		require.Equal(t, openapi.OrganizationSSOServedOrganizations{ssoServed(t, ssoOrganization, openapi.OrganizationSSOStateTrial)}, connection.Organizations)
	})

	t.Run("When a served organization label is not an organization ID the GET returns a server error", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, nil, ssoObjects()...)
		ssoCreate(t, h, ssoTrial("con_1"))

		// The records are written directly to the store, bypassing the
		// validation of the API. The record that the GET reads loses its
		// organization label, so the owner is another record that names the
		// same connection, and a third record carries the invalid label.
		record, err := ssoStored(t, store)
		require.NoError(t, err)

		delete(record.Labels, constants.OrganizationLabel)
		require.NoError(t, store.Update(t.Context(), record))

		const invalid = "not-an-organization-id"

		connectionID := "con_1"

		owner := &unikornv1.OrganizationSSO{
			ObjectMeta: metav1.ObjectMeta{Namespace: ssoOtherOrganizationNamespace, Name: "owner", Labels: map[string]string{constants.OrganizationLabel: ssoOrganization}},
			Spec: unikornv1.OrganizationSSOSpec{
				State:                     unikornv1.OrganizationSSOStateTrial,
				ConnectionID:              &connectionID,
				SharedWithOrganizationIDs: []string{invalid},
			},
		}
		require.NoError(t, store.Create(t.Context(), owner))

		attached := &unikornv1.OrganizationSSO{
			ObjectMeta: metav1.ObjectMeta{Namespace: ssoIdentityNamespace, Name: "attached", Labels: map[string]string{constants.OrganizationLabel: invalid}},
			Spec: unikornv1.OrganizationSSOSpec{
				State:        unikornv1.OrganizationSSOStateTrial,
				ConnectionID: &connectionID,
			},
		}
		require.NoError(t, store.Create(t.Context(), attached))

		w, _ := ssoCall(t, h, ssoSystemAccount, ssoFullACL(), http.MethodGet, ssoOrganization, nil)
		ssoRequireError(t, w, http.StatusInternalServerError, coreopenapi.ServerError)
	})

	for _, caller := range []struct {
		name   string
		caller ssoCaller
	}{
		{name: "a user", caller: ssoImpersonated},
		{name: "a service account", caller: ssoImpersonatedServiceAccount},
	} {
		t.Run("When the GET impersonates "+caller.name+" it returns the record with no status and lists no records", func(t *testing.T) {
			t.Parallel()

			// A failing list shows that the GET does not read the
			// records of other organizations.
			funcs := &interceptor.Funcs{
				List: func(ctx context.Context, cli client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					if _, ok := list.(*unikornv1.OrganizationSSOList); ok {
						return errSSOStoreUnavailable
					}

					return cli.List(ctx, list, opts...)
				},
			}

			h, _ := newSSOHandler(t, funcs, append(ssoObjects(), ssoOtherRecord(unikornv1.OrganizationSSOStateEnabled, "con_1"))...)

			shared := ssoTrial("con_1")
			shared.Spec.SharedWithOrganizationIDs = &[]openapi.OrganizationId{ssoOrganizationID(t, ssoOtherOrganization)}
			ssoCreate(t, h, shared)

			w, _ := ssoCall(t, h, caller.caller, ssoFullACL(), http.MethodGet, ssoOrganization, nil)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			require.NotContains(t, w.Body.String(), `"status"`)

			out := ssoRead(t, w)
			require.Nil(t, out.Status)
			require.Equal(t, ssoString("con_1"), out.Spec.ConnectionId)
			require.Equal(t, &[]openapi.OrganizationId{ssoOrganizationID(t, ssoOtherOrganization)}, out.Spec.SharedWithOrganizationIDs)
		})
	}

	t.Run("When the owner changes the consent list the next GET follows it", func(t *testing.T) {
		t.Parallel()

		h, _ := newSSOHandler(t, nil, append(ssoObjects(), ssoOtherRecord(unikornv1.OrganizationSSOStateEnabled, "con_1"))...)

		shared := ssoTrial("con_1")
		shared.Spec.SharedWithOrganizationIDs = &[]openapi.OrganizationId{ssoOrganizationID(t, ssoOtherOrganization)}
		ssoCreate(t, h, shared)

		both := openapi.OrganizationSSOServedOrganizations{
			ssoServed(t, ssoOrganization, openapi.OrganizationSSOStateTrial),
			ssoServed(t, ssoOtherOrganization, openapi.OrganizationSSOStateEnabled),
		}

		require.Equal(t, both, ssoConnection(t, h).Organizations)

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPut, ssoOrganization, ssoTrial("con_1"))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		require.Equal(t, openapi.OrganizationSSOServedOrganizations{ssoServed(t, ssoOrganization, openapi.OrganizationSSOStateTrial)}, ssoConnection(t, h).Organizations)

		w, _ = ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPut, ssoOrganization, shared)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		require.Equal(t, both, ssoConnection(t, h).Organizations)
	})

	t.Run("When another organization names the connection without consent the GET does not serve it", func(t *testing.T) {
		t.Parallel()

		h, _ := newSSOHandler(t, nil, append(ssoObjects(), ssoOtherRecord(unikornv1.OrganizationSSOStateTrial, "con_1"))...)
		ssoCreate(t, h, ssoTrial("con_1"))

		var lines []string

		logger := funcr.NewJSON(func(obj string) { lines = append(lines, obj) }, funcr.Options{})

		ctx, _ := ssoContext(t, ssoSystemAccount, ssoFullACL())
		w, r := ssoRequest(log.IntoContext(ctx, logger), t, http.MethodGet, nil)
		h.GetApiV1OrganizationsOrganizationIDSso(w, r, ssoOrganizationID(t, ssoOrganization))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		out := ssoRead(t, w)
		require.NotNil(t, out.Status)
		require.Equal(t, openapi.On, out.Status.Connection.State)
		require.Equal(t, openapi.OrganizationSSOServedOrganizations{ssoServed(t, ssoOrganization, openapi.OrganizationSSOStateTrial)}, out.Status.Connection.Organizations)

		var unconsented []map[string]any

		for _, line := range lines {
			var entry map[string]any

			require.NoError(t, json.Unmarshal([]byte(line), &entry))

			if entry["msg"] == "SSO record names the connection of the path organization, which does not list it" {
				unconsented = append(unconsented, entry)
			}
		}

		require.Len(t, unconsented, 1)
		require.EqualValues(t, 0, unconsented[0]["level"])
		require.Equal(t, ssoOrganizationID(t, ssoOrganization).String(), unconsented[0]["pathOrganizationID"])
		require.Equal(t, "con_1", unconsented[0]["connectionID"])
		require.Equal(t, ssoOrganizationID(t, ssoOtherOrganization).String(), unconsented[0]["organizationID"])
	})

	t.Run("When the record has the state none the connection is off with an empty list", func(t *testing.T) {
		t.Parallel()

		h, _ := newSSOHandler(t, nil, append(ssoObjects(), ssoOtherRecord(unikornv1.OrganizationSSOStateTrial, "con_1"))...)

		none := ssoTrial("con_1")
		none.Spec.State = openapi.OrganizationSSOStateNone
		none.Spec.SharedWithOrganizationIDs = &[]openapi.OrganizationId{ssoOrganizationID(t, ssoOtherOrganization)}
		ssoCreate(t, h, none)

		w, _ := ssoCall(t, h, ssoSystemAccount, ssoFullACL(), http.MethodGet, ssoOrganization, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		require.Contains(t, w.Body.String(), `"organizations":[]`)

		connection := ssoRead(t, w).Status.Connection
		require.Equal(t, openapi.Off, connection.State)
		require.Empty(t, connection.Organizations)
	})

	t.Run("When a write returns the record it carries no status", func(t *testing.T) {
		t.Parallel()

		h, _ := newSSOHandler(t, nil, ssoObjects()...)

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPost, ssoOrganization, ssoTrial("con_1"))
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		require.Nil(t, ssoRead(t, w).Status)
	})

	t.Run("When the list of records fails the GET returns a server error", func(t *testing.T) {
		t.Parallel()

		funcs := &interceptor.Funcs{
			List: func(ctx context.Context, cli client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, ok := list.(*unikornv1.OrganizationSSOList); ok {
					return errSSOStoreUnavailable
				}

				return cli.List(ctx, list, opts...)
			},
		}

		h, _ := newSSOHandler(t, funcs, ssoObjects()...)
		ssoCreate(t, h, ssoTrial("con_1"))

		w, _ := ssoCall(t, h, ssoSystemAccount, ssoFullACL(), http.MethodGet, ssoOrganization, nil)
		ssoRequireError(t, w, http.StatusInternalServerError, coreopenapi.ServerError)
	})
}

func TestSSOGetScopeCheckRunsBeforeGuard(t *testing.T) {
	t.Parallel()

	t.Run("When a caller fails the scope check and the guard on GET it gets the scope check refusal", func(t *testing.T) {
		t.Parallel()

		h, _ := newSSOHandler(t, nil, ssoObjects()...)

		w, _ := ssoCall(t, h, ssoDirectUser, ssoOtherACL(), http.MethodGet, ssoOrganization, nil)
		out := ssoRequireError(t, w, http.StatusForbidden, coreopenapi.Forbidden)
		require.Contains(t, out.ErrorDescription, "operation is not allowed by rbac")
		require.Contains(t, out.ErrorDescription, ssoEndpointName)
		require.NotContains(t, out.ErrorDescription, "the SSO API admits only")
	})
}

func TestSSOCreate(t *testing.T) {
	t.Parallel()

	t.Run("When the organization is not provisioned it returns a conflict that says so", func(t *testing.T) {
		t.Parallel()

		h, _ := newSSOHandler(t, nil, ssoObjects()...)

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPost, ssoUnprovisioned, ssoTrial("con_1"))
		out := ssoRequireError(t, w, http.StatusConflict, coreopenapi.Conflict)
		require.Equal(t, "organization is not provisioned", out.ErrorDescription)
	})

	t.Run("When every field is set it returns and stores every field", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, nil, ssoObjects()...)
		organizationID := ssoOrganizationID(t, ssoOrganization)

		tags := coreopenapi.TagList{{Name: "env", Value: "test"}, {Name: "team", Value: "identity"}}

		w, recorder := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPost, ssoOrganization, &openapi.OrganizationSSOWrite{
			Metadata: &openapi.OrganizationSSOWriteMetadata{Tags: &tags},
			Spec: openapi.OrganizationSSOSpec{
				State:          openapi.OrganizationSSOStateEnforced,
				ConnectionId:   ssoString("con_1"),
				ConnectionName: ssoString("corp"),
				DefaultGroupId: ssoGroupID(t, ssoUserGroup),
			},
		})
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

		out := ssoRead(t, w)
		require.Equal(t, sso.Name(organizationID), out.Metadata.Id)
		require.Equal(t, "sso", out.Metadata.Name)
		require.Equal(t, &tags, out.Metadata.Tags)
		require.Equal(t, openapi.OrganizationSSOStateEnforced, out.Spec.State)
		require.Equal(t, ssoString("con_1"), out.Spec.ConnectionId)
		require.Equal(t, ssoString("corp"), out.Spec.ConnectionName)
		require.Equal(t, ssoGroupID(t, ssoUserGroup), out.Spec.DefaultGroupId)

		record, err := ssoStored(t, store)
		require.NoError(t, err)
		require.Len(t, record.Spec.Tags, 2)
		require.Equal(t, "env", record.Spec.Tags[0].Name)
		require.Equal(t, "test", record.Spec.Tags[0].Value)
		require.Equal(t, "team", record.Spec.Tags[1].Name)
		require.Equal(t, unikornv1.OrganizationSSOState(openapi.OrganizationSSOStateEnforced), record.Spec.State)
		require.Equal(t, ssoString("con_1"), record.Spec.ConnectionID)
		require.Equal(t, ssoString("corp"), record.Spec.ConnectionName)
		require.Equal(t, ssoString(ssoUserGroup), record.Spec.DefaultGroupID)
		require.Equal(t, ssoOrganization, record.Labels[constants.OrganizationLabel])
		require.Equal(t, "sso", record.Labels[constants.NameLabel])
		require.Equal(t, "org-service", record.Annotations[constants.CreatorAnnotation])
		require.Equal(t, "alice@example.com", record.Annotations[constants.CreatorPrincipalAnnotation])

		decision := ssoPrimary(t, recorder)
		require.Equal(t, ssoEndpointName, decision.Endpoint)
		require.Equal(t, authz.Create, decision.Operation)
		require.Equal(t, sso.ID(organizationID), decision.ObjectID)
		require.NotEqual(t, ssoOrganization, decision.ObjectID.String())
		require.True(t, decision.Allowed)
	})

	t.Run("When the state needs a connection the message names the state", func(t *testing.T) {
		t.Parallel()

		h, _ := newSSOHandler(t, nil, ssoObjects()...)

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPost, ssoOrganization, &openapi.OrganizationSSOWrite{
			Spec: openapi.OrganizationSSOSpec{State: openapi.OrganizationSSOStateTrial},
		})
		out := ssoRequireError(t, w, http.StatusBadRequest, coreopenapi.InvalidRequest)

		// The format "connectionId is required when the state is %s" with the state trial.
		require.Equal(t, "connectionId is required when the state is trial", out.ErrorDescription)
	})

	t.Run("When the record exists it returns a conflict and changes nothing", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, nil, ssoObjects()...)
		ssoCreate(t, h, ssoTrial("con_1"))

		w, recorder := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPost, ssoOrganization, ssoTrial("con_2"))
		ssoRequireError(t, w, http.StatusConflict, coreopenapi.Conflict)
		ssoRequireConnection(t, store, "con_1")
		require.Equal(t, sso.ID(ssoOrganizationID(t, ssoOrganization)), ssoPrimary(t, recorder).ObjectID)
	})

	t.Run("When the store refuses the create it returns a server error and stores nothing", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, &interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if _, ok := obj.(*unikornv1.OrganizationSSO); ok {
					return errSSOStoreUnavailable
				}

				return c.Create(ctx, obj, opts...)
			},
		}, ssoObjects()...)

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPost, ssoOrganization, ssoTrial("con_1"))
		ssoRequireError(t, w, http.StatusInternalServerError, coreopenapi.ServerError)
		ssoRequireNoRecord(t, store)
	})
}

func TestSSOSharedWith(t *testing.T) {
	t.Parallel()

	t.Run("When the list names another organization it stores and returns it", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, nil, ssoObjects()...)

		body := ssoTrial("con_1")
		body.Spec.SharedWithOrganizationIDs = &[]openapi.OrganizationId{ssoOrganizationID(t, ssoOtherOrganization)}

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPost, ssoOrganization, body)
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		require.Equal(t, &[]openapi.OrganizationId{ssoOrganizationID(t, ssoOtherOrganization)}, ssoRead(t, w).Spec.SharedWithOrganizationIDs)

		record, err := ssoStored(t, store)
		require.NoError(t, err)
		require.Equal(t, []string{ssoOtherOrganization}, record.Spec.SharedWithOrganizationIDs)
	})

	t.Run("When the list is absent the read has no list", func(t *testing.T) {
		t.Parallel()

		h, _ := newSSOHandler(t, nil, ssoObjects()...)

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPost, ssoOrganization, ssoTrial("con_1"))
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		require.Nil(t, ssoRead(t, w).Spec.SharedWithOrganizationIDs)
	})

	t.Run("When a stored list entry is not an organization ID the read returns a server error", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, nil, ssoObjects()...)
		ssoCreate(t, h, ssoTrial("con_1"))

		// Only a direct write of the CRD can store such a value: the API
		// validates the organization IDs on every write.
		record, err := ssoStored(t, store)
		require.NoError(t, err)

		record.Spec.SharedWithOrganizationIDs = []string{ssoOtherOrganization, "not-an-organization-id"}
		require.NoError(t, store.Update(t.Context(), record))

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodGet, ssoOrganization, nil)
		ssoRequireError(t, w, http.StatusInternalServerError, coreopenapi.ServerError)
	})

	t.Run("When a create lists the organization of the record it refuses and stores nothing", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, nil, ssoObjects()...)

		body := ssoTrial("con_1")
		body.Spec.SharedWithOrganizationIDs = &[]openapi.OrganizationId{ssoOrganizationID(t, ssoOtherOrganization), ssoOrganizationID(t, ssoOrganization)}

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPost, ssoOrganization, body)
		out := ssoRequireError(t, w, http.StatusBadRequest, coreopenapi.InvalidRequest)
		require.Equal(t, sso.OwnOrganizationSharedDescription, out.ErrorDescription)
		ssoRequireNoRecord(t, store)
	})

	t.Run("When a create lists one organization twice it refuses and stores nothing", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, nil, ssoObjects()...)

		body := ssoTrial("con_1")
		body.Spec.SharedWithOrganizationIDs = &[]openapi.OrganizationId{ssoOrganizationID(t, ssoOtherOrganization), ssoOrganizationID(t, ssoOtherOrganization)}

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPost, ssoOrganization, body)
		out := ssoRequireError(t, w, http.StatusBadRequest, coreopenapi.InvalidRequest)
		require.Equal(t, sso.DuplicateSharedDescription, out.ErrorDescription)
		require.NotEqual(t, sso.OwnOrganizationSharedDescription, out.ErrorDescription, "a client must tell the two refusals apart")
		ssoRequireNoRecord(t, store)
	})

	t.Run("When an update lists the organization of the record it refuses and keeps the stored list", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, nil, ssoObjects()...)

		created := ssoTrial("con_1")
		created.Spec.SharedWithOrganizationIDs = &[]openapi.OrganizationId{ssoOrganizationID(t, ssoOtherOrganization)}
		ssoCreate(t, h, created)

		body := ssoTrial("con_1")
		body.Spec.SharedWithOrganizationIDs = &[]openapi.OrganizationId{ssoOrganizationID(t, ssoOrganization)}

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPut, ssoOrganization, body)
		out := ssoRequireError(t, w, http.StatusBadRequest, coreopenapi.InvalidRequest)
		require.Equal(t, sso.OwnOrganizationSharedDescription, out.ErrorDescription)

		record, err := ssoStored(t, store)
		require.NoError(t, err)
		require.Equal(t, []string{ssoOtherOrganization}, record.Spec.SharedWithOrganizationIDs)
	})

	t.Run("When an update leaves the list out it removes the stored list", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, nil, ssoObjects()...)

		created := ssoTrial("con_1")
		created.Spec.SharedWithOrganizationIDs = &[]openapi.OrganizationId{ssoOrganizationID(t, ssoOtherOrganization)}
		ssoCreate(t, h, created)

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPut, ssoOrganization, ssoTrial("con_1"))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		record, err := ssoStored(t, store)
		require.NoError(t, err)
		require.Empty(t, record.Spec.SharedWithOrganizationIDs)
	})
}

func TestSSODefaultGroup(t *testing.T) {
	t.Parallel()

	post := func(t *testing.T, h *Handler, group string) *httptest.ResponseRecorder {
		t.Helper()

		body := ssoTrial("con_1")
		body.Spec.DefaultGroupId = ssoGroupID(t, group)

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPost, ssoOrganization, body)

		return w
	}

	t.Run("When the store fails to read the group it returns a server error", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, &interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*unikornv1.Group); ok {
					return errSSOStoreUnavailable
				}

				return c.Get(ctx, key, obj, opts...)
			},
		}, ssoObjects()...)

		ssoRequireError(t, post(t, h, ssoUserGroup), http.StatusInternalServerError, coreopenapi.ServerError)
		ssoRequireNoRecord(t, store)
	})

	t.Run("When the store fails to read a role it returns a server error", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, &interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*unikornv1.Role); ok {
					return errSSOStoreUnavailable
				}

				return c.Get(ctx, key, obj, opts...)
			},
		}, ssoObjects()...)

		ssoRequireError(t, post(t, h, ssoUserGroup), http.StatusInternalServerError, coreopenapi.ServerError)
		ssoRequireNoRecord(t, store)
	})
}

func TestSSOUpdate(t *testing.T) {
	t.Parallel()

	t.Run("When the record changes between the read and the patch it returns a conflict", func(t *testing.T) {
		t.Parallel()

		raced := false

		h, store := newSSOHandler(t, &interceptor.Funcs{
			Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
				if !raced {
					raced = true

					concurrent := &unikornv1.OrganizationSSO{}
					if err := c.Get(ctx, client.ObjectKeyFromObject(obj), concurrent); err != nil {
						return err
					}

					concurrent.Spec.ConnectionName = ssoString("concurrent")

					if err := c.Update(ctx, concurrent); err != nil {
						return err
					}
				}

				return c.Patch(ctx, obj, patch, opts...)
			},
		}, ssoObjects()...)
		ssoCreate(t, h, ssoTrial("con_1"))

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPut, ssoOrganization, ssoTrial("con_2"))
		out := ssoRequireError(t, w, http.StatusConflict, coreopenapi.Conflict)
		require.Equal(t, sso.ChangedDescription, out.ErrorDescription)

		record, err := ssoStored(t, store)
		require.NoError(t, err)
		require.Equal(t, ssoString("concurrent"), record.Spec.ConnectionName)
		require.Equal(t, ssoString("con_1"), record.Spec.ConnectionID)
	})

	t.Run("When the record is deleted between the read and the patch it returns not found", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, &interceptor.Funcs{
			Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
				if err := c.Delete(ctx, obj); err != nil {
					return err
				}

				return c.Patch(ctx, obj, patch, opts...)
			},
		}, ssoObjects()...)
		ssoCreate(t, h, ssoTrial("con_1"))

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPut, ssoOrganization, ssoTrial("con_2"))
		ssoRequireError(t, w, http.StatusNotFound, coreopenapi.NotFound)
		ssoRequireNoRecord(t, store)
	})

	t.Run("When the stored record carries a creation time it keeps it", func(t *testing.T) {
		t.Parallel()

		created := metav1.NewTime(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))

		h, _ := newSSOHandler(t, nil, append(ssoObjects(), &unikornv1.OrganizationSSO{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         ssoOrganizationNamespace,
				Name:              sso.Name(ssoOrganizationID(t, ssoOrganization)),
				CreationTimestamp: created,
				Labels: map[string]string{
					constants.NameLabel:         "sso",
					constants.OrganizationLabel: ssoOrganization,
				},
			},
			Spec: unikornv1.OrganizationSSOSpec{
				State:        unikornv1.OrganizationSSOState(openapi.OrganizationSSOStateTrial),
				ConnectionID: ssoString("con_1"),
			},
		})...)

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPut, ssoOrganization, ssoTrial("con_2"))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		out := ssoRead(t, w)
		require.Equal(t, ssoString("con_2"), out.Spec.ConnectionId)
		require.True(t, created.Time.Equal(out.Metadata.CreationTime), "creation time %s", out.Metadata.CreationTime)
	})

	t.Run("When the organization does not exist it returns not found", func(t *testing.T) {
		t.Parallel()

		h, _ := newSSOHandler(t, nil, ssoObjects()...)

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPut, ssoUnknownOrganization, ssoTrial("con_2"))
		ssoRequireError(t, w, http.StatusNotFound, coreopenapi.NotFound)
	})

	t.Run("When the store refuses the patch it returns a server error", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, &interceptor.Funcs{
			Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
				if _, ok := obj.(*unikornv1.OrganizationSSO); ok {
					return errSSOStoreUnavailable
				}

				return c.Patch(ctx, obj, patch, opts...)
			},
		}, ssoObjects()...)
		ssoCreate(t, h, ssoTrial("con_1"))

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPut, ssoOrganization, ssoTrial("con_2"))
		ssoRequireError(t, w, http.StatusInternalServerError, coreopenapi.ServerError)
		ssoRequireConnection(t, store, "con_1")
	})
}

func TestSSODelete(t *testing.T) {
	t.Parallel()

	t.Run("When the record exists it deletes it once with an empty body", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, nil, ssoObjects()...)
		ssoCreate(t, h, ssoTrial("con_1"))

		id := sso.ID(ssoOrganizationID(t, ssoOrganization))

		w, recorder := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodDelete, ssoOrganization, nil)
		require.Equal(t, http.StatusOK, w.Code)
		require.Equal(t, "no-cache", w.Header().Get("Cache-Control"))
		require.Empty(t, w.Body.Bytes())
		ssoRequireNoRecord(t, store)
		require.Equal(t, authz.Delete, ssoPrimary(t, recorder).Operation)
		require.Equal(t, id, ssoPrimary(t, recorder).ObjectID)

		w, recorder = ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodDelete, ssoOrganization, nil)
		ssoRequireError(t, w, http.StatusNotFound, coreopenapi.NotFound)
		require.Equal(t, id, ssoPrimary(t, recorder).ObjectID)
	})

	t.Run("When the organization does not exist it returns not found", func(t *testing.T) {
		t.Parallel()

		h, _ := newSSOHandler(t, nil, ssoObjects()...)

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodDelete, ssoUnknownOrganization, nil)
		ssoRequireError(t, w, http.StatusNotFound, coreopenapi.NotFound)
	})

	t.Run("When the store refuses the delete it returns a server error", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, &interceptor.Funcs{
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				if _, ok := obj.(*unikornv1.OrganizationSSO); ok {
					return errSSOStoreUnavailable
				}

				return c.Delete(ctx, obj, opts...)
			},
		}, ssoObjects()...)
		ssoCreate(t, h, ssoTrial("con_1"))

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodDelete, ssoOrganization, nil)
		ssoRequireError(t, w, http.StatusInternalServerError, coreopenapi.ServerError)
		ssoRequireConnection(t, store, "con_1")
	})
}

func TestSSOVersion(t *testing.T) {
	t.Parallel()

	t.Run("When a GET reads the record it returns the tag of its UID and generation", func(t *testing.T) {
		t.Parallel()

		h, _ := newSSOHandler(t, nil, append(ssoObjects(), ssoRecord(t, ssoLabels()))...)

		w, _ := ssoCall(t, h, ssoSystemAccount, ssoFullACL(), http.MethodGet, ssoOrganization, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		require.Equal(t, `"uid-1/3"`, w.Header().Get("ETag"))
	})

	t.Run("When a POST creates the record it returns the tag of the created record", func(t *testing.T) {
		t.Parallel()

		// The fake client sets no UID and no generation on create.  The
		// interceptor sets the values that a real API server returns, so the
		// test fails when the handler builds the tag before the create.
		h, store := newSSOHandler(t, &interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if err := c.Create(ctx, obj, opts...); err != nil {
					return err
				}

				obj.SetUID(types.UID("uid-1"))
				obj.SetGeneration(1)

				return nil
			},
		}, ssoObjects()...)

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPost, ssoOrganization, ssoTrial("con_1"))
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		ssoRequireConnection(t, store, "con_1")
		require.Equal(t, `"uid-1/1"`, w.Header().Get("ETag"))
	})

	for _, tag := range []string{`"uid-1/3"`, `W/"uid-1/3"`} {
		t.Run("When the tag "+tag+" names the stored record the PUT replaces the spec and returns the tag of the patched record", func(t *testing.T) {
			t.Parallel()

			// The fake client never moves the generation.  The interceptor sets
			// the generation that a real API server returns after a spec change,
			// so the test fails when the handler returns the tag of its read.
			h, store := newSSOHandler(t, &interceptor.Funcs{
				Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
					if err := c.Patch(ctx, obj, patch, opts...); err != nil {
						return err
					}

					obj.SetGeneration(4)

					return nil
				},
			}, append(ssoObjects(), ssoRecord(t, ssoLabels()))...)

			w, _ := ssoCallTag(t, h, ssoImpersonated, ssoFullACL(), http.MethodPut, ssoOrganization, tag, ssoTrial("con_2"))
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			ssoRequireConnection(t, store, "con_2")
			require.Equal(t, `"uid-1/4"`, w.Header().Get("ETag"))
		})
	}

	// The stored record is uid-1 at generation 3.  Each tag names another
	// read: an older generation, a record of another UID with the same
	// generation, a wildcard and an empty value.
	for _, tag := range []string{`"uid-1/2"`, `"uid-0/3"`, `*`, ``} {
		t.Run("When the tag "+tag+" does not name the stored record the PUT returns a conflict and changes nothing", func(t *testing.T) {
			t.Parallel()

			h, store := newSSOHandler(t, nil, append(ssoObjects(), ssoRecord(t, ssoLabels()))...)

			w, _ := ssoCallTag(t, h, ssoImpersonated, ssoFullACL(), http.MethodPut, ssoOrganization, tag, ssoTrial("con_2"))
			out := ssoRequireError(t, w, http.StatusConflict, coreopenapi.Conflict)
			require.Equal(t, sso.ChangedDescription, out.ErrorDescription)
			ssoRequireConnection(t, store, "con_1")
		})

		t.Run("When the tag "+tag+" does not name the stored record the DELETE returns a conflict and keeps the record", func(t *testing.T) {
			t.Parallel()

			h, store := newSSOHandler(t, nil, append(ssoObjects(), ssoRecord(t, ssoLabels()))...)

			w, _ := ssoCallTag(t, h, ssoImpersonated, ssoFullACL(), http.MethodDelete, ssoOrganization, tag, nil)
			out := ssoRequireError(t, w, http.StatusConflict, coreopenapi.Conflict)
			require.Equal(t, sso.ChangedDescription, out.ErrorDescription)
			ssoRequireConnection(t, store, "con_1")
		})
	}

	t.Run("When the record goes between the read and the delete the DELETE returns not found", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, &interceptor.Funcs{
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				if err := c.Delete(ctx, obj); err != nil {
					return err
				}

				return c.Delete(ctx, obj, opts...)
			},
		}, append(ssoObjects(), ssoRecord(t, ssoLabels()))...)

		w, _ := ssoCallTag(t, h, ssoImpersonated, ssoFullACL(), http.MethodDelete, ssoOrganization, `"uid-1/3"`, nil)
		ssoRequireError(t, w, http.StatusNotFound, coreopenapi.NotFound)
		ssoRequireNoRecord(t, store)
	})

	t.Run("When a write lands between the read and the delete it returns a conflict and keeps the record", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, &interceptor.Funcs{
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				concurrent := &unikornv1.OrganizationSSO{}
				if err := c.Get(ctx, client.ObjectKeyFromObject(obj), concurrent); err != nil {
					return err
				}

				concurrent.Spec.ConnectionName = ssoString("concurrent")

				if err := c.Update(ctx, concurrent); err != nil {
					return err
				}

				return c.Delete(ctx, obj, opts...)
			},
		}, append(ssoObjects(), ssoRecord(t, ssoLabels()))...)

		w, _ := ssoCallTag(t, h, ssoImpersonated, ssoFullACL(), http.MethodDelete, ssoOrganization, `"uid-1/3"`, nil)
		out := ssoRequireError(t, w, http.StatusConflict, coreopenapi.Conflict)
		require.Equal(t, sso.ChangedDescription, out.ErrorDescription)

		record, err := ssoStored(t, store)
		require.NoError(t, err)
		require.Equal(t, ssoString("concurrent"), record.Spec.ConnectionName)
	})
}

func TestSSOUpdateOrder(t *testing.T) {
	t.Parallel()

	t.Run("When the tag is stale a PUT with an invalid body returns a conflict", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, nil, append(ssoObjects(), ssoRecord(t, ssoLabels()))...)

		w, _ := ssoCallTag(t, h, ssoImpersonated, ssoFullACL(), http.MethodPut, ssoOrganization, `"uid-1/2"`, ssoTrial(""))
		out := ssoRequireError(t, w, http.StatusConflict, coreopenapi.Conflict)
		require.Equal(t, sso.ChangedDescription, out.ErrorDescription)
		ssoRequireConnection(t, store, "con_1")
	})
}

func TestSSOUpdateLabels(t *testing.T) {
	t.Parallel()

	t.Run("When another writer set an annotation the PUT keeps it", func(t *testing.T) {
		t.Parallel()

		stored := ssoRecord(t, ssoLabels())
		stored.Annotations = map[string]string{"example.com/note": "kept"}

		h, store := newSSOHandler(t, nil, append(ssoObjects(), stored)...)

		w, _ := ssoCallTag(t, h, ssoImpersonated, ssoFullACL(), http.MethodPut, ssoOrganization, `"uid-1/3"`, ssoTrial("con_2"))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		record, err := ssoStored(t, store)
		require.NoError(t, err)
		require.Equal(t, "kept", record.Annotations["example.com/note"])
		require.Equal(t, "org-service", record.Annotations[constants.ModifierAnnotation])
	})

	t.Run("When another writer set a label and a required label is wrong or missing the PUT keeps the label and sets the required one again", func(t *testing.T) {
		t.Parallel()

		labels := map[string]string{
			constants.NameLabel: "renamed",
			"example.com/owner": "uni-auth0",
		}

		h, store := newSSOHandler(t, nil, append(ssoObjects(), ssoRecord(t, labels))...)

		w, _ := ssoCallTag(t, h, ssoImpersonated, ssoFullACL(), http.MethodPut, ssoOrganization, `"uid-1/3"`, ssoTrial("con_2"))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		record, err := ssoStored(t, store)
		require.NoError(t, err)
		require.Equal(t, "uni-auth0", record.Labels["example.com/owner"])
		require.Equal(t, "sso", record.Labels[constants.NameLabel])
		require.Equal(t, ssoOrganization, record.Labels[constants.OrganizationLabel])
	})
}

func TestSSOUpdateReplacesTheSpec(t *testing.T) {
	t.Parallel()

	h, store := newSSOHandler(t, nil, ssoObjects()...)

	first := ssoTrial("con_1")
	first.Spec.DefaultGroupId = ssoGroupID(t, ssoUserGroup)
	ssoCreate(t, h, first)

	recorder := &authz.Recorder{}
	ctx := authz.NewContext(rbac.NewContext(t.Context(), ssoFullACL()), recorder)
	ctx = authorization.NewContext(ctx, &authorization.Info{SystemAccount: true, Userinfo: &openapi.Userinfo{Sub: "org-service-replica"}})
	ctx = principal.NewContext(ctx, &principal.Principal{Type: openapi.User, Actor: "bob@example.com"})
	ctx = principal.NewImpersonateContext(ctx)

	second := ssoTrial("con_2")
	second.Spec.State = openapi.OrganizationSSOStateEnabled

	w, r := ssoRequest(ctx, t, http.MethodPut, second)
	h.PutApiV1OrganizationsOrganizationIDSso(w, r, ssoOrganizationID(t, ssoOrganization), openapi.PutApiV1OrganizationsOrganizationIDSsoParams{IfMatch: ssoFreshTag(t, h, ssoOrganization)})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, "no-cache", w.Header().Get("Cache-Control"))

	out := ssoRead(t, w)
	require.Nil(t, out.Spec.DefaultGroupId)
	require.Equal(t, openapi.OrganizationSSOStateEnabled, out.Spec.State)
	require.Equal(t, ssoString("con_2"), out.Spec.ConnectionId)

	record, err := ssoStored(t, store)
	require.NoError(t, err)
	require.Equal(t, unikornv1.OrganizationSSOState(openapi.OrganizationSSOStateEnabled), record.Spec.State)
	require.Nil(t, record.Spec.DefaultGroupID)
	require.Equal(t, ssoString("con_2"), record.Spec.ConnectionID)
	require.Equal(t, ssoOrganization, record.Labels[constants.OrganizationLabel])
	require.Equal(t, "sso", record.Labels[constants.NameLabel])
	require.Equal(t, "org-service", record.Annotations[constants.CreatorAnnotation])
	require.Equal(t, "alice@example.com", record.Annotations[constants.CreatorPrincipalAnnotation])
	require.Equal(t, "org-service-replica", record.Annotations[constants.ModifierAnnotation])

	decision := ssoPrimary(t, recorder)
	require.Equal(t, authz.Update, decision.Operation)
	require.Equal(t, sso.ID(ssoOrganizationID(t, ssoOrganization)), decision.ObjectID)
}

func TestSSOValidation(t *testing.T) {
	t.Parallel()

	withState := func(state openapi.OrganizationSSOState, connection, group *string) *openapi.OrganizationSSOWrite {
		body := &openapi.OrganizationSSOWrite{Spec: openapi.OrganizationSSOSpec{State: state, ConnectionId: connection}}

		if group != nil {
			body.Spec.DefaultGroupId = ssoGroupID(t, *group)
		}

		return body
	}

	tests := []struct {
		name        string
		body        *openapi.OrganizationSSOWrite
		status      int
		description string
	}{
		{"trial without a connection", withState(openapi.OrganizationSSOStateTrial, nil, nil), http.StatusBadRequest, "connectionId is required when the state is trial"},
		{"enabled with an empty connection", withState(openapi.OrganizationSSOStateEnabled, ssoString(""), nil), http.StatusBadRequest, "connectionId is required when the state is enabled"},
		{"enforced with an empty connection", withState(openapi.OrganizationSSOStateEnforced, ssoString(""), nil), http.StatusBadRequest, "connectionId is required when the state is enforced"},
		{"enforced with a connection", withState(openapi.OrganizationSSOStateEnforced, ssoString("con_1"), nil), http.StatusCreated, ""},
		{"none without a connection", withState(openapi.OrganizationSSOStateNone, nil, nil), http.StatusCreated, ""},
		{"missing default group", withState(openapi.OrganizationSSOStateNone, nil, ssoString(ssoMissingGroup)), http.StatusBadRequest, sso.InvalidDefaultGroupDescription},
		{"administrator default group", withState(openapi.OrganizationSSOStateNone, nil, ssoString(ssoAdministratorGroup)), http.StatusBadRequest, sso.InvalidDefaultGroupDescription},
		{"dangling default group", withState(openapi.OrganizationSSOStateNone, nil, ssoString(ssoDanglingGroup)), http.StatusBadRequest, sso.InvalidDefaultGroupDescription},
		{"read-only default group", withState(openapi.OrganizationSSOStateNone, nil, ssoString(ssoUserGroup)), http.StatusCreated, ""},
	}

	for _, test := range tests {
		t.Run("When "+test.name, func(t *testing.T) {
			t.Parallel()

			h, store := newSSOHandler(t, nil, ssoObjects()...)

			w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPost, ssoOrganization, test.body)

			if test.status == http.StatusCreated {
				require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

				return
			}

			out := ssoRequireError(t, w, test.status, coreopenapi.InvalidRequest)
			require.Equal(t, test.description, out.ErrorDescription)

			ssoRequireNoRecord(t, store)
		})
	}
}

func TestSSODefaultGroupRefusalIsOneAnswer(t *testing.T) {
	t.Parallel()

	groups := []string{ssoMissingGroup, ssoForeignGroup, ssoDanglingGroup, ssoAdministratorGroup, ssoRegionWriterGroup}

	for _, group := range groups {
		t.Run("When a caller without read on groups names default group "+group+" it gets the one answer", func(t *testing.T) {
			t.Parallel()

			h, store := newSSOHandler(t, nil, ssoObjects()...)

			body := ssoTrial("con_1")
			body.Spec.DefaultGroupId = ssoGroupID(t, group)

			w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPost, ssoOrganization, body)
			out := ssoRequireError(t, w, http.StatusBadRequest, coreopenapi.InvalidRequest)
			require.Equal(t, sso.InvalidDefaultGroupDescription, out.ErrorDescription)

			for _, detail := range []string{"administrator", "region-writer", "identity:users", "region:networks:v2", ssoMissingRole, group} {
				require.NotContains(t, out.ErrorDescription, detail)
			}

			ssoRequireNoRecord(t, store)
		})
	}
}

func TestSSODefaultGroupRefusalCause(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		group    string
		cause    error
		detail   string
		notFound bool
	}{
		{"a group that does not exist", ssoMissingGroup, sso.ErrGroupNotFound, "group " + ssoMissingGroup, true},
		{"a group of another organization", ssoForeignGroup, sso.ErrGroupNotFound, "group " + ssoForeignGroup, true},
		{"a group with a role that does not resolve", ssoDanglingGroup, sso.ErrRoleUnresolved, "role " + ssoMissingRole, true},
		{"a group with an identity write role", ssoAdministratorGroup, sso.ErrRoleNotReadOnly, "\"administrator\"", false},
		{"a group with a region write role", ssoRegionWriterGroup, sso.ErrRoleNotReadOnly, "\"region-writer\"", false},
	}

	for _, test := range tests {
		t.Run("When the default group is "+test.name+" the refusal keeps its cause", func(t *testing.T) {
			t.Parallel()

			h, store := newSSOHandler(t, nil, ssoObjects()...)
			ctx, _ := ssoContext(t, ssoImpersonated, ssoFullACL())

			body := ssoTrial("con_1")
			body.Spec.DefaultGroupId = ssoGroupID(t, test.group)

			_, _, err := h.ssoClient().Create(ctx, ssoOrganizationID(t, ssoOrganization), body)
			require.EqualError(t, err, sso.InvalidDefaultGroupDescription)
			require.ErrorIs(t, err, test.cause)

			cause := errors.Unwrap(err)
			require.Error(t, cause)
			require.ErrorContains(t, cause, test.detail)
			require.Equal(t, test.notFound, kerrors.IsNotFound(err))
			ssoRequireNoRecord(t, store)
		})
	}
}

func TestSSOUpdateValidatesTheFullSpec(t *testing.T) {
	t.Parallel()

	t.Run("When the connection is emptied the record keeps its connection", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, nil, ssoObjects()...)
		ssoCreate(t, h, ssoTrial("con_1"))

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPut, ssoOrganization, ssoTrial(""))
		ssoRequireError(t, w, http.StatusBadRequest, coreopenapi.InvalidRequest)
		ssoRequireConnection(t, store, "con_1")
	})

	t.Run("When the stored default group is gone the update is refused", func(t *testing.T) {
		t.Parallel()

		h, store := newSSOHandler(t, nil, ssoObjects()...)

		body := ssoTrial("con_1")
		body.Spec.DefaultGroupId = ssoGroupID(t, ssoUserGroup)
		ssoCreate(t, h, body)

		require.NoError(t, store.Delete(t.Context(), ssoGroup(ssoUserGroup)))

		update := ssoTrial("con_1")
		update.Spec.State = openapi.OrganizationSSOStateEnabled
		update.Spec.DefaultGroupId = ssoGroupID(t, ssoUserGroup)

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPut, ssoOrganization, update)
		ssoRequireError(t, w, http.StatusBadRequest, coreopenapi.InvalidRequest)

		record, err := ssoStored(t, store)
		require.NoError(t, err)
		require.Equal(t, unikornv1.OrganizationSSOState(openapi.OrganizationSSOStateTrial), record.Spec.State)
	})
}

func TestSSOScopeCheckRunsBeforeLookup(t *testing.T) {
	t.Parallel()

	t.Run("When the grant covers one organization only an unknown organization is forbidden", func(t *testing.T) {
		t.Parallel()

		h, _ := newSSOHandler(t, nil, ssoObjects()...)
		acl := ssoOrganizationACL(ssoOrganization)

		w, _ := ssoCall(t, h, ssoImpersonated, acl, http.MethodGet, ssoUnknownOrganization, nil)
		ssoRequireError(t, w, http.StatusForbidden, coreopenapi.Forbidden)

		w, _ = ssoCall(t, h, ssoImpersonated, acl, http.MethodPost, ssoUnknownOrganization, ssoTrial("con_1"))
		ssoRequireError(t, w, http.StatusForbidden, coreopenapi.Forbidden)

		w, _ = ssoCall(t, h, ssoImpersonated, acl, http.MethodGet, ssoOrganization, nil)
		ssoRequireError(t, w, http.StatusNotFound, coreopenapi.NotFound)
	})

	t.Run("When the grant is global an unknown organization is not found", func(t *testing.T) {
		t.Parallel()

		h, _ := newSSOHandler(t, nil, ssoObjects()...)

		w, _ := ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodGet, ssoUnknownOrganization, nil)
		ssoRequireError(t, w, http.StatusNotFound, coreopenapi.NotFound)

		w, _ = ssoCall(t, h, ssoImpersonated, ssoFullACL(), http.MethodPost, ssoUnknownOrganization, ssoTrial("con_1"))
		ssoRequireError(t, w, http.StatusNotFound, coreopenapi.NotFound)
	})
}
