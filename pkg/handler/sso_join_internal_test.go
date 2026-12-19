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

//nolint:revive // dot imports are the standard Ginkgo DSL
package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/unikorn-cloud/core/pkg/constants"
	coreopenapi "github.com/unikorn-cloud/core/pkg/openapi"
	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/identity/pkg/authz"
	handlercommon "github.com/unikorn-cloud/identity/pkg/handler/common"
	"github.com/unikorn-cloud/identity/pkg/handler/sso"
	"github.com/unikorn-cloud/identity/pkg/handler/users"
	"github.com/unikorn-cloud/identity/pkg/ids"
	"github.com/unikorn-cloud/identity/pkg/middleware/authorization"
	"github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/pkg/principal"
	"github.com/unikorn-cloud/identity/pkg/rbac"
	"github.com/unikorn-cloud/identity/pkg/userdb"
	"github.com/unikorn-cloud/identity/pkg/userdb/userdbtest"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

const (
	joinSubject = "carol@example.com"
	joinIssuer  = "https://identity.example.com"

	joinNoImpersonationDescription = "the SSO join must come from a system account on its own authority, with no impersonation"
	joinConflictDescription        = "a group of the organization changed during the join: send the join again"
	joinRefusedDescription         = "the organization has no default group that the join can grant"
	joinNotSystemDescription       = "the SSO API admits only a system account whose role holds the SSO scope"
)

func TestSSOJoin(t *testing.T) {
	t.Parallel()

	RegisterFailHandler(Fail)
	RunSpecs(t, "SSO Join Suite")
}

// joinCaller names who reaches the join route.
type joinCaller int

const (
	// joinSystem is org-service on its own authority.
	joinSystem joinCaller = iota
	// joinImpersonatedUser is org-service impersonating a user.
	joinImpersonatedUser
	// joinImpersonatedService is org-service impersonating a service principal.
	joinImpersonatedService
	// joinDirectUser is a user with a bearer token.
	joinDirectUser
	// joinServiceAccount is a service account with a bearer token.
	joinServiceAccount
)

func joinGroupResource() schema.GroupResource {
	return schema.GroupResource{Group: "unikorn-cloud.org", Resource: "groups"}
}

type joinFixture struct {
	h     *Handler
	live  client.Client
	cache client.Client
}

// newJoinFixture builds a handler over a live store and a separate cache.  The
// objects are copied, so the live store and the cache never share one.
func newJoinFixture(funcs *interceptor.Funcs, cached []client.Object, objects ...client.Object) *joinFixture {
	scheme := runtime.NewScheme()
	Expect(unikornv1.AddToScheme(scheme)).To(Succeed())

	copies := func(in []client.Object) []client.Object {
		out := make([]client.Object, len(in))

		for i := range in {
			out[i], _ = in[i].DeepCopyObject().(client.Object)
		}

		return out
	}

	live := userdbtest.NewClientBuilder(scheme).WithObjects(copies(objects)...).Build()
	cache := userdbtest.NewClientBuilder(scheme).WithObjects(copies(cached)...).Build()

	var cli client.Client = live

	if funcs != nil {
		cli = interceptor.NewClient(live, *funcs)
	}

	return &joinFixture{
		h: &Handler{
			client:    cli,
			readCache: cache,
			namespace: ssoIdentityNamespace,
			options:   &Options{Issuer: handlercommon.IssuerValue{URL: joinIssuer}},
		},
		live:  live,
		cache: cache,
	}
}

func joinOrganizationID() ids.OrganizationID {
	id, err := ids.ParseOrganizationID(ssoOrganization)
	Expect(err).NotTo(HaveOccurred())

	return id
}

func joinUserName() string {
	return unikornv1.GlobalUserName(joinSubject)
}

func joinMemberName() string {
	return users.OrganizationUserName(joinOrganizationID(), joinUserName())
}

func joinRecord(defaultGroupID string) *unikornv1.OrganizationSSO {
	record := &unikornv1.OrganizationSSO{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ssoOrganizationNamespace,
			Name:      sso.Name(joinOrganizationID()),
		},
		Spec: unikornv1.OrganizationSSOSpec{
			State:        unikornv1.OrganizationSSOStateTrial,
			ConnectionID: ssoString("con_join"),
		},
	}

	if defaultGroupID != "" {
		record.Spec.DefaultGroupID = &defaultGroupID
	}

	return record
}

func joinUser(name, subject string, state unikornv1.UserState) *unikornv1.User {
	return &unikornv1.User{
		ObjectMeta: metav1.ObjectMeta{Namespace: ssoIdentityNamespace, Name: name},
		Spec:       unikornv1.UserSpec{Subject: subject, State: state},
	}
}

func joinMember(userName string, state unikornv1.UserState) *unikornv1.OrganizationUser {
	return &unikornv1.OrganizationUser{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ssoOrganizationNamespace,
			Name:      users.OrganizationUserName(joinOrganizationID(), userName),
			Labels: map[string]string{
				constants.OrganizationLabel: ssoOrganization,
				constants.UserLabel:         userName,
			},
		},
		Spec: unikornv1.OrganizationUserSpec{State: state},
	}
}

// joinGroupHolding is a group that holds both halves of the membership of the
// subject carol, for the User named userName.
func joinGroupHolding(id, userName string, roleIDs ...string) *unikornv1.Group {
	group := ssoGroup(id, roleIDs...)
	group.Spec.Subjects = []unikornv1.GroupSubject{{ID: joinSubject, Email: joinSubject, Issuer: joinIssuer}}
	group.Spec.UserIDs = []string{users.OrganizationUserName(joinOrganizationID(), userName)}

	return group
}

// joinEstate is the fixture estate with the SSO record, when there is one, and
// the replacements: an object replaces the object of the same kind and name.
func joinEstate(record *unikornv1.OrganizationSSO, replace ...client.Object) []client.Object {
	key := func(o client.Object) string {
		return fmt.Sprintf("%T/%s/%s", o, o.GetNamespace(), o.GetName())
	}

	out := ssoObjects()

	for _, r := range replace {
		i := slices.IndexFunc(out, func(o client.Object) bool { return key(o) == key(r) })
		if i < 0 {
			out = append(out, r)
			continue
		}

		out[i] = r
	}

	if record != nil {
		out = append(out, record)
	}

	return out
}

func joinAllowedACL() *openapi.Acl {
	return ssoGlobalACL(ssoEndpointName, openapi.Create)
}

func joinContext(caller joinCaller, acl *openapi.Acl) (context.Context, *authz.Recorder) {
	recorder := &authz.Recorder{}
	ctx := authz.NewContext(rbac.NewContext(context.Background(), acl), recorder)

	system := &authorization.Info{SystemAccount: true, Userinfo: &openapi.Userinfo{Sub: "org-service"}}

	switch caller {
	case joinSystem:
		ctx = authorization.NewContext(ctx, system)
		ctx = principal.NewContext(ctx, &principal.Principal{Type: openapi.User, Actor: "alice@example.com"})
	case joinImpersonatedUser:
		ctx = authorization.NewContext(ctx, system)
		ctx = principal.NewContext(ctx, &principal.Principal{Type: openapi.User, Actor: "alice@example.com"})
		ctx = principal.NewImpersonateContext(ctx)
	case joinImpersonatedService:
		ctx = authorization.NewContext(ctx, system)
		ctx = principal.NewContext(ctx, &principal.Principal{Type: openapi.Service, Actor: "svc"})
		ctx = principal.NewImpersonateContext(ctx)
	case joinDirectUser:
		ctx = authorization.NewContext(ctx, &authorization.Info{Userinfo: &openapi.Userinfo{Sub: "alice@example.com"}})
		ctx = principal.NewContext(ctx, &principal.Principal{Type: openapi.User, Actor: "alice@example.com"})
	case joinServiceAccount:
		ctx = authorization.NewContext(ctx, &authorization.Info{ServiceAccount: true, Userinfo: &openapi.Userinfo{Sub: "sa"}})
	}

	return ctx, recorder
}

func joinBody(subject string) string {
	return fmt.Sprintf(`{"subject":%q}`, subject)
}

func joinCall(f *joinFixture, caller joinCaller, acl *openapi.Acl, organization, body string) (*httptest.ResponseRecorder, *authz.Recorder) {
	ctx, recorder := joinContext(caller, acl)

	organizationID, err := ids.ParseOrganizationID(organization)
	Expect(err).NotTo(HaveOccurred())

	r, err := openapi.NewPostApiV1OrganizationsOrganizationIDSsoJoinRequestWithBody(joinIssuer, organizationID, "application/json", strings.NewReader(body))
	Expect(err).NotTo(HaveOccurred())

	r = r.WithContext(ctx)

	w := httptest.NewRecorder()
	f.h.PostApiV1OrganizationsOrganizationIDSsoJoin(w, r, organizationID)

	return w, recorder
}

// joinSend is the join of carol by the system account that the table allows.
func joinSend(f *joinFixture) *httptest.ResponseRecorder {
	w, _ := joinCall(f, joinSystem, joinAllowedACL(), ssoOrganization, joinBody(joinSubject))

	return w
}

func joinRead(w *httptest.ResponseRecorder) openapi.UserRead {
	var out openapi.UserRead

	Expect(json.Unmarshal(w.Body.Bytes(), &out)).To(Succeed(), w.Body.String())

	return out
}

func joinError(w *httptest.ResponseRecorder) coreopenapi.Error {
	var out coreopenapi.Error

	Expect(json.Unmarshal(w.Body.Bytes(), &out)).To(Succeed(), w.Body.String())

	return out
}

func joinRequireError(w *httptest.ResponseRecorder, status int, code coreopenapi.ErrorError) coreopenapi.Error {
	Expect(w.Code).To(Equal(status), w.Body.String())

	out := joinError(w)
	Expect(out.Error).To(Equal(code))

	return out
}

func joinRequireRefused(w *httptest.ResponseRecorder) {
	out := joinRequireError(w, http.StatusUnprocessableEntity, coreopenapi.UnprocessableContent)
	Expect(out.ErrorDescription).To(Equal(joinRefusedDescription))
}

func (f *joinFixture) group(id string) *unikornv1.Group {
	group := &unikornv1.Group{}
	Expect(f.live.Get(context.Background(), client.ObjectKey{Namespace: ssoOrganizationNamespace, Name: id}, group)).To(Succeed())

	return group
}

func (f *joinFixture) groupList() []unikornv1.Group {
	list := &unikornv1.GroupList{}
	Expect(f.live.List(context.Background(), list, client.InNamespace(ssoOrganizationNamespace))).To(Succeed())

	return list.Items
}

func (f *joinFixture) memberList() []unikornv1.OrganizationUser {
	list := &unikornv1.OrganizationUserList{}
	Expect(f.live.List(context.Background(), list, client.InNamespace(ssoOrganizationNamespace))).To(Succeed())

	return list.Items
}

func (f *joinFixture) userList() []unikornv1.User {
	list := &unikornv1.UserList{}
	Expect(f.live.List(context.Background(), list, client.InNamespace(ssoIdentityNamespace))).To(Succeed())

	return list.Items
}

func (f *joinFixture) user(name string) *unikornv1.User {
	user := &unikornv1.User{}
	Expect(f.live.Get(context.Background(), client.ObjectKey{Namespace: ssoIdentityNamespace, Name: name}, user)).To(Succeed())

	return user
}

func (f *joinFixture) requireNoUser() {
	err := f.live.Get(context.Background(), client.ObjectKey{Namespace: ssoIdentityNamespace, Name: joinUserName()}, &unikornv1.User{})
	Expect(kerrors.IsNotFound(err)).To(BeTrue(), "expected no User, got %v", err)
}

func joinHasSubject(group *unikornv1.Group) bool {
	return slices.ContainsFunc(group.Spec.Subjects, func(s unikornv1.GroupSubject) bool { return s.ID == joinSubject })
}

// addCarol makes carol a subject of a stored group, as an administrator does.
func (f *joinFixture) addCarol(groupID string) {
	group := f.group(groupID)
	group.Spec.Subjects = append(group.Spec.Subjects, unikornv1.GroupSubject{ID: joinSubject, Email: joinSubject, Issuer: joinIssuer})
	group.Spec.UserIDs = append(group.Spec.UserIDs, joinMemberName())
	Expect(f.live.Update(context.Background(), group)).To(Succeed())
}

func (f *joinFixture) addMember() {
	Expect(f.live.Create(context.Background(), joinMember(joinUserName(), unikornv1.UserStateActive))).To(Succeed())
}

func isGroupList(list client.ObjectList) bool {
	_, ok := list.(*unikornv1.GroupList)

	return ok
}

func isUserList(list client.ObjectList) bool {
	_, ok := list.(*unikornv1.UserList)

	return ok
}

func joinPatchesGroup(obj client.Object, id string) bool {
	group, ok := obj.(*unikornv1.Group)

	return ok && group.Name == id
}

// joinFailPatch makes the patch of one group fail with err.
func joinFailPatch(id string, err error) *interceptor.Funcs {
	return &interceptor.Funcs{
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			if joinPatchesGroup(obj, id) {
				return err
			}

			return c.Patch(ctx, obj, patch, opts...)
		},
	}
}

// joinAfterGroupList runs hook once the group list has returned.
func joinAfterGroupList(hook func()) *interceptor.Funcs {
	return &interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if err := c.List(ctx, list, opts...); err != nil {
				return err
			}

			if isGroupList(list) {
				hook()
			}

			return nil
		},
	}
}

// joinNoUserList fails the spec when a join lists every User.
func joinNoUserList(called *bool, funcs *interceptor.Funcs) *interceptor.Funcs {
	funcs.List = wrapList(funcs.List, func(list client.ObjectList) {
		if isUserList(list) {
			*called = true

			Fail("the join lists every User")
		}
	})

	return funcs
}

func wrapList(next func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error, check func(client.ObjectList)) func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
	return func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
		check(list)

		if next != nil {
			return next(ctx, c, list, opts...)
		}

		return c.List(ctx, list, opts...)
	}
}

// joinCreateHook runs hook and fails the create of a *kind object with
// AlreadyExists, as when another request created it first.
func joinCreateHook(kind client.Object, hook func()) *interceptor.Funcs {
	return &interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if fmt.Sprintf("%T", obj) != fmt.Sprintf("%T", kind) {
				return c.Create(ctx, obj, opts...)
			}

			hook()

			return kerrors.NewAlreadyExists(schema.GroupResource{Group: "unikorn-cloud.org", Resource: "x"}, obj.GetName())
		},
	}
}

// joinFailMembers fails every list of OrganizationUser records, the read of
// the member check.
func joinFailMembers(funcs *interceptor.Funcs) *interceptor.Funcs {
	funcs.List = func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
		if _, ok := list.(*unikornv1.OrganizationUserList); ok {
			return errSSOStoreUnavailable
		}

		return c.List(ctx, list, opts...)
	}

	return funcs
}

var _ = Describe("The SSO join route", func() {
	Context("When a new person joins", func() {
		Describe("Given a valid SSO record and no User", func() {
			It("answers 201 with the new member in the default group only", func() {
				f := newJoinFixture(nil, nil, joinEstate(joinRecord(ssoUserGroup))...)

				w := joinSend(f)
				Expect(w.Code).To(Equal(http.StatusCreated), w.Body.String())
				Expect(w.Header().Get("Cache-Control")).To(Equal("no-cache"))

				out := joinRead(w)
				Expect(out.Metadata.Id).To(Equal(joinMemberName()))
				Expect(out.Spec.Subject).To(Equal(joinSubject))
				Expect(out.Spec.State).To(Equal(openapi.Active))
				Expect(out.Spec.GroupIDs).To(ConsistOf(ssoUserGroup))

				stored := f.user(joinUserName())
				Expect(stored.Spec.State).To(Equal(unikornv1.UserStateActive))

				organizationIDs, err := userdb.NewUserDatabase(f.live, ssoIdentityNamespace).GetOrganizationIDsForUser(context.Background(), stored)
				Expect(err).NotTo(HaveOccurred())
				Expect(organizationIDs).To(ContainElement(ssoOrganization))
			})

			It("lists the groups of the organization once", func() {
				groupLists := 0
				f := newJoinFixture(joinBeforeGroupList(func() { groupLists++ }), nil, joinEstate(joinRecord(ssoUserGroup))...)

				w := joinSend(f)
				Expect(w.Code).To(Equal(http.StatusCreated), w.Body.String())
				Expect(joinRead(w).Spec.GroupIDs).To(ConsistOf(ssoUserGroup))
				Expect(groupLists).To(Equal(1))
			})

			It("writes both halves of the membership into the default group", func() {
				listed := false
				f := newJoinFixture(joinNoUserList(&listed, &interceptor.Funcs{}), nil, joinEstate(joinRecord(ssoUserGroup))...)

				w := joinSend(f)
				Expect(w.Code).To(Equal(http.StatusCreated), w.Body.String())
				Expect(joinRead(w).Metadata.Id).To(Equal(joinMemberName()))
				Expect(listed).To(BeFalse())

				group := f.group(ssoUserGroup)
				Expect(group.Spec.UserIDs).To(ContainElement(joinMemberName()))
				Expect(group.Spec.Subjects).To(ContainElement(unikornv1.GroupSubject{ID: joinSubject, Email: joinSubject, Issuer: joinIssuer}))
			})

			It("stores the folded subject for a new person sent in another case", func() {
				f := newJoinFixture(nil, nil, joinEstate(joinRecord(ssoUserGroup))...)

				w, _ := joinCall(f, joinSystem, joinAllowedACL(), ssoOrganization, joinBody("CAROL@example.com"))
				Expect(w.Code).To(Equal(http.StatusCreated), w.Body.String())
				Expect(joinRead(w).Spec.Subject).To(Equal(joinSubject))

				stored := f.userList()
				Expect(stored).To(HaveLen(1))
				Expect(stored[0].Name).To(Equal(joinUserName()))
				Expect(stored[0].Spec.Subject).To(Equal(joinSubject))
			})

			It("creates the OrganizationUser after the group patches", func() {
				f := newJoinFixture(joinFailPatch(ssoUserGroup, errSSOStoreUnavailable), nil, joinEstate(joinRecord(ssoUserGroup))...)

				w := joinSend(f)
				joinRequireError(w, http.StatusInternalServerError, coreopenapi.ServerError)
				Expect(f.memberList()).To(BeEmpty())

				f.h.client = f.live

				w = joinSend(f)
				Expect(w.Code).To(Equal(http.StatusCreated), w.Body.String())
				Expect(joinRead(w).Spec.GroupIDs).To(ConsistOf(ssoUserGroup))
			})

			It("answers 200 from a fresh read when the person became a member during the join", func() {
				var f *joinFixture

				funcs := joinCreateHook(&unikornv1.OrganizationUser{}, func() {
					f.addMember()
					f.addCarol(ssoRegionWriterGroup)
				})
				f = newJoinFixture(funcs, nil, joinEstate(joinRecord(ssoUserGroup))...)

				w := joinSend(f)
				Expect(w.Code).To(Equal(http.StatusOK), w.Body.String())
				Expect(w.Header().Get("Cache-Control")).To(Equal("no-cache"))
				Expect(joinRead(w).Spec.GroupIDs).To(ConsistOf(ssoUserGroup, ssoRegionWriterGroup))
			})

			It("names the SSO record and the folded subject in the audit decision", func() {
				f := newJoinFixture(nil, nil, joinEstate(joinRecord(ssoUserGroup))...)

				w, recorder := joinCall(f, joinSystem, joinAllowedACL(), ssoOrganization, joinBody("Carol@Example.COM"))
				Expect(w.Code).To(Equal(http.StatusCreated), w.Body.String())

				primaries := authz.Primaries(recorder.Decisions())
				Expect(primaries).To(HaveLen(1))
				Expect(primaries[0].Operation.Action).To(Equal("join"))
				Expect(primaries[0].Operation.Access).To(Equal(openapi.Create))
				Expect(primaries[0].ObjectID).To(Equal(sso.ID(joinOrganizationID())))
				Expect(primaries[0].ObjectName).To(Equal(joinSubject))
			})

			It("joins through a record in any state with no connection", func() {
				record := joinRecord(ssoUserGroup)
				record.Spec.State = unikornv1.OrganizationSSOStateNone
				record.Spec.ConnectionID = nil
				f := newJoinFixture(nil, nil, joinEstate(record)...)

				w := joinSend(f)
				Expect(w.Code).To(Equal(http.StatusCreated), w.Body.String())
				Expect(joinRead(w).Spec.GroupIDs).To(ConsistOf(ssoUserGroup))
			})
		})

		Describe("Given a group of another organization that holds the subject", func() {
			It("leaves the foreign group unchanged", func() {
				otherID, err := ids.ParseOrganizationID(ssoOtherOrganization)
				Expect(err).NotTo(HaveOccurred())

				foreign := ssoForeignGroupObject()
				foreign.Spec.Subjects = []unikornv1.GroupSubject{{ID: joinSubject, Email: joinSubject, Issuer: joinIssuer}}
				foreign.Spec.UserIDs = []string{users.OrganizationUserName(otherID, joinUserName())}

				f := newJoinFixture(nil, nil, joinEstate(joinRecord(ssoUserGroup), foreign)...)

				before := &unikornv1.Group{}
				Expect(f.live.Get(context.Background(), client.ObjectKeyFromObject(foreign), before)).To(Succeed())

				w := joinSend(f)
				Expect(w.Code).To(Equal(http.StatusCreated), w.Body.String())
				Expect(joinRead(w).Spec.GroupIDs).To(ConsistOf(ssoUserGroup))

				after := &unikornv1.Group{}
				Expect(f.live.Get(context.Background(), client.ObjectKeyFromObject(foreign), after)).To(Succeed())
				Expect(after.Spec.Subjects).To(Equal(before.Spec.Subjects))
				Expect(after.Spec.UserIDs).To(Equal(before.Spec.UserIDs))
				Expect(after.ResourceVersion).To(Equal(before.ResourceVersion))
			})
		})

		Describe("Given a default group that is the first listed group", func() {
			It("grants the default group when it is the first of the list", func() {
				const firstGroup = "00000000-0000-4000-8000-000000000001"

				f := newJoinFixture(nil, nil, joinEstate(joinRecord(firstGroup), ssoGroup(firstGroup, ssoUserRole))...)
				Expect(f.groupList()[0].Name).To(Equal(firstGroup))

				w := joinSend(f)
				Expect(w.Code).To(Equal(http.StatusCreated), w.Body.String())
				Expect(joinRead(w).Spec.GroupIDs).To(ConsistOf(firstGroup))
			})
		})

		Describe("Given a legacy User under a random name", func() {
			It("joins the legacy User and creates no second User", func() {
				legacy := joinUser("legacy-carol-0001", joinSubject, unikornv1.UserStateActive)
				f := newJoinFixture(nil, []client.Object{legacy}, joinEstate(joinRecord(ssoUserGroup), legacy)...)

				w := joinSend(f)
				Expect(w.Code).To(Equal(http.StatusCreated), w.Body.String())
				Expect(joinRead(w).Metadata.Id).To(Equal(users.OrganizationUserName(joinOrganizationID(), legacy.Name)))
				Expect(f.userList()).To(HaveLen(1))
				Expect(f.memberList()).To(HaveLen(1))
			})
		})

		Describe("Given a User that exists already", func() {
			It("makes a new member a subject of the default group only", func() {
				f := newJoinFixture(nil, []client.Object{joinUser(joinUserName(), joinSubject, unikornv1.UserStateActive)},
					joinEstate(joinRecord(ssoUserGroup),
						joinUser(joinUserName(), joinSubject, unikornv1.UserStateActive),
						joinGroupHolding(ssoRegionWriterGroup, joinUserName(), ssoRegionWriterRole))...)

				w := joinSend(f)
				Expect(w.Code).To(Equal(http.StatusCreated), w.Body.String())
				Expect(joinRead(w).Spec.GroupIDs).To(Equal(openapi.GroupIDs{ssoUserGroup}))
				Expect(joinHasSubject(f.group(ssoRegionWriterGroup))).To(BeFalse())
				Expect(f.group(ssoRegionWriterGroup).Spec.UserIDs).NotTo(ContainElement(joinMemberName()))
			})

			It("completes a join that failed before the OrganizationUser", func() {
				f := newJoinFixture(nil, []client.Object{joinUser(joinUserName(), joinSubject, unikornv1.UserStateActive)},
					joinEstate(joinRecord(ssoUserGroup),
						joinUser(joinUserName(), joinSubject, unikornv1.UserStateActive),
						joinGroupHolding(ssoUserGroup, joinUserName(), ssoUserRole))...)

				w := joinSend(f)
				Expect(w.Code).To(Equal(http.StatusCreated), w.Body.String())

				group := f.group(ssoUserGroup)
				Expect(group.Spec.Subjects).To(HaveLen(1))
				Expect(group.Spec.Subjects[0].ID).To(Equal(joinSubject))
				Expect(group.Spec.UserIDs).To(ConsistOf(joinMemberName()))
			})

			It("keeps the state of a suspended global User", func() {
				user := joinUser(joinUserName(), joinSubject, unikornv1.UserStateSuspended)
				f := newJoinFixture(nil, []client.Object{user}, joinEstate(joinRecord(ssoUserGroup), user)...)

				w := joinSend(f)
				Expect(w.Code).To(Equal(http.StatusCreated), w.Body.String())
				Expect(f.user(joinUserName()).Spec.State).To(Equal(unikornv1.UserStateSuspended))
			})

			It("patches the default group also when it holds both halves", func() {
				var f *joinFixture

				user := joinUser(joinUserName(), joinSubject, unikornv1.UserStateActive)
				funcs := joinAfterGroupList(func() {
					group := f.group(ssoUserGroup)
					group.Annotations = map[string]string{"changed": "after-the-list"}
					Expect(f.live.Update(context.Background(), group)).To(Succeed())
				})
				f = newJoinFixture(funcs, []client.Object{user},
					joinEstate(joinRecord(ssoUserGroup), user, joinGroupHolding(ssoUserGroup, joinUserName(), ssoUserRole))...)

				w := joinSend(f)
				joinRequireError(w, http.StatusConflict, coreopenapi.Conflict)
				Expect(f.memberList()).To(BeEmpty())
			})
		})

		Describe("Given a membership read that fails", func() {
			It("answers 201, because a User that the join creates gets no second member check", func() {
				f := newJoinFixture(joinFailMembers(&interceptor.Funcs{}), nil, joinEstate(joinRecord(ssoUserGroup))...)

				w := joinSend(f)
				Expect(w.Code).To(Equal(http.StatusCreated), w.Body.String())
				Expect(joinRead(w).Spec.GroupIDs).To(ConsistOf(ssoUserGroup))
			})
		})
	})

	Context("When the person is a member already", func() {
		Describe("Given a member in a group other than the default group", func() {
			It("changes nothing for a member", func() {
				user := joinUser(joinUserName(), joinSubject, unikornv1.UserStateActive)
				f := newJoinFixture(nil, []client.Object{user},
					joinEstate(joinRecord(ssoUserGroup), user, joinMember(joinUserName(), unikornv1.UserStateActive),
						joinGroupHolding(ssoRegionWriterGroup, joinUserName(), ssoRegionWriterRole))...)

				versions := map[string]string{}
				for _, group := range f.groupList() {
					versions[group.Name] = group.ResourceVersion
				}

				Expect(versions).NotTo(BeEmpty())

				before := f.memberList()

				w := joinSend(f)
				Expect(w.Code).To(Equal(http.StatusOK), w.Body.String())
				Expect(joinRead(w).Spec.GroupIDs).To(Equal(openapi.GroupIDs{ssoRegionWriterGroup}))

				for id, version := range versions {
					Expect(f.group(id).ResourceVersion).To(Equal(version), id)
				}

				after := f.memberList()
				Expect(after).To(HaveLen(1))
				Expect(after[0].ResourceVersion).To(Equal(before[0].ResourceVersion))
			})

			It("answers 200 for a member when the default group cannot be granted", func() {
				user := joinUser(joinUserName(), joinSubject, unikornv1.UserStateActive)
				f := newJoinFixture(nil, []client.Object{user},
					joinEstate(joinRecord(ssoAdministratorGroup), user, joinMember(joinUserName(), unikornv1.UserStateActive),
						joinGroupHolding(ssoRegionWriterGroup, joinUserName(), ssoRegionWriterRole))...)

				w := joinSend(f)
				Expect(w.Code).To(Equal(http.StatusOK), w.Body.String())
				Expect(joinRead(w).Spec.GroupIDs).To(Equal(openapi.GroupIDs{ssoRegionWriterGroup}))
				Expect(joinHasSubject(f.group(ssoAdministratorGroup))).To(BeFalse())
			})

			It("changes nothing for a suspended member", func() {
				user := joinUser(joinUserName(), joinSubject, unikornv1.UserStateActive)
				f := newJoinFixture(nil, []client.Object{user},
					joinEstate(joinRecord(ssoUserGroup), user, joinMember(joinUserName(), unikornv1.UserStateSuspended),
						joinGroupHolding(ssoRegionWriterGroup, joinUserName(), ssoRegionWriterRole))...)

				w := joinSend(f)
				Expect(w.Code).To(Equal(http.StatusOK), w.Body.String())
				Expect(joinRead(w).Spec.State).To(Equal(openapi.Suspended))

				members := f.memberList()
				Expect(members).To(HaveLen(1))
				Expect(members[0].Spec.State).To(Equal(unikornv1.UserStateSuspended))
				Expect(joinHasSubject(f.group(ssoRegionWriterGroup))).To(BeTrue())
			})
		})

		Describe("Given a User that only the live store holds", func() {
			It("finds a member that the cache misses", func() {
				created := false

				funcs := &interceptor.Funcs{
					Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
						if _, ok := obj.(*unikornv1.User); ok {
							created = true

							return errSSOStoreUnavailable
						}

						return c.Create(ctx, obj, opts...)
					},
				}
				f := newJoinFixture(funcs, nil,
					joinEstate(joinRecord(ssoUserGroup),
						joinUser(joinUserName(), joinSubject, unikornv1.UserStateActive),
						joinMember(joinUserName(), unikornv1.UserStateActive),
						joinGroupHolding(ssoRegionWriterGroup, joinUserName(), ssoRegionWriterRole))...)

				w := joinSend(f)
				Expect(w.Code).To(Equal(http.StatusOK), w.Body.String())

				out := joinRead(w)
				Expect(out.Spec.GroupIDs).To(ContainElement(ssoRegionWriterGroup))
				Expect(out.Spec.GroupIDs).NotTo(ContainElement(ssoUserGroup))
				Expect(joinHasSubject(f.group(ssoRegionWriterGroup))).To(BeTrue())
				Expect(created).To(BeFalse())
			})

			It("checks again a User that another request created", func() {
				var f *joinFixture

				funcs := joinCreateHook(&unikornv1.User{}, func() {
					Expect(f.live.Create(context.Background(), joinUser(joinUserName(), joinSubject, unikornv1.UserStateActive))).To(Succeed())
					f.addMember()
					f.addCarol(ssoRegionWriterGroup)
				})
				f = newJoinFixture(funcs, nil, joinEstate(joinRecord(ssoUserGroup))...)

				w := joinSend(f)
				Expect(w.Code).To(Equal(http.StatusOK), w.Body.String())

				out := joinRead(w)
				Expect(out.Spec.GroupIDs).To(ContainElement(ssoRegionWriterGroup))
				Expect(out.Spec.GroupIDs).NotTo(ContainElement(ssoUserGroup))
				Expect(joinHasSubject(f.group(ssoRegionWriterGroup))).To(BeTrue())
			})

			It("keeps the groups of a person whom an administrator adds during the join", func() {
				var f *joinFixture

				user := joinUser(joinUserName(), joinSubject, unikornv1.UserStateActive)
				funcs := joinBeforeGroupList(func() {
					f.addMember()
					f.addCarol(ssoRegionWriterGroup)
				})
				f = newJoinFixture(funcs, []client.Object{user}, joinEstate(joinRecord(ssoUserGroup), user)...)

				w := joinSend(f)
				Expect(w.Code).To(Equal(http.StatusOK), w.Body.String())
				Expect(joinRead(w).Spec.GroupIDs).To(ContainElement(ssoRegionWriterGroup))
				Expect(joinHasSubject(f.group(ssoRegionWriterGroup))).To(BeTrue())
			})
		})

		Describe("Given a membership read that fails", func() {
			It("answers 500 and keeps the groups of a member whose membership read fails", func() {
				user := joinUser(joinUserName(), joinSubject, unikornv1.UserStateActive)
				f := newJoinFixture(joinFailMembers(&interceptor.Funcs{}), []client.Object{user},
					joinEstate(joinRecord(ssoUserGroup), user, joinMember(joinUserName(), unikornv1.UserStateActive),
						joinGroupHolding(ssoRegionWriterGroup, joinUserName(), ssoRegionWriterRole))...)

				joinRequireError(joinSend(f), http.StatusInternalServerError, coreopenapi.ServerError)
				Expect(joinHasSubject(f.group(ssoRegionWriterGroup))).To(BeTrue())
			})

			It("answers 500 and keeps the groups when the check after another create fails", func() {
				var f *joinFixture

				funcs := joinCreateHook(&unikornv1.User{}, func() {
					Expect(f.live.Create(context.Background(), joinUser(joinUserName(), joinSubject, unikornv1.UserStateActive))).To(Succeed())
					f.addMember()
				})
				f = newJoinFixture(joinFailMembers(funcs), nil,
					joinEstate(joinRecord(ssoUserGroup), joinGroupHolding(ssoRegionWriterGroup, joinUserName(), ssoRegionWriterRole))...)

				joinRequireError(joinSend(f), http.StatusInternalServerError, coreopenapi.ServerError)
				Expect(joinHasSubject(f.group(ssoRegionWriterGroup))).To(BeTrue())
			})
		})

		Describe("Given two legacy Users whose subjects differ in case", func() {
			It("finds the member through the folded subject when another record matches the sent form", func() {
				first := joinUser("legacy-one", joinSubject, unikornv1.UserStateActive)
				second := joinUser("legacy-two", "CAROL@example.com", unikornv1.UserStateActive)
				objects := joinEstate(joinRecord(ssoUserGroup), first, second, joinMember("legacy-one", unikornv1.UserStateActive),
					joinGroupHolding(ssoRegionWriterGroup, "legacy-one", ssoRegionWriterRole))
				f := newJoinFixture(nil, []client.Object{first, second}, objects...)

				w, _ := joinCall(f, joinSystem, joinAllowedACL(), ssoOrganization, joinBody("CAROL@example.com"))
				Expect(w.Code).To(Equal(http.StatusOK), w.Body.String())

				out := joinRead(w)
				Expect(out.Metadata.Id).To(Equal(users.OrganizationUserName(joinOrganizationID(), "legacy-one")))
				Expect(out.Spec.GroupIDs).To(ContainElement(ssoRegionWriterGroup))
				Expect(joinHasSubject(f.group(ssoRegionWriterGroup))).To(BeTrue())
				Expect(f.memberList()).To(HaveLen(1))
			})
		})
	})

	Context("When the default group cannot be granted", func() {
		Describe("Given a record that the rule refuses", func() {
			It("refuses a default group whose role grants more than read at the join", func() {
				writer := ssoRole(ssoUserRole, "reader", unikornv1.RoleScopes{
					Organization: []unikornv1.RoleScope{{Name: "identity:organizations", Operations: []unikornv1.Operation{unikornv1.Read, unikornv1.Update}}},
					Project:      []unikornv1.RoleScope{{Name: "identity:projects", Operations: []unikornv1.Operation{unikornv1.Read}}},
				})
				f := newJoinFixture(nil, nil, joinEstate(joinRecord(ssoUserGroup), writer)...)

				joinRequireRefused(joinSend(f))
				f.requireNoUser()
				Expect(f.group(ssoUserGroup).Spec.Subjects).To(BeEmpty())
			})

			It("creates no User for a refused join", func() {
				f := newJoinFixture(nil, nil, joinEstate(joinRecord(ssoAdministratorGroup))...)

				joinRequireRefused(joinSend(f))
				Expect(f.userList()).To(BeEmpty())
			})

			It("refuses a default group with a role that does not resolve", func() {
				f := newJoinFixture(nil, nil, joinEstate(joinRecord(ssoDanglingGroup))...)

				joinRequireRefused(joinSend(f))
				f.requireNoUser()
			})

			It("answers 500 when the read of the default group role fails", func() {
				funcs := &interceptor.Funcs{
					Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
						if _, ok := obj.(*unikornv1.Role); ok && key.Name == ssoUserRole {
							return errSSOStoreUnavailable
						}

						return c.Get(ctx, key, obj, opts...)
					},
				}
				f := newJoinFixture(funcs, nil, joinEstate(joinRecord(ssoUserGroup))...)

				joinRequireError(joinSend(f), http.StatusInternalServerError, coreopenapi.ServerError)
				f.requireNoUser()
			})

			It("refuses a record with no default group", func() {
				f := newJoinFixture(nil, nil, joinEstate(joinRecord(""))...)

				joinRequireRefused(joinSend(f))
				f.requireNoUser()
			})

			It("refuses a default group that is not in the organization", func() {
				f := newJoinFixture(nil, nil, joinEstate(joinRecord(ssoMissingGroup))...)

				joinRequireRefused(joinSend(f))
				f.requireNoUser()
			})
		})

		Describe("Given a group that changes after the list", func() {
			It("answers 409 when the default group changes after the list", func() {
				var f *joinFixture

				funcs := joinAfterGroupList(func() {
					group := f.group(ssoUserGroup)
					group.Spec.RoleIDs = []string{ssoUserRole, ssoAdministratorRole}
					Expect(f.live.Update(context.Background(), group)).To(Succeed())
				})
				f = newJoinFixture(funcs, nil, joinEstate(joinRecord(ssoUserGroup))...)

				out := joinRequireError(joinSend(f), http.StatusConflict, coreopenapi.Conflict)
				Expect(out.ErrorDescription).To(Equal(joinConflictDescription))
				Expect(f.memberList()).To(BeEmpty())

				group := f.group(ssoUserGroup)
				Expect(group.Spec.RoleIDs).To(ContainElement(ssoAdministratorRole))
				Expect(joinHasSubject(group)).To(BeFalse())
			})

			It("answers 409 when another group that holds the person changes after the list", func() {
				var f *joinFixture

				funcs := joinAfterGroupList(func() {
					group := f.group(ssoRegionWriterGroup)
					group.Annotations = map[string]string{"example.com/changed": "true"}
					Expect(f.live.Update(context.Background(), group)).To(Succeed())
				})
				f = newJoinFixture(funcs, nil, joinEstate(joinRecord(ssoUserGroup),
					joinGroupHolding(ssoRegionWriterGroup, joinUserName(), ssoRegionWriterRole))...)

				out := joinRequireError(joinSend(f), http.StatusConflict, coreopenapi.Conflict)
				Expect(out.ErrorDescription).To(Equal(joinConflictDescription))
				Expect(f.memberList()).To(BeEmpty())
				Expect(joinHasSubject(f.group(ssoRegionWriterGroup))).To(BeTrue())
			})

			It("answers 409 when a group goes away after the list", func() {
				notFound := kerrors.NewNotFound(joinGroupResource(), ssoUserGroup)
				f := newJoinFixture(joinFailPatch(ssoUserGroup, notFound), nil, joinEstate(joinRecord(ssoUserGroup))...)

				out := joinRequireError(joinSend(f), http.StatusConflict, coreopenapi.Conflict)
				Expect(out.ErrorDescription).To(Equal(joinConflictDescription))
				Expect(f.memberList()).To(BeEmpty())
			})

			It("answers 409 on a conflict of a group patch", func() {
				conflict := kerrors.NewConflict(joinGroupResource(), ssoUserGroup, errSSOStoreUnavailable)
				f := newJoinFixture(joinFailPatch(ssoUserGroup, conflict), nil, joinEstate(joinRecord(ssoUserGroup))...)

				out := joinRequireError(joinSend(f), http.StatusConflict, coreopenapi.Conflict)
				Expect(out.ErrorDescription).To(Equal(joinConflictDescription))
				Expect(f.memberList()).To(BeEmpty())
			})
		})
	})

	Context("When two requests join the same person", func() {
		Describe("Given another request that creates the User first", func() {
			It("converges when another request creates the User first", func() {
				var f *joinFixture

				listed := false
				funcs := joinCreateHook(&unikornv1.User{}, func() {
					Expect(f.live.Create(context.Background(), joinUser(joinUserName(), joinSubject, unikornv1.UserStateActive))).To(Succeed())
				})
				joinNoUserList(&listed, funcs)
				f = newJoinFixture(funcs, nil, joinEstate(joinRecord(ssoUserGroup))...)

				first := joinSend(f)
				Expect(first.Code).To(Equal(http.StatusCreated), first.Body.String())

				f.h.client = f.live

				second := joinSend(f)
				Expect(second.Code).To(Equal(http.StatusOK), second.Body.String())
				Expect(listed).To(BeFalse())
				Expect(f.userList()).To(HaveLen(1))
				Expect(f.group(ssoUserGroup).Spec.Subjects).To(HaveLen(1))
			})

			It("answers 500 for a User on the deterministic name that holds another subject", func() {
				var f *joinFixture

				funcs := joinCreateHook(&unikornv1.User{}, func() {
					Expect(f.live.Create(context.Background(), joinUser(joinUserName(), "mallory@example.com", unikornv1.UserStateActive))).To(Succeed())
				})
				f = newJoinFixture(funcs, nil, joinEstate(joinRecord(ssoUserGroup))...)

				joinRequireError(joinSend(f), http.StatusInternalServerError, coreopenapi.ServerError)
				Expect(f.memberList()).To(BeEmpty())

				for _, group := range []string{ssoUserGroup, ssoAdministratorGroup, ssoRegionWriterGroup} {
					Expect(f.group(group).Spec.Subjects).To(BeEmpty())
					Expect(f.group(group).Spec.UserIDs).NotTo(ContainElement(joinMemberName()))
				}
			})
		})
	})

	Context("When the subject matches two Users", func() {
		Describe("Given two Users that fold to one address", func() {
			It("answers 500 for a subject that matches two Users", func() {
				one := joinUser("random-one", "Carol@example.com", unikornv1.UserStateActive)
				two := joinUser("random-two", "carol@EXAMPLE.com", unikornv1.UserStateActive)
				f := newJoinFixture(nil, []client.Object{one, two}, joinEstate(joinRecord(ssoUserGroup), one, two)...)

				joinRequireError(joinSend(f), http.StatusInternalServerError, coreopenapi.ServerError)
				Expect(f.userList()).To(HaveLen(2))

				for _, group := range []string{ssoUserGroup, ssoAdministratorGroup, ssoRegionWriterGroup} {
					Expect(f.group(group).Spec.Subjects).To(BeEmpty())
				}
			})
		})
	})

	Context("When the request is refused before the join", func() {
		Describe("Given a body or a subject that is not valid", func() {
			It("answers 400 for a body that does not parse", func() {
				f := newJoinFixture(nil, nil, joinEstate(joinRecord(ssoUserGroup))...)

				w, _ := joinCall(f, joinSystem, joinAllowedACL(), ssoOrganization, "{")
				joinRequireError(w, http.StatusBadRequest, coreopenapi.InvalidRequest)
				f.requireNoUser()
			})

			It("gives the decision no name for a subject that fails the check", func() {
				f := newJoinFixture(nil, nil, joinEstate(joinRecord(ssoUserGroup))...)

				w, recorder := joinCall(f, joinSystem, joinAllowedACL(), ssoOrganization, joinBody("not-an-address"))
				out := joinRequireError(w, http.StatusBadRequest, coreopenapi.InvalidRequest)
				Expect(out.ErrorDescription).To(Equal("subject address invalid"))

				primaries := authz.Primaries(recorder.Decisions())
				Expect(primaries).To(HaveLen(1))
				Expect(primaries[0].ObjectName).To(BeEmpty())
				f.requireNoUser()
			})

			It("answers 400, not 404, for a subject that is not valid and an organization that does not exist", func() {
				f := newJoinFixture(nil, nil, joinEstate(joinRecord(ssoUserGroup))...)

				w, _ := joinCall(f, joinSystem, joinAllowedACL(), ssoUnknownOrganization, joinBody("not-an-address"))
				Expect(joinRequireError(w, http.StatusBadRequest, coreopenapi.InvalidRequest).ErrorDescription).To(Equal("subject address invalid"))
			})
		})

		Describe("Given a caller without the SSO scope", func() {
			It("answers 403 for a role without the SSO scope", func() {
				f := newJoinFixture(nil, nil, joinEstate(joinRecord(ssoUserGroup))...)

				w, _ := joinCall(f, joinSystem, ssoOtherACL(), ssoOrganization, joinBody(joinSubject))
				joinRequireError(w, http.StatusForbidden, coreopenapi.Forbidden)
				f.requireNoUser()
			})

			It("answers 403, not 400, for a role without the SSO scope that sends a body that does not parse", func() {
				f := newJoinFixture(nil, nil, joinEstate(joinRecord(ssoUserGroup))...)

				w, _ := joinCall(f, joinSystem, ssoOtherACL(), ssoOrganization, "{")
				joinRequireError(w, http.StatusForbidden, coreopenapi.Forbidden)
				f.requireNoUser()
			})
		})

		Describe("Given an organization that cannot hold a record", func() {
			It("answers 404 for an organization that does not exist", func() {
				f := newJoinFixture(nil, nil, joinEstate(joinRecord(ssoUserGroup))...)

				w, _ := joinCall(f, joinSystem, joinAllowedACL(), ssoUnknownOrganization, joinBody(joinSubject))
				joinRequireError(w, http.StatusNotFound, coreopenapi.NotFound)
			})

			It("answers 404 for an organization with no namespace before it lists groups", func() {
				listed := false
				funcs := &interceptor.Funcs{
					List: wrapList(nil, func(list client.ObjectList) {
						if isGroupList(list) {
							listed = true

							Fail("the join lists groups of an organization with no namespace")
						}
					}),
				}
				f := newJoinFixture(funcs, nil, joinEstate(joinRecord(ssoUserGroup))...)

				w, _ := joinCall(f, joinSystem, joinAllowedACL(), ssoUnprovisioned, joinBody(joinSubject))
				joinRequireError(w, http.StatusNotFound, coreopenapi.NotFound)
				Expect(listed).To(BeFalse())
			})

			It("answers 404 for an organization with no SSO record", func() {
				f := newJoinFixture(nil, nil, joinEstate(nil)...)

				joinRequireError(joinSend(f), http.StatusNotFound, coreopenapi.NotFound)
				f.requireNoUser()
			})
		})
	})

	Context("When each class of caller calls the join", func() {
		Describe("Given a valid SSO record and a new person", func() {
			call := func(caller joinCaller) (*httptest.ResponseRecorder, *joinFixture) {
				f := newJoinFixture(nil, nil, joinEstate(joinRecord(ssoUserGroup))...)
				w, _ := joinCall(f, caller, joinAllowedACL(), ssoOrganization, joinBody(joinSubject))

				return w, f
			}

			It("admits a system account on its own authority", func() {
				w, f := call(joinSystem)
				Expect(w.Code).To(Equal(http.StatusCreated), w.Body.String())
				Expect(f.userList()).To(HaveLen(1))
			})

			It("refuses a system account that impersonates a user", func() {
				w, f := call(joinImpersonatedUser)
				Expect(joinRequireError(w, http.StatusForbidden, coreopenapi.Forbidden).ErrorDescription).To(Equal(joinNoImpersonationDescription))
				f.requireNoUser()
			})

			It("refuses a system account that impersonates a service", func() {
				w, f := call(joinImpersonatedService)
				Expect(joinRequireError(w, http.StatusForbidden, coreopenapi.Forbidden).ErrorDescription).To(Equal(joinNoImpersonationDescription))
				f.requireNoUser()
			})

			It("answers 403, not 400, to a refused caller that sends a subject that is not valid", func() {
				f := newJoinFixture(nil, nil, joinEstate(joinRecord(ssoUserGroup))...)

				w, _ := joinCall(f, joinImpersonatedUser, joinAllowedACL(), ssoOrganization, joinBody("not-an-address"))
				Expect(joinRequireError(w, http.StatusForbidden, coreopenapi.Forbidden).ErrorDescription).To(Equal(joinNoImpersonationDescription))
				f.requireNoUser()
			})

			It("answers 403, not 400, to a refused caller that sends a body that does not parse", func() {
				f := newJoinFixture(nil, nil, joinEstate(joinRecord(ssoUserGroup))...)

				w, _ := joinCall(f, joinImpersonatedUser, joinAllowedACL(), ssoOrganization, "{")
				Expect(joinRequireError(w, http.StatusForbidden, coreopenapi.Forbidden).ErrorDescription).To(Equal(joinNoImpersonationDescription))
				f.requireNoUser()
			})

			It("states the join decision before it refuses a caller that is not a system account", func() {
				f := newJoinFixture(nil, nil, joinEstate(joinRecord(ssoUserGroup))...)

				w, recorder := joinCall(f, joinDirectUser, joinAllowedACL(), ssoOrganization, joinBody(joinSubject))
				joinRequireError(w, http.StatusForbidden, coreopenapi.Forbidden)

				primaries := authz.Primaries(recorder.Decisions())
				Expect(primaries).To(HaveLen(1))
				Expect(primaries[0].Operation.Action).To(Equal("join"))
				Expect(primaries[0].ObjectID).To(Equal(sso.ID(joinOrganizationID())))
			})

			It("refuses a direct user", func() {
				w, f := call(joinDirectUser)
				Expect(joinRequireError(w, http.StatusForbidden, coreopenapi.Forbidden).ErrorDescription).To(Equal(joinNotSystemDescription))
				f.requireNoUser()
			})

			It("refuses a service account", func() {
				w, f := call(joinServiceAccount)
				Expect(joinRequireError(w, http.StatusForbidden, coreopenapi.Forbidden).ErrorDescription).To(Equal(joinNotSystemDescription))
				f.requireNoUser()
			})
		})
	})

	Context("When the same account calls the users route", func() {
		Describe("Given a group that the join grants", func() {
			It("the users route still refuses the same account for a group that the join grants", func() {
				f := newJoinFixture(nil, nil, joinEstate(joinRecord(ssoUserGroup))...)

				acl := &openapi.Acl{Global: &openapi.AclEndpoints{
					{Name: "identity:users", Operations: openapi.AclOperations{openapi.Create}},
					{Name: ssoEndpointName, Operations: openapi.AclOperations{openapi.Create}},
				}}

				ctx, _ := joinContext(joinSystem, acl)
				r, err := openapi.NewPostApiV1OrganizationsOrganizationIDUsersRequest(joinIssuer, joinOrganizationID(), openapi.UserWrite{Spec: openapi.UserSpec{
					Subject:  joinSubject,
					State:    openapi.Active,
					GroupIDs: openapi.GroupIDs{ssoUserGroup},
				}})
				Expect(err).NotTo(HaveOccurred())

				r = r.WithContext(ctx)

				w := httptest.NewRecorder()
				f.h.PostApiV1OrganizationsOrganizationIDUsers(w, r, joinOrganizationID())

				out := joinRequireError(w, http.StatusForbidden, coreopenapi.Forbidden)
				Expect(out.ErrorDescription).To(ContainSubstring("is not grantable by the caller"))
				f.requireNoUser()
			})
		})
	})
})

// joinBeforeGroupList runs hook before the group list is read.
func joinBeforeGroupList(hook func()) *interceptor.Funcs {
	return &interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if isGroupList(list) {
				hook()
			}

			return c.List(ctx, list, opts...)
		},
	}
}
