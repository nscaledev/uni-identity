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

package groups_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/unikorn-cloud/core/pkg/constants"
	coreerrors "github.com/unikorn-cloud/core/pkg/errors"
	"github.com/unikorn-cloud/core/pkg/server/errors"
	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"
	handlercommon "github.com/unikorn-cloud/identity/pkg/handler/common"
	"github.com/unikorn-cloud/identity/pkg/handler/groups"
	"github.com/unikorn-cloud/identity/pkg/ids"
	"github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/pkg/userdb"
	"github.com/unikorn-cloud/identity/pkg/userdb/userdbtest"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// callLog records the calls made on the live client as "Verb Kind".
type callLog struct {
	lock  sync.Mutex
	calls []string
}

func (l *callLog) add(verb string, object any) {
	l.lock.Lock()
	defer l.lock.Unlock()

	l.calls = append(l.calls, fmt.Sprintf("%s %T", verb, object))
}

func (l *callLog) count(call string) int {
	l.lock.Lock()
	defer l.lock.Unlock()

	return len(slices.DeleteFunc(slices.Clone(l.calls), func(c string) bool { return c != call }))
}

const (
	listUsers    = "List *v1alpha1.UserList"
	listOrgUsers = "List *v1alpha1.OrganizationUserList"
)

// resolutionFixture has two stores.  cache is what the user database reads, as
// the informer cache does; live is the direct client, carrying the call log.
// One shared fake would count the user database's own index Lists against the
// live client and fail on correct code.
type resolutionFixture struct {
	live   client.Client
	cache  client.Client
	calls  *callLog
	groups *groups.Client
}

func newResolutionFixture(t *testing.T) *resolutionFixture {
	t.Helper()

	calls := &callLog{}

	live := setupTestClientWith(t, &interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			calls.add("List", list)
			return c.List(ctx, list, opts...)
		},
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			calls.add("Get", obj)
			return c.Get(ctx, key, obj, opts...)
		},
	})

	scheme := runtime.NewScheme()
	require.NoError(t, unikornv1.AddToScheme(scheme))

	cache := userdbtest.NewClientBuilder(scheme).Build()

	issuer := handlercommon.IssuerValue{URL: testIssuerURL, Hostname: testIssuerHost}

	f := &resolutionFixture{
		live:   live,
		cache:  cache,
		calls:  calls,
		groups: groups.New(live, testNamespace, issuer, userdb.NewUserDatabase(cache, testNamespace)),
	}

	group := &unikornv1.Group{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testOrgNS,
			Name:      groupTestID,
			Labels:    map[string]string{constants.OrganizationLabel: testOrgID},
		},
	}
	require.NoError(t, live.Create(t.Context(), group))

	return f
}

func testUser(name, subject string) *unikornv1.User {
	return &unikornv1.User{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: name},
		Spec:       unikornv1.UserSpec{Subject: subject, State: unikornv1.UserStateActive},
	}
}

func testOrgUser(name, userName string) *unikornv1.OrganizationUser {
	return &unikornv1.OrganizationUser{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testOrgNS,
			Name:      name,
			Labels: map[string]string{
				constants.UserLabel:         userName,
				constants.OrganizationLabel: testOrgID,
			},
		},
		Spec: unikornv1.OrganizationUserSpec{State: unikornv1.UserStateActive},
	}
}

// seed puts objects in the store (cache or live) the caller names.
func seed(t *testing.T, c client.Client, objects ...client.Object) {
	t.Helper()

	for _, object := range objects {
		require.NoError(t, c.Create(t.Context(), object))
	}
}

func ownSubject(subject string) openapi.Subject {
	return openapi.Subject{Id: subject, Issuer: testIssuerURL, Email: ptr.To(subject)}
}

func (f *resolutionFixture) save(t *testing.T, subjects ...openapi.Subject) error {
	t.Helper()

	return f.groups.Update(newContext(t), ids.MustParseOrganizationID(testOrgID), groupTestID, makeGroupUpdateRequest(&subjects, nil))
}

// TestGroupSaveCallsPerSave pins the live calls a save makes for a large
// group: 20 members at our own issuer.  None may list Users, and the
// membership List happens once.  Before this, each member listed every User
// live and listed OrganizationUsers by label: 42 calls plus the write.
func TestGroupSaveCallsPerSave(t *testing.T) {
	t.Parallel()

	f := newResolutionFixture(t)

	subjects := make([]openapi.Subject, 0, 20)
	wantIDs := make([]string, 0, 20)

	for i := range 20 {
		subject := fmt.Sprintf("member-%d@example.com", i)

		name := unikornv1.GlobalUserName(subject)
		seed(t, f.cache, testUser(name, subject))
		seed(t, f.live, testUser(name, subject), testOrgUser(fmt.Sprintf("orguser-%d", i), name))

		wantIDs = append(wantIDs, fmt.Sprintf("orguser-%d", i))

		subjects = append(subjects, ownSubject(subject))
	}

	f.calls.lock.Lock()
	f.calls.calls = nil
	f.calls.lock.Unlock()

	require.NoError(t, f.save(t, subjects...))

	f.calls.lock.Lock()
	t.Logf("live calls per save: %d: %v", len(f.calls.calls), f.calls.calls)
	f.calls.lock.Unlock()

	assert.Equal(t, 0, f.calls.count(listUsers), "a save must not list Users live")
	assert.Equal(t, 1, f.calls.count(listOrgUsers), "a save lists OrganizationUsers once")
	assert.Equal(t, 0, f.calls.count("Get *v1alpha1.User"), "cache hits need no live User Get")
	assert.ElementsMatch(t, wantIDs, f.getGroup(t).Spec.UserIDs)
}

// getGroup reads the saved group from the live store.
func (f *resolutionFixture) getGroup(t *testing.T) *unikornv1.Group {
	t.Helper()

	group := &unikornv1.Group{}
	require.NoError(t, f.live.Get(t.Context(), client.ObjectKey{Namespace: testOrgNS, Name: groupTestID}, group))

	return group
}

// TestGroupSaveExternalOnlyListsNoOrganizationUsers pins that members at an
// external issuer have no OrganizationUser, so the save does not list them.
func TestGroupSaveExternalOnlyListsNoOrganizationUsers(t *testing.T) {
	t.Parallel()

	f := newResolutionFixture(t)

	require.NoError(t, f.save(t, openapi.Subject{Id: "ext-1", Issuer: "https://other.example.com"}))

	assert.Equal(t, 0, f.calls.count(listOrgUsers))
	assert.Equal(t, 0, f.calls.count(listUsers))
}

// TestGroupSaveFindsUserMissingFromCache pins the live fallback: a User invited
// a moment ago on another replica is not in this replica's cache yet.
func TestGroupSaveFindsUserMissingFromCache(t *testing.T) {
	t.Parallel()

	f := newResolutionFixture(t)

	user := testUser(unikornv1.GlobalUserName(userAliceSubject), userAliceSubject)
	seed(t, f.live, user, testOrgUser(orguserAliceID, user.Name))

	require.NoError(t, f.save(t, ownSubject(userAliceSubject)))

	assert.Equal(t, []string{orguserAliceID}, f.getGroup(t).Spec.UserIDs)
	assert.Equal(t, 1, f.calls.count("Get *v1alpha1.User"), "one live Get on a miss")
	assert.Equal(t, 0, f.calls.count(listUsers))
}

// TestGroupSaveLiveFallbackChecksSubject pins that the live Get by derived name
// must name the same person: a record at that name holding another subject is
// corrupt, not a member.
func TestGroupSaveLiveFallbackChecksSubject(t *testing.T) {
	t.Parallel()

	f := newResolutionFixture(t)

	user := testUser(unikornv1.GlobalUserName(userAliceSubject), "someone-else@example.com")
	seed(t, f.live, user, testOrgUser(orguserAliceID, user.Name))

	err := f.save(t, ownSubject(userAliceSubject))
	require.ErrorIs(t, err, coreerrors.ErrConsistency)
	assert.False(t, errors.IsBadRequest(err))
}

// TestGroupSaveLiveFallbackFoldsSubjectCase pins that the subject check after
// the live Get folds case: a User stored in another case still names the same
// person.
func TestGroupSaveLiveFallbackFoldsSubjectCase(t *testing.T) {
	t.Parallel()

	f := newResolutionFixture(t)

	user := testUser(unikornv1.GlobalUserName(userAliceSubject), strings.ToUpper(userAliceSubject))
	seed(t, f.live, user, testOrgUser(orguserAliceID, user.Name))

	require.NoError(t, f.save(t, ownSubject(userAliceSubject)))
	assert.Equal(t, []string{orguserAliceID}, f.getGroup(t).Spec.UserIDs)
}

// TestGroupSaveIgnoresMembershipInAnotherOrganization pins that the
// OrganizationUser List is scoped to this organization's namespace: the same
// user being a member elsewhere is not membership here.
func TestGroupSaveIgnoresMembershipInAnotherOrganization(t *testing.T) {
	t.Parallel()

	f := newResolutionFixture(t)

	user := testUser(unikornv1.GlobalUserName(userAliceSubject), userAliceSubject)
	seed(t, f.cache, user)

	elsewhere := testOrgUser(orguserAliceID, user.Name)
	elsewhere.Namespace = "other-org-ns"
	seed(t, f.live, elsewhere)

	err := f.save(t, ownSubject(userAliceSubject))
	require.Error(t, err)
	assert.True(t, errors.IsBadRequest(err), err.Error())
	assert.Contains(t, err.Error(), "is not a member of this organization")
}

// TestGroupSaveCanonicalUserWinsOverLegacy pins which record a subject names
// when both a legacy (random-named) and a canonical User carry it: the
// canonical one, as at sign-in.  Before, the first exact match in list order
// won, so the save could land on the legacy record's membership.
func TestGroupSaveCanonicalUserWinsOverLegacy(t *testing.T) {
	t.Parallel()

	f := newResolutionFixture(t)

	canonicalName := unikornv1.GlobalUserName(userAliceSubject)
	seed(t, f.cache, testUser("legacy-alice", userAliceSubject), testUser(canonicalName, userAliceSubject))
	seed(t, f.live, testUser("legacy-alice", userAliceSubject), testUser(canonicalName, userAliceSubject), testOrgUser(orguserAliceID, canonicalName))

	require.NoError(t, f.save(t, ownSubject(userAliceSubject)))

	assert.Equal(t, []string{orguserAliceID}, f.getGroup(t).Spec.UserIDs)
}

// TestGroupSaveResolutionErrors pins the status each way resolution can fail.
func TestGroupSaveResolutionErrors(t *testing.T) {
	t.Parallel()

	const bobSubject = userBobSubject

	tests := []struct {
		name       string
		setup      func(t *testing.T, f *resolutionFixture)
		badRequest bool
		contains   string
		consistent bool
		reference  bool
		namedOnce  bool
	}{
		{
			name: "unknown subject is 400 with the text clients see today",
			setup: func(t *testing.T, f *resolutionFixture) {
				t.Helper()

				t.Helper()
			},
			badRequest: true,
			contains:   "user with subject " + bobSubject + " does not exist",
		},
		{
			name: "two legacy users with one subject is 500",
			setup: func(t *testing.T, f *resolutionFixture) {
				t.Helper()

				seed(t, f.cache, testUser("legacy-1", bobSubject), testUser("legacy-2", bobSubject))
			},
			consistent: true,
			namedOnce:  true,
		},
		{
			name: "subject label naming another subject is 500",
			setup: func(t *testing.T, f *resolutionFixture) {
				t.Helper()

				user := testUser("legacy-labelled", "carol@example.com")
				user.Labels = map[string]string{unikornv1.UserSubjectIDLabel: unikornv1.GlobalUserName(bobSubject)}
				seed(t, f.cache, user)
			},
			reference: true,
		},
		{
			name: "record at the derived name holding another subject is 500",
			setup: func(t *testing.T, f *resolutionFixture) {
				t.Helper()

				seed(t, f.cache, testUser(unikornv1.GlobalUserName(bobSubject), "carol@example.com"))
			},
			reference: true,
		},
		{
			name: "two memberships for one user is 500",
			setup: func(t *testing.T, f *resolutionFixture) {
				t.Helper()

				user := testUser(unikornv1.GlobalUserName(bobSubject), bobSubject)
				seed(t, f.cache, user)
				seed(t, f.live, testOrgUser("orguser-1", user.Name), testOrgUser("orguser-2", user.Name))
			},
			consistent: true,
		},
		{
			name: "user without a membership is 400",
			setup: func(t *testing.T, f *resolutionFixture) {
				t.Helper()

				seed(t, f.cache, testUser(unikornv1.GlobalUserName(bobSubject), bobSubject))
			},
			badRequest: true,
			contains:   "is not a member of this organization",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			f := newResolutionFixture(t)
			test.setup(t, f)

			err := f.save(t, ownSubject(bobSubject))
			require.Error(t, err)
			assert.Equal(t, test.badRequest, errors.IsBadRequest(err), err.Error())

			if test.consistent {
				require.ErrorIs(t, err, coreerrors.ErrConsistency)
			}

			if test.namedOnce {
				assert.Equal(t, 1, strings.Count(err.Error(), bobSubject), err.Error())
			}

			if test.reference {
				require.ErrorIs(t, err, userdb.ErrResourceReference)
			}

			if test.contains != "" {
				assert.Contains(t, err.Error(), test.contains)
			}
		})
	}
}

// TestGroupSaveResolvesEverySubjectBeforeListing pins that a request naming an
// unknown member is refused before the membership List is paid for.
func TestGroupSaveResolvesEverySubjectBeforeListing(t *testing.T) {
	t.Parallel()

	f := newResolutionFixture(t)

	user := testUser(unikornv1.GlobalUserName(userAliceSubject), userAliceSubject)
	seed(t, f.cache, user)
	seed(t, f.live, testOrgUser(orguserAliceID, user.Name))

	err := f.save(t, ownSubject(userAliceSubject), ownSubject("nobody@example.com"))
	require.Error(t, err)
	assert.True(t, errors.IsBadRequest(err))
	assert.Equal(t, 0, f.calls.count(listOrgUsers))
}
