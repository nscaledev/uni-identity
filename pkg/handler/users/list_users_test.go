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

package users_test

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	coreerrors "github.com/unikorn-cloud/core/pkg/errors"
	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"
	handlercommon "github.com/unikorn-cloud/identity/pkg/handler/common"
	"github.com/unikorn-cloud/identity/pkg/handler/users"
	"github.com/unikorn-cloud/identity/pkg/ids"

	"k8s.io/apimachinery/pkg/runtime"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// listFixture has two stores: live is the direct client with the call counts,
// cache is the informer cache the member Users are read from.
type listFixture struct {
	usersClient *users.Client
	userLists   *int
	userGets    *int
	lock        *sync.Mutex
}

func newListFixture(t *testing.T, cached []client.Object, live []client.Object) *listFixture {
	t.Helper()

	f := &listFixture{userLists: new(int), userGets: new(int), lock: &sync.Mutex{}}

	fixture := newUserTestFixtureWithObjects(t, live, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*unikornv1.UserList); ok {
				f.lock.Lock()
				*f.userLists++
				f.lock.Unlock()
			}

			return c.List(ctx, list, opts...)
		},
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*unikornv1.User); ok {
				f.lock.Lock()
				*f.userGets++
				f.lock.Unlock()
			}

			return c.Get(ctx, key, obj, opts...)
		},
	})

	scheme := runtime.NewScheme()
	require.NoError(t, unikornv1.AddToScheme(scheme))

	cache := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cached...).Build()

	issuer := handlercommon.IssuerValue{URL: testIssuerURL, Hostname: testIssuerHost}
	f.usersClient = users.New(fixture.client, cache, testNamespace, issuer)

	return f
}

func (f *listFixture) list(t *testing.T) (int, error) {
	t.Helper()

	result, err := f.usersClient.List(newContext(t), ids.MustParseOrganizationID(testOrgID))

	return len(result), err
}

// TestListReadsMemberUsersFromTheCache pins the calls a list makes at a
// large organization: 20 members, every User cached.  No User is listed or
// read live.  Before this, every User in the estate was listed live.
func TestListReadsMemberUsersFromTheCache(t *testing.T) {
	t.Parallel()

	cached := make([]client.Object, 0, 20)
	live := make([]client.Object, 0, 20)

	for i := range 20 {
		name := fmt.Sprintf("user-%d", i)
		cached = append(cached, newGlobalUser(name, fmt.Sprintf("member-%d@example.com", i)))
		live = append(live, newOrganizationUser(fmt.Sprintf("orguser-%d", i), name))
	}

	f := newListFixture(t, cached, live)

	n, err := f.list(t)
	require.NoError(t, err)
	assert.Equal(t, 20, n)
	assert.Equal(t, 0, *f.userLists, "a list must not list Users live")
	assert.Equal(t, 0, *f.userGets, "cache hits need no live User Get")
}

// TestListFindsAMemberUserMissingFromTheCache pins the live fallback: a User
// created a moment ago is not in the cache yet.
func TestListFindsAMemberUserMissingFromTheCache(t *testing.T) {
	t.Parallel()

	f := newListFixture(t, nil, []client.Object{
		newGlobalUser(userAliceID, userAliceSubject),
		newOrganizationUser(orgUserAliceID, userAliceID),
	})

	result, err := f.usersClient.List(newContext(t), ids.MustParseOrganizationID(testOrgID))
	require.NoError(t, err)
	require.Len(t, result, 1)
	assert.Equal(t, userAliceSubject, result[0].Spec.Subject)
	assert.Equal(t, 1, *f.userGets)
	assert.Equal(t, 0, *f.userLists)
}

// TestListFailsWhenAMemberUserIsMissingEverywhere pins that a membership with
// no User in the cache or live is a consistency error, not a skipped member.
func TestListFailsWhenAMemberUserIsMissingEverywhere(t *testing.T) {
	t.Parallel()

	f := newListFixture(t, []client.Object{newGlobalUser(userBobID, userBobSubject)}, []client.Object{
		newOrganizationUser(orgUserBobID, userBobID),
		newOrganizationUser(orgUserAliceID, userAliceID),
	})

	_, err := f.list(t)
	require.ErrorIs(t, err, coreerrors.ErrConsistency)
}

// TestListPairsEachMemberWithItsOwnUser pins that each row carries the User of
// its own member: the subject on every row is that member's, not another's.
func TestListPairsEachMemberWithItsOwnUser(t *testing.T) {
	t.Parallel()

	subjects := map[string]string{"orguser-a": "a@example.com", "orguser-b": "b@example.com", "orguser-c": "c@example.com"}

	cached := make([]client.Object, 0, len(subjects))
	live := make([]client.Object, 0, len(subjects))

	for member, subject := range subjects {
		name := "user-" + member
		cached = append(cached, newGlobalUser(name, subject))
		live = append(live, newOrganizationUser(member, name))
	}

	f := newListFixture(t, cached, live)

	result, err := f.usersClient.List(newContext(t), ids.MustParseOrganizationID(testOrgID))
	require.NoError(t, err)
	require.Len(t, result, len(subjects))

	for _, row := range result {
		assert.Equal(t, subjects[row.Metadata.Id], row.Spec.Subject, "row %s", row.Metadata.Id)
	}
}
