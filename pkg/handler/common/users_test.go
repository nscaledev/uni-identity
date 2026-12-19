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

package common_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	coreerrors "github.com/unikorn-cloud/core/pkg/errors"
	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/identity/pkg/handler/common"
	"github.com/unikorn-cloud/identity/pkg/userdb"
	"github.com/unikorn-cloud/identity/pkg/userdb/userdbtest"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

var errCacheUnavailable = errors.New("cache unavailable")
var errLiveUnavailable = errors.New("live unavailable")

// TestGetUserByName pins the order: cache first, one live Get only on a miss,
// and NotFound when both miss.
func TestGetUserByName(t *testing.T) {
	t.Parallel()

	scheme := runtime.NewScheme()
	require.NoError(t, unikornv1.AddToScheme(scheme))

	newUser := func(name string) *unikornv1.User {
		return &unikornv1.User{ObjectMeta: metav1.ObjectMeta{Namespace: "identity", Name: name}}
	}

	// liveGets counts the Gets the live client serves.
	build := func(liveGets *int, cached, live []client.Object) (client.Reader, client.Reader) {
		cache := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cached...).Build()
		liveClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(live...).WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				*liveGets++
				return c.Get(ctx, key, obj, opts...)
			},
		}).Build()

		return cache, liveClient
	}

	t.Run("cache hit makes no live call", func(t *testing.T) {
		t.Parallel()

		gets := 0
		cache, live := build(&gets, []client.Object{newUser("a")}, nil)

		user, err := common.GetUserByName(t.Context(), cache, live, "identity", "a")
		require.NoError(t, err)
		require.Equal(t, "a", user.Name)
		require.Equal(t, 0, gets)
	})

	t.Run("cache miss makes one live Get", func(t *testing.T) {
		t.Parallel()

		gets := 0
		cache, live := build(&gets, nil, []client.Object{newUser("a")})

		user, err := common.GetUserByName(t.Context(), cache, live, "identity", "a")
		require.NoError(t, err)
		require.Equal(t, "a", user.Name)
		require.Equal(t, 1, gets)
	})

	t.Run("a miss in both is NotFound", func(t *testing.T) {
		t.Parallel()

		gets := 0
		cache, live := build(&gets, nil, nil)

		_, err := common.GetUserByName(t.Context(), cache, live, "identity", "a")
		require.Error(t, err)
		require.True(t, kerrors.IsNotFound(err))
		require.Equal(t, 1, gets)
	})
	t.Run("a cache error other than NotFound is returned with no live Get", func(t *testing.T) {
		t.Parallel()

		gets := 0
		_, live := build(&gets, nil, []client.Object{newUser("a")})

		cache := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
			Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
				return errCacheUnavailable
			},
		}).Build()

		_, err := common.GetUserByName(t.Context(), cache, live, "identity", "a")
		require.ErrorIs(t, err, errCacheUnavailable)
		require.Equal(t, 0, gets)
	})
}

// TestGetUserBySubject pins the miss rule: only a cache NotFound falls through
// to one live Get, an ambiguous subject or another cache error stops with no
// live Get, and a miss in both is the live NotFound.
func TestGetUserBySubject(t *testing.T) {
	t.Parallel()

	const subject = "bob@example.com"

	scheme := runtime.NewScheme()
	require.NoError(t, unikornv1.AddToScheme(scheme))

	newUser := func(name, userSubject string) *unikornv1.User {
		return &unikornv1.User{
			ObjectMeta: metav1.ObjectMeta{Namespace: "identity", Name: name},
			Spec:       unikornv1.UserSpec{Subject: userSubject},
		}
	}

	// liveGets counts the Gets the live client serves.
	build := func(liveGets *int, cacheFuncs interceptor.Funcs, cached, live []client.Object) (*userdb.UserDatabase, client.Reader) {
		cache := userdbtest.NewClientBuilder(scheme).WithObjects(cached...).WithInterceptorFuncs(cacheFuncs).Build()
		liveClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(live...).WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				*liveGets++
				return c.Get(ctx, key, obj, opts...)
			},
		}).Build()

		return userdb.NewUserDatabase(cache, "identity"), liveClient
	}

	t.Run("cache hit makes no live call", func(t *testing.T) {
		t.Parallel()

		gets := 0
		users, live := build(&gets, interceptor.Funcs{}, []client.Object{newUser(unikornv1.GlobalUserName(subject), subject)}, nil)

		user, err := common.GetUserBySubject(t.Context(), users, live, "identity", subject)
		require.NoError(t, err)
		require.Equal(t, subject, user.Spec.Subject)
		require.Equal(t, 0, gets)
	})

	t.Run("cache miss makes one live Get", func(t *testing.T) {
		t.Parallel()

		gets := 0
		users, live := build(&gets, interceptor.Funcs{}, nil, []client.Object{newUser(unikornv1.GlobalUserName(subject), subject)})

		user, err := common.GetUserBySubject(t.Context(), users, live, "identity", subject)
		require.NoError(t, err)
		require.Equal(t, subject, user.Spec.Subject)
		require.Equal(t, 1, gets)
	})

	t.Run("miss in both is the live NotFound", func(t *testing.T) {
		t.Parallel()

		gets := 0
		users, live := build(&gets, interceptor.Funcs{}, nil, nil)

		_, err := common.GetUserBySubject(t.Context(), users, live, "identity", subject)
		require.True(t, kerrors.IsNotFound(err), "got %v", err)
		require.IsType(t, &kerrors.StatusError{}, err)
		require.Equal(t, 1, gets)
	})

	t.Run("ambiguous subject is a consistency error with no live Get", func(t *testing.T) {
		t.Parallel()

		gets := 0
		users, live := build(&gets, interceptor.Funcs{}, []client.Object{newUser("legacy-1", subject), newUser("legacy-2", subject)}, nil)

		_, err := common.GetUserBySubject(t.Context(), users, live, "identity", subject)
		require.ErrorIs(t, err, coreerrors.ErrConsistency)
		require.False(t, kerrors.IsNotFound(err))
		require.Equal(t, 0, gets)
	})

	t.Run("cache error is returned with no live Get", func(t *testing.T) {
		t.Parallel()

		gets := 0
		funcs := interceptor.Funcs{
			Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
				return errCacheUnavailable
			},
		}
		users, live := build(&gets, funcs, nil, []client.Object{newUser(unikornv1.GlobalUserName(subject), subject)})

		_, err := common.GetUserBySubject(t.Context(), users, live, "identity", subject)
		require.ErrorIs(t, err, errCacheUnavailable)
		require.False(t, kerrors.IsNotFound(err))
		require.Equal(t, 0, gets)
	})

	t.Run("live read failure other than NotFound is wrapped", func(t *testing.T) {
		t.Parallel()

		cache := userdbtest.NewClientBuilder(scheme).Build()
		live := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
			Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
				return errLiveUnavailable
			},
		}).Build()

		_, err := common.GetUserBySubject(t.Context(), userdb.NewUserDatabase(cache, "identity"), live, "identity", subject)
		require.ErrorIs(t, err, errLiveUnavailable)
		require.ErrorContains(t, err, subject)
		require.False(t, kerrors.IsNotFound(err))
	})

	t.Run("live record holding another subject is a consistency error", func(t *testing.T) {
		t.Parallel()

		gets := 0
		users, live := build(&gets, interceptor.Funcs{}, nil, []client.Object{newUser(unikornv1.GlobalUserName(subject), "carol@example.com")})

		_, err := common.GetUserBySubject(t.Context(), users, live, "identity", subject)
		require.ErrorIs(t, err, coreerrors.ErrConsistency)
	})

	t.Run("live record in another case is accepted", func(t *testing.T) {
		t.Parallel()

		gets := 0
		users, live := build(&gets, interceptor.Funcs{}, nil, []client.Object{newUser(unikornv1.GlobalUserName(subject), "Bob@Example.com")})

		user, err := common.GetUserBySubject(t.Context(), users, live, "identity", subject)
		require.NoError(t, err)
		require.Equal(t, "Bob@Example.com", user.Spec.Subject)
	})
}
