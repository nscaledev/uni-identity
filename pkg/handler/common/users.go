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

package common

import (
	"context"
	goerrors "errors"
	"fmt"

	coreerrors "github.com/unikorn-cloud/core/pkg/errors"
	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/identity/pkg/userdb"

	kerrors "k8s.io/apimachinery/pkg/api/errors"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

// GetUserByName reads a User by name from cache, and on a miss makes one live
// Get.  A User name means the same person unless a User is deleted or edited
// outside the API, so a stale cache can miss a User but not name the wrong one.
// A cache error other than NotFound is returned with no live Get.  A miss in
// both returns the live NotFound error.  See the userdb README's
// "Readers" section.
func GetUserByName(ctx context.Context, cache, live client.Reader, namespace, name string) (*unikornv1.User, error) {
	user := &unikornv1.User{}
	key := client.ObjectKey{Namespace: namespace, Name: name}

	err := cache.Get(ctx, key, user)
	if err == nil {
		return user, nil
	}

	if !kerrors.IsNotFound(err) {
		return nil, err
	}

	user = &unikornv1.User{}

	if err := live.Get(ctx, key, user); err != nil {
		return nil, err
	}

	return user, nil
}

// GetUserBySubject finds the User of subject: first through the cache, then by
// one live Get on the deterministic name of the subject.  Only
// userdb.ErrUserNotFound is a cache miss.  A subject that matches more than one
// User gives a consistency error, and any other cache error is returned with no
// live Get, so a caller never takes a failed lookup for an absent User.  A miss
// in both returns the live NotFound error unchanged, so callers test it with
// kerrors.IsNotFound.  A live read failure other than NotFound is wrapped.  A
// record at the deterministic name whose subject does not fold to the same value
// gives a consistency error.
func GetUserBySubject(ctx context.Context, users *userdb.UserDatabase, live client.Reader, namespace, subject string) (*unikornv1.User, error) {
	user, err := users.GetUser(ctx, subject)
	if err == nil {
		return user, nil
	}

	if goerrors.Is(err, userdb.ErrAmbiguousSubject) {
		return nil, fmt.Errorf("%w: subject %s matches more than one user", coreerrors.ErrConsistency, subject)
	}

	if !goerrors.Is(err, userdb.ErrUserNotFound) {
		return nil, fmt.Errorf("%w: failed to look up user with subject %s", err, subject)
	}

	user = &unikornv1.User{}

	if err := live.Get(ctx, client.ObjectKey{Namespace: namespace, Name: unikornv1.GlobalUserName(subject)}, user); err != nil {
		if kerrors.IsNotFound(err) {
			return nil, err
		}

		return nil, fmt.Errorf("%w: failed to get user with subject %s", err, subject)
	}

	if unikornv1.NormalizeSubject(user.Spec.Subject) != unikornv1.NormalizeSubject(subject) {
		return nil, fmt.Errorf("%w: canonical user subject does not match", coreerrors.ErrConsistency)
	}

	return user, nil
}
