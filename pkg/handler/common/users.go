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

	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"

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
