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

package users

import (
	"context"
	goerrors "errors"
	"fmt"
	"net/http"

	coreopenapi "github.com/unikorn-cloud/core/pkg/openapi"
	"github.com/unikorn-cloud/core/pkg/server/errors"
	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/identity/pkg/handler/common"
	"github.com/unikorn-cloud/identity/pkg/handler/organizations"
	"github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/pkg/userdb"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
)

// Member reads the membership of subject in organization, for the SSO join.
// groups is the list of the organization that the caller read before this
// check, and the group IDs of the answer come from it.  It also returns the
// User of the subject, or nil when none exists.  The User lookup reads the
// cache, then one live Get on the deterministic name; only
// userdb.ErrUserNotFound is a cache miss.  The membership is read live.  A
// person with an OrganizationUser in any state is a member, so a suspended
// member is a member.  A nil member means that the person is not a member.
func (c *Client) Member(ctx context.Context, organization *organizations.Meta, subject string, groups *unikornv1.GroupList) (*openapi.UserRead, *unikornv1.User, error) {
	user, err := common.GetUserBySubject(ctx, userdb.NewUserDatabase(c.cache, c.namespace), c.client, c.namespace, subject)
	if kerrors.IsNotFound(err) {
		return nil, nil, nil
	}

	if err != nil {
		return nil, nil, err
	}

	resource, err := c.getOrganizationUserByGlobalUserID(ctx, organization, user.Name)
	if goerrors.Is(err, ErrReference) {
		return nil, user, nil
	}

	if err != nil {
		return nil, nil, err
	}

	return convert(resource, user, groups), user, nil
}

// JoinNewMember makes the person of subject a member of organization with
// exactly the group groupID, for the SSO join.  groups is the list that the
// caller read before its member check, and user is the User that the check
// found, nil when none exists.  It makes no grant check: the caller decides
// the grant.  The bool is true when this request made the person a member.
// It is false when the person became a member during the request: the member
// and its groups are then read live again, never taken from groups.
//
// The writes run in this order.  A User that does not exist is created,
// active, on the deterministic name.  On AlreadyExists the record is loaded and
// the member check runs again.  Then the declarative group update runs on
// groups in join mode: the person gets both halves of the membership in
// groupID, always with a patch, and leaves every other group.  The
// OrganizationUser is created last, active, so that a join that fails earlier
// grants nothing and can be sent again.
func (c *Client) JoinNewMember(ctx context.Context, organization *organizations.Meta, subject string, user *unikornv1.User, groupID string, groups *unikornv1.GroupList) (*openapi.UserRead, bool, error) {
	loaded := false

	if user == nil {
		created, existed, err := c.createJoinUser(ctx, subject)
		if err != nil {
			return nil, false, err
		}

		user, loaded = created, existed
	}

	if loaded {
		member, err := c.isMember(ctx, organization, user)
		if err != nil {
			return nil, false, err
		}

		if member {
			return c.readMember(ctx, organization, user)
		}
	}

	if err := c.reconcileGroups(ctx, user.Spec.Subject, OrganizationUserName(organization.ID, user.Name), openapi.GroupIDs{groupID}, groups, true); err != nil {
		return nil, false, err
	}

	resource, err := generateOrganizationUser(ctx, organization, &openapi.UserWrite{Spec: openapi.UserSpec{State: openapi.Active}}, user.Name)
	if err != nil {
		return nil, false, err
	}

	if err := c.client.Create(ctx, resource); err != nil {
		if kerrors.IsAlreadyExists(err) {
			return c.readMember(ctx, organization, user)
		}

		return nil, false, fmt.Errorf("%w: failed to create organization user", err)
	}

	return convert(resource, user, groups), true, nil
}

// createJoinUser creates the User of subject on its deterministic name.  The
// bool is true when another request created it first and this one loaded it.
// It never lists every User.
func (c *Client) createJoinUser(ctx context.Context, subject string) (*unikornv1.User, bool, error) {
	resource, err := c.generateGlobalUser(ctx, &openapi.UserWrite{Spec: openapi.UserSpec{Subject: subject}})
	if err != nil {
		return nil, false, err
	}

	err = c.client.Create(ctx, resource)
	if kerrors.IsAlreadyExists(err) {
		user, err := c.getCanonicalGlobalUser(ctx, subject)
		if err != nil {
			return nil, false, fmt.Errorf("%w: failed to load conflicting user", err)
		}

		return user, true, nil
	}

	if err != nil {
		return nil, false, fmt.Errorf("%w: failed to create user", err)
	}

	return resource, false, nil
}

// isMember reads live whether user has an OrganizationUser in organization.
func (c *Client) isMember(ctx context.Context, organization *organizations.Meta, user *unikornv1.User) (bool, error) {
	_, err := c.getOrganizationUserByGlobalUserID(ctx, organization, user.Name)
	if goerrors.Is(err, ErrReference) {
		return false, nil
	}

	if err != nil {
		return false, err
	}

	return true, nil
}

// readMember reads the member and its groups live, for the answer to a join of
// a person who became a member during the request.
func (c *Client) readMember(ctx context.Context, organization *organizations.Meta, user *unikornv1.User) (*openapi.UserRead, bool, error) {
	resource, err := c.getOrganizationUserByGlobalUserID(ctx, organization, user.Name)
	if err != nil {
		return nil, false, err
	}

	groups, err := c.listGroups(ctx, organization)
	if err != nil {
		return nil, false, err
	}

	return convert(resource, user, groups), false, nil
}

// joinConflict is the 409 of a group patch of the join: the group changed or
// went away after the list.  The core conflict error always says that the
// resource exists, so this error carries its own description.
func joinConflict(err error) error {
	return errors.FromOpenAPIError(http.StatusConflict, nil, &coreopenapi.Error{
		Error:            coreopenapi.Conflict,
		ErrorDescription: "a group of the organization changed during the join: send the join again",
	}).WithError(err)
}
