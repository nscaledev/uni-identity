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

package sso

import (
	"context"
	goerrors "errors"
	"fmt"
	"slices"

	"github.com/unikorn-cloud/core/pkg/server/errors"
	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/identity/pkg/handler/users"
	"github.com/unikorn-cloud/identity/pkg/ids"
	"github.com/unikorn-cloud/identity/pkg/openapi"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

// ErrNoDefaultGroup is the cause when the SSO record names no default group.
var ErrNoDefaultGroup = goerrors.New("the SSO record names no default group")

// JoinGroupDescription is the one description of every 422 of the join.  It
// names no cause, so the answer is the same for a record with no default
// group, a group that is not in the organization, a role that does not
// resolve and a role that grants more than read.
const JoinGroupDescription = "the organization has no default group that the join can grant"

// refusedJoin refuses a join with the one 422.  The cause goes only to the
// server log.
func refusedJoin(cause error) error {
	return errors.HTTPUnprocessableContent(JoinGroupDescription).WithError(cause)
}

// Join makes the person of subject a member of the organization, in the
// default group of its SSO record only.  subject is folded and checked
// already.  The bool is true when this request made the person a member.  The
// steps run in the order of the join route of the SSO README, and a refusal
// ends the join with no write: the organization (404, also for an
// organization with no namespace, before any read of groups), the record
// (404), one live list of the groups, the member check (a member gets its
// record and no write), the default group and its rule (422), then the writes.
// It does not read the state or the connection of the record.
func (c *Client) Join(ctx context.Context, organizationID ids.OrganizationID, subject string, members *users.Client) (*openapi.UserRead, bool, error) {
	organization, err := c.organization(ctx, organizationID)
	if err != nil {
		return nil, false, err
	}

	record, err := c.get(ctx, organization)
	if err != nil {
		return nil, false, err
	}

	groups := &unikornv1.GroupList{}

	if err := c.client.List(ctx, groups, &client.ListOptions{Namespace: organization.Namespace}); err != nil {
		return nil, false, fmt.Errorf("%w: failed to list groups", err)
	}

	member, user, err := members.Member(ctx, organization, subject, groups)
	if err != nil {
		return nil, false, err
	}

	if member != nil {
		return member, false, nil
	}

	group, err := c.joinGroup(ctx, record, groups)
	if err != nil {
		if refusedDefaultGroup(err) {
			return nil, false, refusedJoin(err)
		}

		return nil, false, err
	}

	return members.JoinNewMember(ctx, organization, subject, user, group.Name, groups)
}

// joinGroup picks the default group of the record from groups, the list whose
// objects the patch of the join uses, and runs the default-group rule on the
// roles that this listed object names.  A role that an administrator adds
// after the list changes the group, so the patch then gives 409.
func (c *Client) joinGroup(ctx context.Context, record *unikornv1.OrganizationSSO, groups *unikornv1.GroupList) (*unikornv1.Group, error) {
	if record.Spec.DefaultGroupID == nil || *record.Spec.DefaultGroupID == "" {
		return nil, ErrNoDefaultGroup
	}

	groupID := *record.Spec.DefaultGroupID

	i := slices.IndexFunc(groups.Items, func(group unikornv1.Group) bool {
		return group.Name == groupID
	})
	if i < 0 {
		return nil, fmt.Errorf("%w: group %s", ErrGroupNotFound, groupID)
	}

	if err := c.checkGroupRoles(ctx, &groups.Items[i]); err != nil {
		return nil, err
	}

	return &groups.Items[i], nil
}
