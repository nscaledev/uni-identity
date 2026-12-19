/*
Copyright 2025 the Unikorn Authors.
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
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/unikorn-cloud/core/pkg/constants"
	coreerrors "github.com/unikorn-cloud/core/pkg/errors"
	coreopenapi "github.com/unikorn-cloud/core/pkg/openapi"
	"github.com/unikorn-cloud/core/pkg/server/conversion"
	"github.com/unikorn-cloud/core/pkg/server/errors"
	"github.com/unikorn-cloud/core/pkg/util"
	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/identity/pkg/authz"
	"github.com/unikorn-cloud/identity/pkg/handler/common"
	"github.com/unikorn-cloud/identity/pkg/handler/organizations"
	"github.com/unikorn-cloud/identity/pkg/ids"
	"github.com/unikorn-cloud/identity/pkg/openapi"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

var (
	ErrReference = goerrors.New("resource reference error")
)

func organizationUserNamespace() uuid.UUID {
	return uuid.MustParse("8e3214bc-cfd9-4b83-9390-8a6512966c12")
}

func organizationUserSeed(organizationID ids.OrganizationID, userID string) string {
	return organizationID.String() + ":" + userID
}

// Client is responsible for user management.
type Client struct {
	// commonOptions contains shared handler configuration (issuer, hostname, etc.).
	issuer common.IssuerValue
	// client is the Kubernetes client.
	client client.Client
	// cache is the informer cache.  The organization user list reads each
	// member's User from it, so it does not list every User.
	cache client.Reader
	// namespace is the namespace the identity service is running in.
	namespace string
}

// New creates a new user client.
func New(client client.Client, cache client.Reader, namespace string, issuer common.IssuerValue) *Client {
	return &Client{
		issuer:    issuer,
		client:    client,
		cache:     cache,
		namespace: namespace,
	}
}

// listGroups returns an exhaustive list of all groups a user can be a member of.
func (c *Client) listGroups(ctx context.Context, organization *organizations.Meta) (*unikornv1.GroupList, error) {
	result := &unikornv1.GroupList{}

	if err := c.client.List(ctx, result, &client.ListOptions{Namespace: organization.Namespace}); err != nil {
		return nil, fmt.Errorf("%w: failed to list groups", err)
	}

	return result, nil
}

// subjectByID matches a stored subject on ID alone, the way pkg/rbac resolves
// membership.  A record written before subject issuers existed carries an empty
// one, so an issuer-qualified match would miss it — appending a duplicate on a
// write, and on a remove deleting only the record this deployment wrote while
// the legacy one survives and keeps conferring the group's roles.  The write
// path asks the same question the gate does (see GroupSpec.HasMemberByID).
func subjectByID(id string) func(unikornv1.GroupSubject) bool {
	canonical := unikornv1.NormalizeSubject(id)

	return func(s unikornv1.GroupSubject) bool {
		return unikornv1.NormalizeSubject(s.ID) == canonical
	}
}

// removeFromGroup removes the UserID and every subject record naming the same
// principal, matched by ID.  Matching issuer-qualified here would leave a legacy
// empty-issuer record behind, so the caller would still be an RBAC member of the
// group after a remove that reported success — a silent non-revocation.
func removeFromGroup(subject unikornv1.GroupSubject, orgUserID string, updated *unikornv1.Group) bool {
	var needsPatching bool

	userIDs := slices.DeleteFunc(updated.Spec.UserIDs, func(id string) bool {
		return id == orgUserID
	})
	if len(userIDs) != len(updated.Spec.UserIDs) {
		updated.Spec.UserIDs = userIDs
		needsPatching = true
	}

	subjects := slices.DeleteFunc(updated.Spec.Subjects, subjectByID(subject.ID))
	if len(subjects) != len(updated.Spec.Subjects) {
		updated.Spec.Subjects = subjects
		needsPatching = true
	}

	return needsPatching
}

// addToGroup writes the user into whichever membership representations do not
// already hold it, and reports whether anything changed.  Callers run the grant
// guard first.  The guard exempts only a subject already in the group: filling
// in the UserIDs half of that membership confers nothing, because RBAC reads
// Subjects only.  Subjects are matched by ID alone, the way pkg/rbac resolves
// membership: the same principal written by a different handler, or stored as
// a legacy record before issuers existed, carries a different Email or issuer
// and must not be appended again.
func addToGroup(subject unikornv1.GroupSubject, orgUserID string, updated *unikornv1.Group) bool {
	var needsPatching bool

	if orgUserID != "" && !slices.Contains(updated.Spec.UserIDs, orgUserID) {
		updated.Spec.UserIDs = append(updated.Spec.UserIDs, orgUserID)
		needsPatching = true
	}

	if !slices.ContainsFunc(updated.Spec.Subjects, subjectByID(subject.ID)) {
		updated.Spec.Subjects = append(updated.Spec.Subjects, subject)
		needsPatching = true
	}

	return needsPatching
}

// validateGroupAdditions checks every group the user would newly join before
// any of them is written.  Joining a group confers its roles, so each is a
// grant the caller has to be able to make; running the whole set up front
// keeps a refusal from landing after an earlier group has already been
// patched.  Groups the user is only leaving, or already belongs to, confer
// nothing and are skipped.
func (c *Client) validateGroupAdditions(ctx context.Context, organizationID ids.OrganizationID, subjectID string, groupIDs openapi.GroupIDs, groups *unikornv1.GroupList) error {
	// Reconciliation below can only act on groups that exist, so an ID naming
	// none of them would otherwise be dropped without the caller being told.
	if err := common.ValidateGroupsExist(groupIDs, groups); err != nil {
		return err
	}

	for i := range groups.Items {
		group := &groups.Items[i]

		if !slices.Contains(groupIDs, group.Name) {
			continue
		}

		// A subject already in the group confers its roles, so writing the
		// legacy UserIDs half grants nothing. UserIDs alone do not grant roles.
		if group.Spec.HasMemberByID(subjectID) {
			continue
		}

		if err := common.AllowGroupMembershipAddition(ctx, c.client, c.namespace, organizationID, group); err != nil {
			return err
		}
	}

	return nil
}

// groupSubject builds the membership subject for a user of this deployment's
// own issuer.
func (c *Client) groupSubject(userSubject string) unikornv1.GroupSubject {
	// Fold the stored subject.  A record that kubectl-unikorn or an older
	// writer stored can hold another case, and the entry must carry the form
	// that every other writer stores.
	userSubject = unikornv1.NormalizeSubject(userSubject)

	return unikornv1.GroupSubject{
		ID:     userSubject,
		Email:  userSubject,
		Issuer: c.issuer.URL,
	}
}

// updateGroups takes a user's subject and a requested list of groups and adds to
// the groups it should be a member of and removes itself from groups it shouldn't.
//
// This writes.  It does no grant checking of its own: callers must run
// validateGroupAdditions over the same group list first, before they make any
// other write, so a refusal cannot leave an earlier part of the request
// applied.
func (c *Client) updateGroups(ctx context.Context, userSubject, orgUserID string, groupIDs openapi.GroupIDs, groups *unikornv1.GroupList) error {
	return c.reconcileGroups(ctx, userSubject, orgUserID, groupIDs, groups, false)
}

// reconcileGroups is the declarative group update of updateGroups.  join is
// the mode of the SSO join: each group in groupIDs gets a patch also when its
// membership does not change, so the optimistic lock on the listed object
// catches a change of the group after the list, and a NotFound of a patch
// gives 409, because the group went away after the list.
func (c *Client) reconcileGroups(ctx context.Context, userSubject, orgUserID string, groupIDs openapi.GroupIDs, groups *unikornv1.GroupList, join bool) error {
	// Callers supply the subject from the user they created or loaded.
	subject := c.groupSubject(userSubject)

	for i := range groups.Items {
		current := &groups.Items[i]
		updated := current.DeepCopy()

		var needsPatching bool

		if slices.Contains(groupIDs, current.Name) {
			needsPatching = addToGroup(subject, orgUserID, updated) || join
		} else {
			needsPatching = removeFromGroup(subject, orgUserID, updated)
		}

		if !needsPatching {
			continue
		}

		if err := c.client.Patch(ctx, updated, client.MergeFromWithOptions(current, &client.MergeFromWithOptimisticLock{})); err != nil {
			if join && (kerrors.IsConflict(err) || kerrors.IsNotFound(err)) {
				return joinConflict(err)
			}

			if kerrors.IsConflict(err) {
				return errors.HTTPConflict().WithError(err)
			}

			return fmt.Errorf("%w: failed to patch group", err)
		}

		// Reflect the change in the caller's in-memory list so responses can be
		// built from it without a reload.
		groups.Items[i] = *updated
	}

	return nil
}

func (c *Client) get(ctx context.Context, organization *organizations.Meta, userID string) (*unikornv1.OrganizationUser, error) {
	result := &unikornv1.OrganizationUser{}

	if err := c.client.Get(ctx, client.ObjectKey{Namespace: organization.Namespace, Name: userID}, result); err != nil {
		if kerrors.IsNotFound(err) {
			return nil, errors.HTTPNotFound().WithError(err)
		}

		return nil, fmt.Errorf("%w: failed to get user", err)
	}

	return result, nil
}

func generateUserState(in openapi.UserState) unikornv1.UserState {
	switch in {
	case openapi.Active:
		return unikornv1.UserStateActive
	case openapi.Pending:
		return unikornv1.UserStatePending
	case openapi.Suspended:
		return unikornv1.UserStateSuspended
	}

	return ""
}

func (c *Client) generateGlobalUser(ctx context.Context, in *openapi.UserWrite) (*unikornv1.User, error) {
	metadata := &coreopenapi.ResourceWriteMetadata{
		Name: constants.UndefinedName,
	}

	out := &unikornv1.User{
		ObjectMeta: conversion.NewDeterministicObjectMetadata(metadata, c.namespace, unikornv1.GlobalUserNamespace(), in.Spec.Subject).WithLabel(unikornv1.UserSubjectIDLabel, unikornv1.GlobalUserName(in.Spec.Subject)).Get(),
		Spec: unikornv1.UserSpec{
			Subject: in.Spec.Subject,
			State:   unikornv1.UserStateActive,
		},
	}

	if err := common.SetIdentityMetadata(ctx, &out.ObjectMeta); err != nil {
		return nil, fmt.Errorf("%w: failed to set identity metadata", err)
	}

	if in.Metadata != nil {
		out.Spec.Tags = conversion.GenerateTagList(in.Metadata.Tags)
	}

	return out, nil
}

func generateOrganizationUser(ctx context.Context, organization *organizations.Meta, in *openapi.UserWrite, userID string) (*unikornv1.OrganizationUser, error) {
	metadata := &coreopenapi.ResourceWriteMetadata{
		Name: constants.UndefinedName,
	}

	out := &unikornv1.OrganizationUser{
		ObjectMeta: conversion.NewDeterministicObjectMetadata(metadata, organization.Namespace, organizationUserNamespace(), organizationUserSeed(organization.ID, userID)).WithLabel(constants.UserLabel, userID).Get(),
		Spec: unikornv1.OrganizationUserSpec{
			State: generateUserState(in.Spec.State),
		},
	}

	if err := common.SetIdentityMetadataOrganizationScope(ctx, &out.ObjectMeta, organization.ID); err != nil {
		return nil, fmt.Errorf("%w: failed to set identity metadata", err)
	}

	return out, nil
}

// OrganizationUserName is the stored name of the OrganizationUser that joins a
// global user to an organization. The load-test fixtures derive it the same way.
func OrganizationUserName(organizationID ids.OrganizationID, userID string) string {
	return util.GenerateDeterministicResourceID(organizationUserNamespace(), organizationUserSeed(organizationID, userID))
}

func convertUserState(in unikornv1.UserState) openapi.UserState {
	switch in {
	case unikornv1.UserStateActive:
		return openapi.Active
	case unikornv1.UserStatePending:
		return openapi.Pending
	case unikornv1.UserStateSuspended:
		return openapi.Suspended
	}

	return ""
}

func convert(in *unikornv1.OrganizationUser, user *unikornv1.User, groups *unikornv1.GroupList) *openapi.UserRead {
	out := &openapi.UserRead{
		Metadata: conversion.OrganizationScopedResourceReadMetadata(in, in.Spec.Tags),
		Spec: openapi.UserSpec{
			Subject:  user.Spec.Subject,
			State:    convertUserState(in.Spec.State),
			GroupIDs: make(openapi.GroupIDs, 0, len(groups.Items)),
		},
	}

	var lastActive *metav1.Time

	for _, session := range user.Spec.Sessions {
		if session.LastAuthentication == nil {
			continue
		}

		if lastActive == nil {
			lastActive = session.LastAuthentication
			continue
		}

		if session.LastAuthentication.After(lastActive.Time) {
			lastActive = session.LastAuthentication
		}
	}

	if lastActive != nil {
		lastActiveTime := lastActive.Time
		out.Status.LastActive = &lastActiveTime
	}

	// Report membership the way RBAC resolves it. A legacy UserIDs entry alone
	// does not confer roles and is not reported.
	for _, group := range groups.Items {
		if group.Spec.HasMemberByID(user.Spec.Subject) {
			out.Spec.GroupIDs = append(out.Spec.GroupIDs, group.Name)
		}
	}

	return out
}

// convertList converts the organization's members, each paired with its User
// from users, keyed by user name.
func convertList(in *unikornv1.OrganizationUserList, users map[string]*unikornv1.User, groups *unikornv1.GroupList) (openapi.Users, error) {
	out := make(openapi.Users, len(in.Items))

	for i := range in.Items {
		user, ok := users[in.Items[i].Labels[constants.UserLabel]]
		if !ok {
			return nil, fmt.Errorf("%w: failed to lookup user", coreerrors.ErrConsistency)
		}

		out[i] = *convert(&in.Items[i], user, groups)
	}

	slices.SortStableFunc(out, func(a, b openapi.UserRead) int {
		return strings.Compare(a.Spec.Subject, b.Spec.Subject)
	})

	return out, nil
}

func (c *Client) getGlobalUserByID(ctx context.Context, id string) (*unikornv1.User, error) {
	user := &unikornv1.User{}

	if err := c.client.Get(ctx, client.ObjectKey{Namespace: c.namespace, Name: id}, user); err != nil {
		return nil, fmt.Errorf("%w: failed to get user", err)
	}

	return user, nil
}

func (c *Client) getGlobalUser(ctx context.Context, subject string) (*unikornv1.User, error) {
	users := &unikornv1.UserList{}

	if err := c.client.List(ctx, users, &client.ListOptions{Namespace: c.namespace}); err != nil {
		return nil, fmt.Errorf("%w: failed to list users", err)
	}

	index, ambiguous := unikornv1.MatchSubject(users.Items, subject)
	if ambiguous {
		return nil, fmt.Errorf("%w: subject %q matches more than one user", coreerrors.ErrConsistency, subject)
	}

	matches := 0

	for _, user := range users.Items {
		if user.Spec.Subject == subject {
			matches++
		}
	}

	if matches > 1 {
		return nil, fmt.Errorf("%w: multiple legacy users have subject %q", coreerrors.ErrConsistency, subject)
	}

	if index < 0 {
		return nil, ErrReference
	}

	return users.Items[index].DeepCopy(), nil
}

func (c *Client) getCanonicalGlobalUser(ctx context.Context, subject string) (*unikornv1.User, error) {
	user := &unikornv1.User{}

	if err := c.client.Get(ctx, client.ObjectKey{Namespace: c.namespace, Name: unikornv1.GlobalUserName(subject)}, user); err != nil {
		if kerrors.IsNotFound(err) {
			return nil, ErrReference
		}

		return nil, fmt.Errorf("%w: failed to get canonical user", err)
	}

	if unikornv1.NormalizeSubject(user.Spec.Subject) != unikornv1.NormalizeSubject(subject) {
		return nil, fmt.Errorf("%w: canonical user subject does not match", coreerrors.ErrConsistency)
	}

	return user, nil
}

// getConflictingGlobalUser loads the record that won a create race for the
// deterministic name.
func (c *Client) getConflictingGlobalUser(ctx context.Context, subject string) (*unikornv1.User, error) {
	if _, err := c.getCanonicalGlobalUser(ctx, subject); err != nil {
		return nil, fmt.Errorf("%w: failed to load conflicting user", err)
	}

	// A legacy record can have been written beside the one that won.
	user, err := c.getGlobalUser(ctx, subject)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to load conflicting user", err)
	}

	return user, nil
}

func (c *Client) getOrCreateGlobalUser(ctx context.Context, request *openapi.UserWrite) (*unikornv1.User, error) {
	user, err := c.getGlobalUser(ctx, request.Spec.Subject)
	if err == nil {
		return user, nil
	}

	if !goerrors.Is(err, ErrReference) {
		return nil, fmt.Errorf("%w: failed to create global user", err)
	}

	resource, err := c.generateGlobalUser(ctx, request)
	if err != nil {
		return nil, err
	}

	if err := c.client.Create(ctx, resource); err != nil {
		if kerrors.IsAlreadyExists(err) {
			return c.getConflictingGlobalUser(ctx, request.Spec.Subject)
		}

		return nil, fmt.Errorf("%w: failed to create user", err)
	}

	return resource, nil
}

// getOrganizationUserByGlobalUserID lists by label rather than getting the
// deterministic name, so a legacy record beside the deterministic one is
// reported as a consistency error instead of being hidden.
func (c *Client) getOrganizationUserByGlobalUserID(ctx context.Context, organization *organizations.Meta, globalUserID string) (*unikornv1.OrganizationUser, error) {
	selector := labels.SelectorFromSet(labels.Set{
		constants.OrganizationLabel: organization.ID.String(),
		constants.UserLabel:         globalUserID,
	})

	result := &unikornv1.OrganizationUserList{}
	if err := c.client.List(ctx, result, &client.ListOptions{Namespace: organization.Namespace, LabelSelector: selector}); err != nil {
		return nil, fmt.Errorf("%w: failed to list organization users", err)
	}

	switch len(result.Items) {
	case 0:
		return nil, ErrReference
	case 1:
		return &result.Items[0], nil
	default:
		return nil, fmt.Errorf("%w: multiple organization users reference global user", coreerrors.ErrConsistency)
	}
}

func (c *Client) getCanonicalOrganizationUser(ctx context.Context, organization *organizations.Meta, globalUserID string) (*unikornv1.OrganizationUser, error) {
	result := &unikornv1.OrganizationUser{}

	if err := c.client.Get(ctx, client.ObjectKey{Namespace: organization.Namespace, Name: OrganizationUserName(organization.ID, globalUserID)}, result); err != nil {
		if kerrors.IsNotFound(err) {
			return nil, ErrReference
		}

		return nil, fmt.Errorf("%w: failed to get canonical organization user", err)
	}

	if result.Labels[constants.OrganizationLabel] != organization.ID.String() || result.Labels[constants.UserLabel] != globalUserID {
		return nil, fmt.Errorf("%w: canonical organization user does not match", coreerrors.ErrConsistency)
	}

	return result, nil
}

// getConflictingOrganizationUser loads the record that won a create race for
// the deterministic name.
func (c *Client) getConflictingOrganizationUser(ctx context.Context, organization *organizations.Meta, globalUserID string) (*unikornv1.OrganizationUser, error) {
	if _, err := c.getCanonicalOrganizationUser(ctx, organization, globalUserID); err != nil {
		return nil, fmt.Errorf("%w: failed to load conflicting organization user", err)
	}

	// A legacy record can have been written beside the one that won.
	organizationUser, err := c.getOrganizationUserByGlobalUserID(ctx, organization, globalUserID)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to load conflicting organization user", err)
	}

	return organizationUser, nil
}

func (c *Client) getOrCreateOrganizationUser(ctx context.Context, organization *organizations.Meta, request *openapi.UserWrite, globalUserID string) (*unikornv1.OrganizationUser, error) {
	resource, err := c.getOrganizationUserByGlobalUserID(ctx, organization, globalUserID)
	if err == nil {
		// Create is idempotent: an existing membership is returned as-is. Call Update
		// to intentionally change organization-local state.
		return resource, nil
	}

	if !goerrors.Is(err, ErrReference) {
		return nil, fmt.Errorf("%w: failed to create organization user", err)
	}

	resource, err = generateOrganizationUser(ctx, organization, request, globalUserID)
	if err != nil {
		return nil, err
	}

	if err := c.client.Create(ctx, resource); err != nil {
		if kerrors.IsAlreadyExists(err) {
			return c.getConflictingOrganizationUser(ctx, organization, globalUserID)
		}

		return nil, fmt.Errorf("%w: failed to create organization user", err)
	}

	return resource, nil
}

// CheckSubject checks a subject that a caller sends for a new member and
// returns its folded form.  Any account that is not email based must use
// kubectl-unikorn to create it, e.g. users for unikorn services.  The fold
// changes only A to Z, so a subject that a full lower-casing would change in
// any other way is refused.  The users route and the SSO join both use it.
func CheckSubject(subject string) (string, error) {
	if !unikornv1.IsBareAddress(strings.TrimSpace(subject)) {
		return "", errors.OAuth2InvalidRequest("subject address invalid")
	}

	if !unikornv1.LowersOnlyASCII(subject) {
		return "", errors.OAuth2InvalidRequest("subject address has a non-ASCII capital letter")
	}

	return unikornv1.NormalizeSubject(subject), nil
}

// Create makes a new user.  This creates a new user in an organization, but they
// reference a unique user resource, so we need to get or create the underlying record
// first, then add to the organization.
func (c *Client) Create(ctx context.Context, organizationID ids.OrganizationID, request *openapi.UserWrite) (*openapi.UserRead, error) {
	subject, err := CheckSubject(request.Spec.Subject)
	if err != nil {
		return nil, err
	}

	// Store the folded subject, so that a new global record stores the
	// canonical form.  The lookups accept either case, so an existing record
	// in another case is reused.
	request.Spec.Subject = subject

	organization, err := organizations.New(c.client, c.namespace).GetMetadata(ctx, organizationID)
	if err != nil {
		return nil, err
	}

	groups, err := c.listGroups(ctx, organization)
	if err != nil {
		return nil, err
	}

	// Settle the group grants before any record exists.  Writing the user
	// first and refusing afterwards would leave a global user and an
	// organization membership behind for an account the caller was told it
	// could not create.  Create is idempotent, so the subject can already be
	// in some of these groups.  Those confer nothing new and are skipped.
	if err := c.validateGroupAdditions(ctx, organization.ID, request.Spec.Subject, request.Spec.GroupIDs, groups); err != nil {
		return nil, err
	}

	user, err := c.getOrCreateGlobalUser(ctx, request)
	if err != nil {
		return nil, err
	}

	resource, err := c.getOrCreateOrganizationUser(ctx, organization, request, user.Name)
	if err != nil {
		return nil, err
	}

	if err := c.updateGroups(ctx, user.Spec.Subject, resource.Name, request.Spec.GroupIDs, groups); err != nil {
		return nil, err
	}

	return convert(resource, user, groups), nil
}

// List retrieves information about all users in the organization.
func (c *Client) List(ctx context.Context, organizationID ids.OrganizationID) (openapi.Users, error) {
	organization, err := organizations.New(c.client, c.namespace).GetMetadata(ctx, organizationID)
	if err != nil {
		return nil, err
	}

	result := &unikornv1.OrganizationUserList{}

	if err := c.client.List(ctx, result, &client.ListOptions{Namespace: organization.Namespace}); err != nil {
		return nil, fmt.Errorf("%w: failed to list users", err)
	}

	users, err := c.membersUsers(ctx, result)
	if err != nil {
		return nil, err
	}

	groups, err := c.listGroups(ctx, organization)
	if err != nil {
		return nil, err
	}

	return convertList(result, users, groups)
}

// membersUsers reads the User of each member, by name, from the cache with one
// live Get on a miss.  A User missing from both is left out, and convertList
// reports it.  See the README's "Read Model Aggregation" section.
func (c *Client) membersUsers(ctx context.Context, members *unikornv1.OrganizationUserList) (map[string]*unikornv1.User, error) {
	users := make(map[string]*unikornv1.User, len(members.Items))

	for i := range members.Items {
		name := members.Items[i].Labels[constants.UserLabel]

		user, err := common.GetUserByName(ctx, c.cache, c.client, c.namespace, name)
		if err != nil {
			if kerrors.IsNotFound(err) {
				continue
			}

			return nil, fmt.Errorf("%w: failed to get user", err)
		}

		users[name] = user
	}

	return users, nil
}

func (c *Client) patchOrganizationUser(ctx context.Context, updated, current *unikornv1.OrganizationUser) error {
	if err := c.client.Patch(ctx, updated, client.MergeFromWithOptions(current, &client.MergeFromWithOptimisticLock{})); err != nil {
		if kerrors.IsConflict(err) {
			return errors.HTTPConflict().WithError(err)
		}

		return fmt.Errorf("%w: failed to patch user", err)
	}

	return nil
}

// Update modifies any metadata for the user if it exists.  If a matching account
// doesn't exist it raises an error.
func (c *Client) Update(ctx context.Context, organizationID ids.OrganizationID, userID string, request *openapi.UserWrite) (*openapi.UserRead, error) {
	organization, err := organizations.New(c.client, c.namespace).GetMetadata(ctx, organizationID)
	if err != nil {
		return nil, err
	}

	current, err := c.get(ctx, organization, userID)
	if err != nil {
		return nil, err
	}

	user, err := c.getGlobalUserByID(ctx, current.Labels[constants.UserLabel])
	if err != nil {
		return nil, err
	}

	groups, err := c.listGroups(ctx, organization)
	if err != nil {
		return nil, err
	}

	// Settle every grant in the request before the first write.  The state,
	// tags and label changes below land on the organization user record, so a
	// membership refusal discovered after them would have already applied
	// part of a request the caller was told it could not make.
	if err := c.validateGroupAdditions(ctx, organization.ID, user.Spec.Subject, request.Spec.GroupIDs, groups); err != nil {
		return nil, err
	}

	required, err := generateOrganizationUser(ctx, organization, request, current.Labels[constants.UserLabel])
	if err != nil {
		return nil, err
	}

	if err := conversion.UpdateObjectMetadata(required, current, common.IdentityMetadataMutator); err != nil {
		return nil, fmt.Errorf("%w: failed to merge metadata", err)
	}

	updated := current.DeepCopy()
	updated.Labels = required.Labels
	updated.Annotations = required.Annotations
	updated.Spec = required.Spec

	if err := c.patchOrganizationUser(ctx, updated, current); err != nil {
		return nil, err
	}

	if err := c.updateGroups(ctx, user.Spec.Subject, userID, request.Spec.GroupIDs, groups); err != nil {
		return nil, err
	}

	// updateGroups applies its membership changes to the in-memory group list, so
	// the response reflects the update just made without a reload.
	return convert(updated, user, groups), nil
}

// Delete removes the user and revokes the access token.
func (c *Client) Delete(ctx context.Context, organizationID ids.OrganizationID, userID string) error {
	organization, err := organizations.New(c.client, c.namespace).GetMetadata(ctx, organizationID)
	if err != nil {
		return err
	}

	resource, err := c.get(ctx, organization, userID)
	if err != nil {
		if kerrors.IsNotFound(err) {
			return errors.HTTPNotFound().WithError(err)
		}

		return fmt.Errorf("%w: failed to get user for delete", err)
	}

	groups, err := c.listGroups(ctx, organization)
	if err != nil {
		return err
	}

	user, err := c.getGlobalUserByID(ctx, resource.Labels[constants.UserLabel])
	if err != nil {
		return err
	}

	// A user's name is its subject, which is only knowable once the resource has
	// been read.  Naming it here matters most on a deletion: afterwards there is
	// nothing left to resolve the identifier against.
	authz.Name(ctx, user.Spec.Subject)

	// Deletion only strips memberships, which confers nothing, so there is no
	// grant pre-pass to run.
	if err := c.updateGroups(ctx, user.Spec.Subject, userID, nil, groups); err != nil {
		return err
	}

	if err := c.client.Delete(ctx, resource); err != nil {
		if kerrors.IsNotFound(err) {
			return errors.HTTPNotFound().WithError(err)
		}

		return fmt.Errorf("%w: failed to delete user", err)
	}

	return nil
}
