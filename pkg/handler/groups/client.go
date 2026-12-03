/*
Copyright 2024-2025 the Unikorn Authors.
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

package groups

import (
	"context"
	goerrors "errors"
	"fmt"
	"slices"
	"strings"

	"github.com/unikorn-cloud/core/pkg/constants"
	coreerrors "github.com/unikorn-cloud/core/pkg/errors"
	"github.com/unikorn-cloud/core/pkg/server/conversion"
	"github.com/unikorn-cloud/core/pkg/server/errors"
	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/identity/pkg/handler/common"
	"github.com/unikorn-cloud/identity/pkg/handler/organizations"
	"github.com/unikorn-cloud/identity/pkg/ids"
	"github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/pkg/rbac"
	"github.com/unikorn-cloud/identity/pkg/userdb"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

type Client struct {
	client    client.Client
	namespace string
	issuer    common.IssuerValue

	// users resolves a subject to its User from the informer cache.
	users *userdb.UserDatabase
}

func New(client client.Client, namespace string, internalIssuer common.IssuerValue, users *userdb.UserDatabase) *Client {
	return &Client{
		client:    client,
		namespace: namespace,
		issuer:    internalIssuer,
		users:     users,
	}
}

func convert(in *unikornv1.Group) *openapi.GroupRead {
	out := &openapi.GroupRead{
		Metadata: conversion.OrganizationScopedResourceReadMetadata(in, in.Spec.Tags),
		Spec: openapi.GroupSpec{
			RoleIDs:           openapi.StringList{},
			UserIDs:           &openapi.StringList{},
			Subjects:          &[]openapi.Subject{},
			ServiceAccountIDs: openapi.StringList{},
		},
	}

	if in.Spec.RoleIDs != nil {
		out.Spec.RoleIDs = in.Spec.RoleIDs
	}

	if in.Spec.UserIDs != nil {
		out.Spec.UserIDs = &in.Spec.UserIDs
	}

	if in.Spec.Subjects != nil {
		subjects := make([]openapi.Subject, len(in.Spec.Subjects))
		for i, insub := range in.Spec.Subjects {
			subjects[i].Id = insub.ID
			subjects[i].Issuer = insub.Issuer

			if insub.Email != "" {
				subjects[i].Email = ptr.To(insub.Email)
			}
		}

		out.Spec.Subjects = &subjects
	}

	if in.Spec.ServiceAccountIDs != nil {
		out.Spec.ServiceAccountIDs = in.Spec.ServiceAccountIDs
	}

	return out
}

func convertList(in *unikornv1.GroupList) openapi.Groups {
	slices.SortStableFunc(in.Items, func(a, b unikornv1.Group) int {
		return strings.Compare(a.Name, b.Name)
	})

	out := make(openapi.Groups, len(in.Items))

	for i := range in.Items {
		out[i] = *convert(&in.Items[i])
	}

	return out
}

func (c *Client) List(ctx context.Context, organizationID ids.OrganizationID) (openapi.Groups, error) {
	organization, err := organizations.New(c.client, c.namespace).GetMetadata(ctx, organizationID)
	if err != nil {
		return nil, err
	}

	result := &unikornv1.GroupList{}

	if err := c.client.List(ctx, result, &client.ListOptions{Namespace: organization.Namespace}); err != nil {
		return nil, fmt.Errorf("%w: failed to list groups", err)
	}

	return convertList(result), nil
}

func (c *Client) get(ctx context.Context, organization *organizations.Meta, groupID string) (*unikornv1.Group, error) {
	result := &unikornv1.Group{}

	if err := c.client.Get(ctx, client.ObjectKey{Namespace: organization.Namespace, Name: groupID}, result); err != nil {
		if kerrors.IsNotFound(err) {
			return nil, errors.HTTPNotFound().WithError(err)
		}

		return nil, fmt.Errorf("%w: failed to get group", err)
	}

	return result, nil
}

func (c *Client) Get(ctx context.Context, organizationID ids.OrganizationID, groupID string) (*openapi.GroupRead, error) {
	organization, err := organizations.New(c.client, c.namespace).GetMetadata(ctx, organizationID)
	if err != nil {
		return nil, err
	}

	result, err := c.get(ctx, organization, groupID)
	if err != nil {
		return nil, err
	}

	return convert(result), nil
}

func generateSubjects(in []openapi.Subject) []unikornv1.GroupSubject {
	subjects := make([]unikornv1.GroupSubject, len(in))
	for i, insub := range in {
		// Fold before deduplication and before the user lookup, so that two
		// spellings of one address in a request collapse to one entry.
		// GroupSubject.ID can be an opaque ID at an external issuer.
		// NormalizeSubject folds only an ID that parses as a bare address, so
		// any other ID keeps its case.
		subjects[i].ID = unikornv1.NormalizeSubject(insub.Id)
		subjects[i].Issuer = insub.Issuer

		if insub.Email != nil {
			subjects[i].Email = unikornv1.NormalizeSubject(*insub.Email)
		}
	}

	return subjects
}

func deduplicateStrings(in []string) []string {
	if in == nil {
		return nil
	}

	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))

	for _, item := range in {
		if _, ok := seen[item]; ok {
			continue
		}

		seen[item] = struct{}{}

		out = append(out, item)
	}

	return out
}

func deduplicateGroupSubjects(in []unikornv1.GroupSubject) []unikornv1.GroupSubject {
	if in == nil {
		return nil
	}

	out := make([]unikornv1.GroupSubject, 0, len(in))
	seen := make(map[string]struct{}, len(in))

	for _, subject := range in {
		key := subject.IdentityKey()
		if _, ok := seen[key]; ok {
			continue
		}

		seen[key] = struct{}{}

		out = append(out, subject)
	}

	return out
}

// groupPrincipal is one member named by a membership write, carrying both the
// representations a group stores members in.  UserID is empty for a principal
// at an external issuer: it has no organization user record.  Keeping the two
// together is what lets the addition guard ask whether the group already
// confers its roles on this principal, rather than whether one particular
// representation of it is present.
type groupPrincipal struct {
	userID  string
	subject unikornv1.GroupSubject
}

// principalUserIDs projects the organization user IDs out of a principal list,
// dropping principals that have no organization user record.
func principalUserIDs(in []groupPrincipal) []string {
	var userIDs []string //nolint:prealloc

	for _, principal := range in {
		if principal.userID == "" {
			continue
		}

		userIDs = append(userIDs, principal.userID)
	}

	return deduplicateStrings(userIDs)
}

// principalSubjects projects the subjects out of a principal list.
func principalSubjects(in []groupPrincipal) []unikornv1.GroupSubject {
	var subjects []unikornv1.GroupSubject //nolint:prealloc

	for _, principal := range in {
		subjects = append(subjects, principal.subject)
	}

	return deduplicateGroupSubjects(subjects)
}

// resolveUser finds the User a subject at our own issuer names.  It reads the
// informer cache first; on a miss it makes one live Get at the deterministic
// name, which a User created through the API has, so a User invited a moment
// ago on another replica is found before the watch catches up.  The cached User
// only supplies the key used to find the OrganizationUser; that is read live
// and decides membership.  See the README's "Subject Matching" section.
func (c *Client) resolveUser(ctx context.Context, subject string) (*unikornv1.User, error) {
	user, err := c.users.GetUser(ctx, subject)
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

	if err := c.client.Get(ctx, client.ObjectKey{Namespace: c.namespace, Name: unikornv1.GlobalUserName(subject)}, user); err != nil {
		if kerrors.IsNotFound(err) {
			return nil, errors.OAuth2InvalidRequest(fmt.Sprintf("user with subject %s does not exist", subject))
		}

		return nil, fmt.Errorf("%w: failed to get user with subject %s", err, subject)
	}

	if unikornv1.NormalizeSubject(user.Spec.Subject) != unikornv1.NormalizeSubject(subject) {
		return nil, fmt.Errorf("%w: canonical user subject does not match", coreerrors.ErrConsistency)
	}

	return user, nil
}

// organizationUsersByUser makes one live List of an organization's
// OrganizationUsers and groups them by the user they belong to.
func (c *Client) organizationUsersByUser(ctx context.Context, orgNamespace string) (map[string][]string, error) {
	var orgUsers unikornv1.OrganizationUserList

	if err := c.client.List(ctx, &orgUsers, &client.ListOptions{Namespace: orgNamespace}); err != nil {
		return nil, fmt.Errorf("%w: failed to list organization users", err)
	}

	out := make(map[string][]string, len(orgUsers.Items))

	for i := range orgUsers.Items {
		userID := orgUsers.Items[i].Labels[constants.UserLabel]
		out[userID] = append(out[userID], orgUsers.Items[i].Name)
	}

	return out, nil
}

// subjectsToPrincipals resolves each subject to the principal it names,
// filling in the organization user ID for subjects at this deployment's own
// issuer.  Subjects at an external issuer have no organization user record and
// keep an empty ID.  Every subject is resolved before the OrganizationUser
// List, so a bad request never pays for it, and a request with no subject at
// our own issuer never makes it.
func (c *Client) subjectsToPrincipals(ctx context.Context, subjects []unikornv1.GroupSubject, organization *organizations.Meta) ([]groupPrincipal, error) {
	principals := make([]groupPrincipal, len(subjects))
	userNames := make([]string, len(subjects))
	internal := false

	for i, subject := range subjects {
		principals[i].subject = subject

		if subject.Issuer != c.issuer.URL {
			continue
		}

		user, err := c.resolveUser(ctx, subject.ID)
		if err != nil {
			return nil, err
		}

		userNames[i] = user.Name
		internal = true
	}

	if !internal {
		return principals, nil
	}

	members, err := c.organizationUsersByUser(ctx, organization.Namespace)
	if err != nil {
		return nil, err
	}

	return assignOrganizationUsers(principals, userNames, members)
}

// assignOrganizationUsers sets each principal's organization user ID from the
// memberships of the user it names.  userNames[i] is empty for a principal at
// an external issuer.
func assignOrganizationUsers(principals []groupPrincipal, userNames []string, members map[string][]string) ([]groupPrincipal, error) {
	for i, userName := range userNames {
		if userName == "" {
			continue
		}

		switch orgUsers := members[userName]; len(orgUsers) {
		case 0:
			return nil, errors.OAuth2InvalidRequest(fmt.Sprintf("user with ID %s is not a member of this organization", userName))
		case 1:
			principals[i].userID = orgUsers[0]
		default:
			return nil, fmt.Errorf("%w: inconsistent number of organisation users for user with ID %s", coreerrors.ErrConsistency, userName)
		}
	}

	return principals, nil
}

// userIDsToPrincipals resolves each organization user ID to the principal it
// names, deriving the subject that identifies it at this deployment's issuer.
func (c *Client) userIDsToPrincipals(ctx context.Context, userIDs []string, organization *organizations.Meta) ([]groupPrincipal, error) {
	principals := make([]groupPrincipal, 0, len(userIDs))

	for _, orgUserID := range userIDs {
		var orguser unikornv1.OrganizationUser
		if err := c.client.Get(ctx, client.ObjectKey{Name: orgUserID, Namespace: organization.Namespace}, &orguser); err != nil {
			return nil, errors.OAuth2InvalidRequest("user", orgUserID, "does not exist").WithError(err)
		}

		userid := orguser.Labels[constants.UserLabel]

		var user unikornv1.User
		if err := c.client.Get(ctx, client.ObjectKey{Name: userid, Namespace: c.namespace}, &user); err != nil {
			return nil, fmt.Errorf("%w: failed to get user record", err)
		}

		// Fold the stored subject.  A record that kubectl-unikorn or an older
		// writer stored can hold another case, and the entry must carry the
		// form that every other writer stores.
		subject := unikornv1.NormalizeSubject(user.Spec.Subject)

		principals = append(principals, groupPrincipal{
			userID: orgUserID,
			subject: unikornv1.GroupSubject{
				ID:     subject,
				Email:  subject,
				Issuer: c.issuer.URL,
			},
		})
	}

	return principals, nil
}

// populateGroupPrincipals normalizes the dual UserIDs/Subjects representations
// into one principal list holding both.  Providing both non-empty fields is
// invalid. A non-empty Subjects input derives UserIDs, and a non-empty UserIDs
// input derives Subjects.
func (c *Client) populateGroupPrincipals(ctx context.Context, organization *organizations.Meta, in *openapi.GroupWrite) ([]groupPrincipal, error) {
	var normalizedUserIDs []string
	if in.Spec.UserIDs != nil {
		normalizedUserIDs = deduplicateStrings(*in.Spec.UserIDs)
	}

	var normalizedSubjects []unikornv1.GroupSubject
	if in.Spec.Subjects != nil {
		normalizedSubjects = deduplicateGroupSubjects(generateSubjects(*in.Spec.Subjects))
	}

	hasSubjects := len(normalizedSubjects) > 0
	hasUserIDs := len(normalizedUserIDs) > 0

	if hasSubjects && hasUserIDs {
		return nil, errors.OAuth2InvalidRequest("cannot provide both subjects and userIDs")
	}

	if hasSubjects {
		return c.subjectsToPrincipals(ctx, normalizedSubjects, organization)
	}

	if hasUserIDs {
		return c.userIDsToPrincipals(ctx, normalizedUserIDs, organization)
	}

	return nil, nil
}

func (c *Client) validateRoleIDs(ctx context.Context, organizationID ids.OrganizationID, roleIDs, currentRoleIDs []string) ([]string, error) {
	normalizedRoleIDs := deduplicateStrings(roleIDs)

	// Validate roles exist.
	for _, roleID := range normalizedRoleIDs {
		var resource unikornv1.Role

		if err := c.client.Get(ctx, client.ObjectKey{Namespace: c.namespace, Name: roleID}, &resource); err != nil {
			if kerrors.IsNotFound(err) {
				return nil, errors.OAuth2InvalidRequest(fmt.Sprintf("role ID %s does not exist", roleID)).WithError(err)
			}

			return nil, fmt.Errorf("%w: failed to validate role ID", err)
		}

		if resource.Spec.Protected {
			return nil, errors.HTTPForbidden("requested role is protected")
		}

		// Only roles being ADDED are grant-checked.  Re-sending a group's
		// existing role list (e.g. a rename, or dropping a member) must not
		// fail on roles the caller could not grant; the escalation guard
		// applies to the delta.  Removals are not gated at all: dropping a
		// role confers nothing, and group DELETE is an unguarded revocation
		// path anyway.  Member additions, which would confer these roles on
		// a new member, are gated separately in validateMemberAdditions.
		if slices.Contains(currentRoleIDs, roleID) {
			continue
		}

		// Check that the user is allowed to grant the role, this closes a security
		// hole where a user can cause privilige escalation by just knowing the
		// elevated role ID.  As these are typically generated by hashing the name
		// guessing them is pretty trivial.
		if err := rbac.AllowRole(ctx, &resource, organizationID); err != nil {
			return nil, errors.HTTPForbidden(fmt.Sprintf("role %q (%s) cannot be granted: the caller does not hold all its permissions", common.RoleDisplayName(&resource), roleID)).WithError(err)
		}
	}

	return normalizedRoleIDs, nil
}

// hasMemberAdditions reports whether the update puts a principal or service
// account on the group that the group does not already confer its roles on.
// A principal is matched on its subject ID in the stored subject list, the way
// pkg/rbac resolves membership, not on the whole stored record: an existing
// member re-stated in a write, or named through UserIDs, gains nothing it does
// not already hold.  A principal stored only in UserIDs holds nothing, so
// writing its subject is an addition.
func hasMemberAdditions(current *unikornv1.Group, principals []groupPrincipal, serviceAccountIDs []string) bool {
	for _, principal := range principals {
		if !current.Spec.HasMemberByID(principal.subject.ID) {
			return true
		}
	}

	for _, serviceAccountID := range serviceAccountIDs {
		if !slices.Contains(current.Spec.ServiceAccountIDs, serviceAccountID) {
			return true
		}
	}

	return false
}

// validateMemberAdditions refuses updates that add members to a group whose
// roles the caller could not grant themselves.  Adding a member confers the
// group's roles on them, so it is a grant and must trace to a holder.
// Member removal confers nothing and is not gated.
func (c *Client) validateMemberAdditions(ctx context.Context, organizationID ids.OrganizationID, current, required *unikornv1.Group, principals []groupPrincipal) error {
	if !hasMemberAdditions(current, principals, required.Spec.ServiceAccountIDs) {
		return nil
	}

	// The roles checked are the ones the group will carry after the write:
	// that is what the new member inherits.  Any role being added is already
	// grant-checked by validateRoleIDs, so this only widens the check to the
	// roles that were there before.
	return common.AllowGroupMembershipAddition(ctx, c.client, c.namespace, organizationID, required)
}

// generate builds the group the write asks for.  current is the stored group on
// an update, and nil on a create, where every role in the request counts as an
// addition.  It also returns the principals the membership names, so the
// addition guard can compare them against the stored group without having to
// re-derive the pairing between the two membership representations.
func (c *Client) generate(ctx context.Context, organization *organizations.Meta, in *openapi.GroupWrite, current *unikornv1.Group) (*unikornv1.Group, []groupPrincipal, error) {
	principals, err := c.populateGroupPrincipals(ctx, organization, in)
	if err != nil {
		return nil, nil, err
	}

	var currentRoleIDs []string

	if current != nil {
		currentRoleIDs = current.Spec.RoleIDs
	}

	roleIDs, err := c.validateRoleIDs(ctx, organization.ID, in.Spec.RoleIDs, currentRoleIDs)
	if err != nil {
		return nil, nil, err
	}

	// TODO: validate user and service account existence.
	out := &unikornv1.Group{
		ObjectMeta: conversion.NewObjectMetadata(&in.Metadata, organization.Namespace).Get(),
		Spec: unikornv1.GroupSpec{
			Tags:              conversion.GenerateTagList(in.Metadata.Tags),
			UserIDs:           principalUserIDs(principals),
			Subjects:          principalSubjects(principals),
			ServiceAccountIDs: deduplicateStrings(in.Spec.ServiceAccountIDs),
			RoleIDs:           roleIDs,
		},
	}

	if err := common.SetIdentityMetadataOrganizationScope(ctx, &out.ObjectMeta, organization.ID); err != nil {
		return nil, nil, fmt.Errorf("%w: failed to set identity metadata", err)
	}

	return out, principals, nil
}

func (c *Client) Create(ctx context.Context, organizationID ids.OrganizationID, request *openapi.GroupWrite) (*openapi.GroupRead, error) {
	organization, err := organizations.New(c.client, c.namespace).GetMetadata(ctx, organizationID)
	if err != nil {
		return nil, err
	}

	resource, _, err := c.generate(ctx, organization, request, nil)
	if err != nil {
		return nil, err
	}

	if err := c.client.Create(ctx, resource); err != nil {
		return nil, fmt.Errorf("%w: failed to create group", err)
	}

	return convert(resource), nil
}

func (c *Client) Update(ctx context.Context, organizationID ids.OrganizationID, groupID string, request *openapi.GroupWrite) error {
	organization, err := organizations.New(c.client, c.namespace).GetMetadata(ctx, organizationID)
	if err != nil {
		return err
	}

	current, err := c.get(ctx, organization, groupID)
	if err != nil {
		return err
	}

	required, principals, err := c.generate(ctx, organization, request, current)
	if err != nil {
		return err
	}

	if err := c.validateMemberAdditions(ctx, organizationID, current, required, principals); err != nil {
		return err
	}

	if err := conversion.UpdateObjectMetadata(required, current, common.IdentityMetadataMutator); err != nil {
		return fmt.Errorf("%w: failed to merge metadata", err)
	}

	updated := current.DeepCopy()
	updated.Labels = required.Labels
	updated.Annotations = required.Annotations
	updated.Spec = required.Spec

	if err := c.client.Patch(ctx, updated, client.MergeFromWithOptions(current, &client.MergeFromWithOptimisticLock{})); err != nil {
		if kerrors.IsConflict(err) {
			return errors.HTTPConflict().WithError(err)
		}

		return fmt.Errorf("%w: failed to patch group", err)
	}

	return nil
}

func (c *Client) Delete(ctx context.Context, organizationID ids.OrganizationID, groupID string) error {
	organization, err := organizations.New(c.client, c.namespace).GetMetadata(ctx, organizationID)
	if err != nil {
		return err
	}

	// Projects have a "foreign key" into groups, so we need to remove that
	// association with the group that's about to be deleted.  Failure to
	// do so may cause RBAC problems otherwise.
	var projects unikornv1.ProjectList

	if err := c.client.List(ctx, &projects, &client.ListOptions{Namespace: organization.Namespace}); err != nil {
		if kerrors.IsNotFound(err) {
			return errors.HTTPNotFound().WithError(err)
		}

		return fmt.Errorf("%w: failed to list projects", err)
	}

	for i := range projects.Items {
		project := &projects.Items[i]

		if index := slices.Index(project.Spec.GroupIDs, groupID); index >= 0 {
			project.Spec.GroupIDs = slices.Delete(project.Spec.GroupIDs, index, index+1)

			if err := c.client.Update(ctx, project); err != nil {
				return fmt.Errorf("%w: failed to update project", err)
			}
		}
	}

	resource := &unikornv1.Group{
		ObjectMeta: metav1.ObjectMeta{
			Name:      groupID,
			Namespace: organization.Namespace,
		},
	}

	if err := c.client.Delete(ctx, resource); err != nil {
		if kerrors.IsNotFound(err) {
			return errors.HTTPNotFound().WithError(err)
		}

		return fmt.Errorf("%w: failed to delete group", err)
	}

	return nil
}
