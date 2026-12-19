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
	"net/http"
	"slices"

	"github.com/google/uuid"

	unikornv1core "github.com/unikorn-cloud/core/pkg/apis/unikorn/v1alpha1"
	coreopenapi "github.com/unikorn-cloud/core/pkg/openapi"
	"github.com/unikorn-cloud/core/pkg/server/conversion"
	"github.com/unikorn-cloud/core/pkg/server/errors"
	"github.com/unikorn-cloud/core/pkg/util"
	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/identity/pkg/handler/common"
	"github.com/unikorn-cloud/identity/pkg/handler/organizations"
	"github.com/unikorn-cloud/identity/pkg/ids"
	"github.com/unikorn-cloud/identity/pkg/openapi"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

// recordName is the name label of every SSO record.
const recordName = "sso"

// nameNamespace is the UUIDv5 namespace of OrganizationSSO names, so no other
// kind derives the same name from the same organization ID.
func nameNamespace() uuid.UUID {
	return uuid.MustParse("b1e211f8-e6b9-4119-9020-e5b378aeb3a4")
}

// Name is the stored name of the SSO record of an organization.  It derives
// from the organization ID only, so a second create collides with the first.
// Fixtures and tests derive it the same way.
func Name(organizationID ids.OrganizationID) string {
	return util.GenerateDeterministicResourceID(nameNamespace(), organizationID.String())
}

// ID is Name as a UUID: the object every audit decision of an SSO write names.
func ID(organizationID ids.OrganizationID) uuid.UUID {
	return uuid.MustParse(Name(organizationID))
}

// Client reads and writes SSO records through the live client.
type Client struct {
	// client accesses Kubernetes directly.
	client client.Client
	// namespace is the namespace the identity service runs in, where roles live.
	namespace string
}

// New returns a new client.
func New(client client.Client, namespace string) *Client {
	return &Client{
		client:    client,
		namespace: namespace,
	}
}

// notProvisioned refuses a create against an organization whose namespace does
// not exist yet.  The core conflict error always says that the resource exists,
// so this error carries its own description.
func notProvisioned() error {
	return errors.FromOpenAPIError(http.StatusConflict, nil, &coreopenapi.Error{
		Error:            coreopenapi.Conflict,
		ErrorDescription: "organization is not provisioned",
	})
}

func convert(in *unikornv1.OrganizationSSO) (*openapi.OrganizationSSORead, error) {
	out := &openapi.OrganizationSSORead{
		Metadata: conversion.OrganizationScopedResourceReadMetadata(in, in.Spec.Tags),
		Spec: openapi.OrganizationSSOSpec{
			State:          openapi.OrganizationSSOState(in.Spec.State),
			ConnectionId:   in.Spec.ConnectionID,
			ConnectionName: in.Spec.ConnectionName,
		},
	}

	if in.Spec.DefaultGroupID != nil {
		groupID, err := ids.ParseGroupID(*in.Spec.DefaultGroupID)
		if err != nil {
			return nil, fmt.Errorf("%w: stored default group ID is not a group ID", err)
		}

		out.Spec.DefaultGroupId = &groupID
	}

	if in.Spec.VerifiedDomains != nil {
		domains := slices.Clone(in.Spec.VerifiedDomains)
		out.Spec.VerifiedDomains = &domains
	}

	return out, nil
}

// generate builds the record from the request.  The request replaces the full
// spec, so a field absent from the request is absent from the result.
func generate(ctx context.Context, organization *organizations.Meta, in *openapi.OrganizationSSOWrite) (*unikornv1.OrganizationSSO, error) {
	metadata := &coreopenapi.ResourceWriteMetadata{
		Name: recordName,
	}

	var tags unikornv1core.TagList

	if in.Metadata != nil {
		metadata.Description = in.Metadata.Description
		tags = conversion.GenerateTagList(in.Metadata.Tags)
	}

	out := &unikornv1.OrganizationSSO{
		ObjectMeta: conversion.NewDeterministicObjectMetadata(metadata, organization.Namespace, nameNamespace(), organization.ID.String()).Get(),
		Spec: unikornv1.OrganizationSSOSpec{
			Tags:           tags,
			ConnectionID:   in.Spec.ConnectionId,
			ConnectionName: in.Spec.ConnectionName,
			State:          unikornv1.OrganizationSSOState(in.Spec.State),
		},
	}

	if in.Spec.DefaultGroupId != nil {
		groupID := in.Spec.DefaultGroupId.String()
		out.Spec.DefaultGroupID = &groupID
	}

	// Stored as reported: no lower-casing, de-duplication or ordering.
	if in.Spec.VerifiedDomains != nil {
		out.Spec.VerifiedDomains = slices.Clone(*in.Spec.VerifiedDomains)
	}

	if err := common.SetIdentityMetadataOrganizationScope(ctx, &out.ObjectMeta, organization.ID); err != nil {
		return nil, fmt.Errorf("%w: failed to set identity metadata", err)
	}

	return out, nil
}

// validate checks the full requested spec, on create and on update alike.
func (c *Client) validate(ctx context.Context, organization *organizations.Meta, in *openapi.OrganizationSSOWrite) error {
	switch in.Spec.State {
	case openapi.OrganizationSSOStateTrial, openapi.OrganizationSSOStateEnabled, openapi.OrganizationSSOStateEnforced:
		if in.Spec.ConnectionId == nil || *in.Spec.ConnectionId == "" {
			return errors.OAuth2InvalidRequest(fmt.Sprintf("connectionId is required when the state is %s", in.Spec.State))
		}
	case openapi.OrganizationSSOStateNone:
	}

	if in.Spec.DefaultGroupId == nil {
		return nil
	}

	return c.validateDefaultGroup(ctx, organization, in.Spec.DefaultGroupId.String())
}

// InvalidDefaultGroupDescription is the one description of every refused
// default group.  It states the rule and never the roles or permissions of the
// group, so the answer is the same for a group that does not exist, a group of
// another organization, a role that does not resolve and a role that grants
// more than read.
const InvalidDefaultGroupDescription = "defaultGroupId does not name a group that can be the default group of this organization: the group must exist in the organization and each of its roles may only read"

// invalidDefaultGroup refuses a default group with the one description.  The
// cause goes only to the server log.
func invalidDefaultGroup(cause error) error {
	return errors.OAuth2InvalidRequest(InvalidDefaultGroupDescription).WithError(cause)
}

// validateDefaultGroup checks that the group exists in the organization and
// that its roles only read.  Every refusal is the same 400; only its cause
// differs.
func (c *Client) validateDefaultGroup(ctx context.Context, organization *organizations.Meta, groupID string) error {
	var group unikornv1.Group

	if err := c.client.Get(ctx, client.ObjectKey{Namespace: organization.Namespace, Name: groupID}, &group); err != nil {
		if kerrors.IsNotFound(err) {
			return invalidDefaultGroup(fmt.Errorf("%w: group %s: %w", ErrGroupNotFound, groupID, err))
		}

		return fmt.Errorf("%w: failed to get default group", err)
	}

	if err := c.checkGroupRoles(ctx, &group); err != nil {
		if refusedDefaultGroup(err) {
			return invalidDefaultGroup(err)
		}

		return err
	}

	return nil
}

// checkGroupRoles resolves the roles of group live and runs the default-group
// rule on them.  A refusal wraps ErrRoleUnresolved or ErrRoleNotReadOnly; any
// other error is a failed read.  The write of the record and the join both use
// it, so they accept exactly the same groups.
func (c *Client) checkGroupRoles(ctx context.Context, group *unikornv1.Group) error {
	roles := make([]unikornv1.Role, len(group.Spec.RoleIDs))

	for i, roleID := range group.Spec.RoleIDs {
		if err := c.client.Get(ctx, client.ObjectKey{Namespace: c.namespace, Name: roleID}, &roles[i]); err != nil {
			if kerrors.IsNotFound(err) {
				return fmt.Errorf("%w: role %s: %w", ErrRoleUnresolved, roleID, err)
			}

			return fmt.Errorf("%w: failed to get default group role", err)
		}
	}

	return ValidateDefaultGroupRoles(roles)
}

// refusedDefaultGroup reports an error that is a refusal of the default-group
// rule, not a failed read.
func refusedDefaultGroup(err error) bool {
	return goerrors.Is(err, ErrGroupNotFound) || goerrors.Is(err, ErrRoleUnresolved) || goerrors.Is(err, ErrRoleNotReadOnly) || goerrors.Is(err, ErrNoDefaultGroup)
}

func (c *Client) organization(ctx context.Context, organizationID ids.OrganizationID) (*organizations.Meta, error) {
	return organizations.New(c.client, c.namespace).GetMetadata(ctx, organizationID)
}

// get reads the record.  An organization with no namespace yet cannot hold one.
func (c *Client) get(ctx context.Context, organization *organizations.Meta) (*unikornv1.OrganizationSSO, error) {
	if organization.Namespace == "" {
		return nil, errors.HTTPNotFound()
	}

	result := &unikornv1.OrganizationSSO{}

	if err := c.client.Get(ctx, client.ObjectKey{Namespace: organization.Namespace, Name: Name(organization.ID)}, result); err != nil {
		if kerrors.IsNotFound(err) {
			return nil, errors.HTTPNotFound().WithError(err)
		}

		return nil, fmt.Errorf("%w: failed to get sso configuration", err)
	}

	return result, nil
}

// Get returns the record.  It never returns a virtual empty record: 404 means
// that SSO is not configured.
func (c *Client) Get(ctx context.Context, organizationID ids.OrganizationID) (*openapi.OrganizationSSORead, error) {
	organization, err := c.organization(ctx, organizationID)
	if err != nil {
		return nil, err
	}

	result, err := c.get(ctx, organization)
	if err != nil {
		return nil, err
	}

	return convert(result)
}

// Create creates the record.  A second create returns 409 and changes nothing.
func (c *Client) Create(ctx context.Context, organizationID ids.OrganizationID, request *openapi.OrganizationSSOWrite) (*openapi.OrganizationSSORead, error) {
	organization, err := c.organization(ctx, organizationID)
	if err != nil {
		return nil, err
	}

	if organization.Namespace == "" {
		return nil, notProvisioned()
	}

	if err := c.validate(ctx, organization, request); err != nil {
		return nil, err
	}

	resource, err := generate(ctx, organization, request)
	if err != nil {
		return nil, err
	}

	if err := c.client.Create(ctx, resource); err != nil {
		// The core error handler turns every unmapped error into 500.
		if kerrors.IsAlreadyExists(err) {
			return nil, errors.HTTPConflict().WithError(err)
		}

		return nil, fmt.Errorf("%w: failed to create sso configuration", err)
	}

	return convert(resource)
}

// Update replaces the spec of the record.  The patch carries an optimistic
// lock, so a change that lands between the read and the patch gives 409.
func (c *Client) Update(ctx context.Context, organizationID ids.OrganizationID, request *openapi.OrganizationSSOWrite) (*openapi.OrganizationSSORead, error) {
	organization, err := c.organization(ctx, organizationID)
	if err != nil {
		return nil, err
	}

	current, err := c.get(ctx, organization)
	if err != nil {
		return nil, err
	}

	if err := c.validate(ctx, organization, request); err != nil {
		return nil, err
	}

	required, err := generate(ctx, organization, request)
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

	if err := c.client.Patch(ctx, updated, client.MergeFromWithOptions(current, &client.MergeFromWithOptimisticLock{})); err != nil {
		if kerrors.IsConflict(err) {
			return nil, errors.HTTPConflict().WithError(err)
		}

		// A delete that lands between the read and the patch leaves no record.
		if kerrors.IsNotFound(err) {
			return nil, errors.HTTPNotFound().WithError(err)
		}

		return nil, fmt.Errorf("%w: failed to patch sso configuration", err)
	}

	return convert(updated)
}

// Delete deletes the record, in every state.
func (c *Client) Delete(ctx context.Context, organizationID ids.OrganizationID) error {
	organization, err := c.organization(ctx, organizationID)
	if err != nil {
		return err
	}

	if organization.Namespace == "" {
		return errors.HTTPNotFound()
	}

	resource := &unikornv1.OrganizationSSO{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: organization.Namespace,
			Name:      Name(organizationID),
		},
	}

	if err := c.client.Delete(ctx, resource); err != nil {
		if kerrors.IsNotFound(err) {
			return errors.HTTPNotFound().WithError(err)
		}

		return fmt.Errorf("%w: failed to delete sso configuration", err)
	}

	return nil
}
