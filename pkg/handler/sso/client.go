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
	"fmt"
	"maps"
	"net/http"
	"strings"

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
	"github.com/unikorn-cloud/identity/pkg/principal"
	"github.com/unikorn-cloud/identity/pkg/ssoattach"

	kerrors "k8s.io/apimachinery/pkg/api/errors"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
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

// ChangedDescription is the description of every 409 that a stale version
// gives: If-Match does not name the stored record, or the record changed
// between the read and the write of the request.
const ChangedDescription = "the SSO record changed since it was read: read it again and send its ETag in If-Match"

// changed refuses a write that is not based on the stored record.  The core
// conflict error always says that the resource exists, so this error carries
// its own description.
func changed() *errors.Error {
	return errors.FromOpenAPIError(http.StatusConflict, nil, &coreopenapi.Error{
		Error:            coreopenapi.Conflict,
		ErrorDescription: ChangedDescription,
	})
}

// OwnOrganizationSharedDescription is the description of the 400 that a write
// gets when its consent list holds the organization of the record.
const OwnOrganizationSharedDescription = "sharedWithOrganizationIDs must not hold the organization of the record"

// DuplicateSharedDescription is the description of the 400 that a write gets
// when its consent list holds one organization twice.
const DuplicateSharedDescription = "sharedWithOrganizationIDs must not hold an organization twice"

// validateShared refuses a consent list that holds the organization of the
// record, or one organization twice.  The request validator compares the raw
// strings, so two spellings of one ID pass it, and the CRD set would then
// refuse the stored list.
func validateShared(organizationID ids.OrganizationID, shared *[]openapi.OrganizationId) error {
	if shared == nil {
		return nil
	}

	seen := map[ids.OrganizationID]bool{}

	for _, id := range *shared {
		if id == organizationID {
			return errors.OAuth2InvalidRequest(OwnOrganizationSharedDescription)
		}

		if seen[id] {
			return errors.OAuth2InvalidRequest(DuplicateSharedDescription)
		}

		seen[id] = true
	}

	return nil
}

// ETag is the entity tag of a record: its UID and its generation.  A change of
// the spec moves the generation, and a delete and a new create give a new UID.
// A change of labels or annotations moves neither.
func ETag(record *unikornv1.OrganizationSSO) string {
	return fmt.Sprintf(`"%s/%d"`, record.UID, record.Generation)
}

// requireTag refuses an If-Match value that does not name the stored record.
// The compare is opaque after a weak prefix is removed.  A wildcard names no
// read, so it gets the same refusal.
func requireTag(current *unikornv1.OrganizationSSO, ifMatch string) error {
	if strings.TrimPrefix(ifMatch, "W/") != ETag(current) {
		return changed()
	}

	return nil
}

// read converts a record and gives its entity tag.
func read(record *unikornv1.OrganizationSSO) (*openapi.OrganizationSSORead, string, error) {
	out, err := convert(record)
	if err != nil {
		return nil, "", err
	}

	return out, ETag(record), nil
}

// overlay returns a copy of base with every entry of top set over it.
func overlay(base, top map[string]string) map[string]string {
	out := maps.Clone(base)
	if out == nil {
		out = map[string]string{}
	}

	maps.Copy(out, top)

	return out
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

	if len(in.Spec.SharedWithOrganizationIDs) > 0 {
		shared := make([]openapi.OrganizationId, len(in.Spec.SharedWithOrganizationIDs))

		for i, id := range in.Spec.SharedWithOrganizationIDs {
			organizationID, err := ids.ParseOrganizationID(id)
			if err != nil {
				return nil, fmt.Errorf("%w: stored shared organization ID is not an organization ID", err)
			}

			shared[i] = organizationID
		}

		out.Spec.SharedWithOrganizationIDs = &shared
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

	if in.Spec.SharedWithOrganizationIDs != nil {
		shared := make([]string, len(*in.Spec.SharedWithOrganizationIDs))

		for i, id := range *in.Spec.SharedWithOrganizationIDs {
			shared[i] = id.String()
		}

		out.Spec.SharedWithOrganizationIDs = shared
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

	if err := validateShared(organization.ID, in.Spec.SharedWithOrganizationIDs); err != nil {
		return err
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

	roles := make([]unikornv1.Role, len(group.Spec.RoleIDs))

	for i, roleID := range group.Spec.RoleIDs {
		if err := c.client.Get(ctx, client.ObjectKey{Namespace: c.namespace, Name: roleID}, &roles[i]); err != nil {
			if kerrors.IsNotFound(err) {
				return invalidDefaultGroup(fmt.Errorf("%w: role %s: %w", ErrRoleUnresolved, roleID, err))
			}

			return fmt.Errorf("%w: failed to get default group role", err)
		}
	}

	if err := ValidateDefaultGroupRoles(roles); err != nil {
		return invalidDefaultGroup(err)
	}

	return nil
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

// Get returns the record and its entity tag.  A system account GET on its own
// authority also returns the reach of the connection with the organization as
// the owner.  An impersonated GET does not: the reach shows the record state
// of other organizations, on which the impersonated principal may hold no
// grant.  Get never returns a virtual empty record: 404 means that the
// organization does not exist, is not provisioned or has no record.
func (c *Client) Get(ctx context.Context, organizationID ids.OrganizationID) (*openapi.OrganizationSSORead, string, error) {
	organization, err := c.organization(ctx, organizationID)
	if err != nil {
		return nil, "", err
	}

	result, err := c.get(ctx, organization)
	if err != nil {
		return nil, "", err
	}

	out, tag, err := read(result)
	if err != nil {
		return nil, "", err
	}

	if principal.ImpersonateFromContext(ctx) {
		return out, tag, nil
	}

	status, err := c.status(ctx, organizationID, result)
	if err != nil {
		return nil, "", err
	}

	out.Status = status

	return out, tag, nil
}

// status evaluates the connection of the record with the organization of the
// path as the owner, on every record that the live client lists now.  It logs
// each organization whose record names the connection and that the record of
// the path organization does not list.
func (c *Client) status(ctx context.Context, organizationID ids.OrganizationID, record *unikornv1.OrganizationSSO) (*openapi.OrganizationSSOStatus, error) {
	records := &unikornv1.OrganizationSSOList{}

	if err := c.client.List(ctx, records); err != nil {
		return nil, fmt.Errorf("%w: failed to list sso configurations", err)
	}

	connectionID := ""

	if record.Spec.ConnectionID != nil {
		connectionID = *record.Spec.ConnectionID
	}

	result := ssoattach.Evaluate(organizationID.String(), connectionID, records.Items)

	for _, id := range result.Unconsented {
		log.FromContext(ctx).Info("SSO record names the connection of the path organization, which does not list it", "pathOrganizationID", organizationID.String(), "connectionID", connectionID, "organizationID", id)
	}

	out := &openapi.OrganizationSSOStatus{
		Connection: openapi.OrganizationSSOConnection{
			State:         openapi.Off,
			Organizations: openapi.OrganizationSSOServedOrganizations{},
		},
	}

	if result.On {
		out.Connection.State = openapi.On
	}

	for _, served := range result.Served {
		id, err := ids.ParseOrganizationID(served.ID)
		if err != nil {
			return nil, fmt.Errorf("%w: organization label of an sso configuration is not an organization ID", err)
		}

		out.Connection.Organizations = append(out.Connection.Organizations, openapi.OrganizationSSOServedOrganization{
			Id:    id,
			State: openapi.OrganizationSSOState(served.State),
		})
	}

	return out, nil
}

// Create creates the record and returns it with its entity tag.  The checks run
// in this order: the organization (404), its namespace (409), the request
// (400), then the create, which gives 409 when the record exists.
func (c *Client) Create(ctx context.Context, organizationID ids.OrganizationID, request *openapi.OrganizationSSOWrite) (*openapi.OrganizationSSORead, string, error) {
	organization, err := c.organization(ctx, organizationID)
	if err != nil {
		return nil, "", err
	}

	if organization.Namespace == "" {
		return nil, "", notProvisioned()
	}

	if err := c.validate(ctx, organization, request); err != nil {
		return nil, "", err
	}

	resource, err := generate(ctx, organization, request)
	if err != nil {
		return nil, "", err
	}

	if err := c.client.Create(ctx, resource); err != nil {
		// The core error handler turns every unmapped error into 500.
		if kerrors.IsAlreadyExists(err) {
			return nil, "", errors.HTTPConflict().WithError(err)
		}

		return nil, "", fmt.Errorf("%w: failed to create sso configuration", err)
	}

	return read(resource)
}

// Update replaces the spec of the record and returns it with its new entity
// tag.  The checks run in this order: the organization and the record (404),
// the tag (409), the request (400).  The patch carries an optimistic lock, so a
// change that lands between the read and the patch also gives 409.  Labels and
// annotations start from the stored ones: a label that another writer set
// stays, and the labels that identity needs are set again.
func (c *Client) Update(ctx context.Context, organizationID ids.OrganizationID, ifMatch string, request *openapi.OrganizationSSOWrite) (*openapi.OrganizationSSORead, string, error) {
	organization, err := c.organization(ctx, organizationID)
	if err != nil {
		return nil, "", err
	}

	current, err := c.get(ctx, organization)
	if err != nil {
		return nil, "", err
	}

	if err := requireTag(current, ifMatch); err != nil {
		return nil, "", err
	}

	if err := c.validate(ctx, organization, request); err != nil {
		return nil, "", err
	}

	required, err := generate(ctx, organization, request)
	if err != nil {
		return nil, "", err
	}

	if err := conversion.UpdateObjectMetadata(required, current, common.IdentityMetadataMutator); err != nil {
		return nil, "", fmt.Errorf("%w: failed to merge metadata", err)
	}

	updated := current.DeepCopy()
	updated.Labels = overlay(current.Labels, required.Labels)
	updated.Annotations = overlay(current.Annotations, required.Annotations)
	updated.Spec = required.Spec

	if err := c.client.Patch(ctx, updated, client.MergeFromWithOptions(current, &client.MergeFromWithOptimisticLock{})); err != nil {
		if kerrors.IsConflict(err) {
			return nil, "", changed().WithError(err)
		}

		// A delete that lands between the read and the patch leaves no record.
		if kerrors.IsNotFound(err) {
			return nil, "", errors.HTTPNotFound().WithError(err)
		}

		return nil, "", fmt.Errorf("%w: failed to patch sso configuration", err)
	}

	return read(updated)
}

// Delete deletes the record, in every state.  The checks run in this order:
// the organization and the record (404), then the tag (409).  The delete
// carries the UID and the resource version of the read as preconditions, so a
// record that changes or is created again between the read and the delete
// also gives 409.
func (c *Client) Delete(ctx context.Context, organizationID ids.OrganizationID, ifMatch string) error {
	organization, err := c.organization(ctx, organizationID)
	if err != nil {
		return err
	}

	current, err := c.get(ctx, organization)
	if err != nil {
		return err
	}

	if err := requireTag(current, ifMatch); err != nil {
		return err
	}

	if err := c.client.Delete(ctx, current, client.Preconditions{UID: &current.UID, ResourceVersion: &current.ResourceVersion}); err != nil {
		if kerrors.IsConflict(err) {
			return changed().WithError(err)
		}

		if kerrors.IsNotFound(err) {
			return errors.HTTPNotFound().WithError(err)
		}

		return fmt.Errorf("%w: failed to delete sso configuration", err)
	}

	return nil
}
