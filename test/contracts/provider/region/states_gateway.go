//go:build integration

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

package region_test

import (
	"context"
	"fmt"

	unikornv1core "github.com/unikorn-cloud/core/pkg/apis/unikorn/v1alpha1"
	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/identity/pkg/handler/common"
	"github.com/unikorn-cloud/identity/pkg/oauth2"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

// StatePublicCloudOrgUser is named by the ai-gateway consumer pact. ai-gateway admits a serverless
// caller only through an organization tagged cloud_type=public.
const StatePublicCloudOrgUser = "the bearer belongs to a user in a public cloud organization"

// publicCloudTag is the organization tag ai-gateway grants serverless access by.
//
//nolint:gochecknoglobals
var publicCloudTag = unikornv1core.Tag{Name: "cloud_type", Value: "public"}

// HandlePublicCloudOrgUser seeds a user bearer, as HandleUserBearer does, in an organization that
// carries the public cloud tag.
func (sm *StateManager) HandlePublicCloudOrgUser(ctx context.Context, setup bool, params map[string]any, authenticator *oauth2.Authenticator, issuer common.IssuerValue) error {
	if err := sm.HandleUserBearer(ctx, setup, params, authenticator, issuer); err != nil || !setup {
		return err
	}

	return sm.tagPublicCloud(ctx, getStringParam(unwrapPactParams(params), "organizationID", defaultEnvirOrganizationID))
}

// tagPublicCloud adds the public cloud tag to an organization a state seeded.
func (sm *StateManager) tagPublicCloud(ctx context.Context, orgID string) error {
	org := &unikornv1.Organization{}
	if err := sm.client.Get(ctx, client.ObjectKey{Namespace: sm.namespace, Name: orgID}, org); err != nil {
		return fmt.Errorf("failed to get organization %s: %w", orgID, err)
	}

	org.Spec.Tags = append(org.Spec.Tags, publicCloudTag)

	if err := sm.client.Update(ctx, org); err != nil {
		return fmt.Errorf("failed to tag organization %s: %w", orgID, err)
	}

	return nil
}

// StatePlatformReader is named by the ai-gateway consumer pact. A caller with global organization read
// gets every organization from the organization list, which exceeds ai-gateway's response limit, so
// ai-gateway reads the requested organization alone and admits the caller through its public cloud tag.
const StatePlatformReader = "the bearer belongs to a platform reader and the organization is a public cloud organization"

// The verifier's RBAC options bind platformReaderSubject to platformReaderRoleID at global scope, as a
// deployment binds staff to platform-reader with --global-role-binding. The role carries only the
// scope the organization read needs.
const (
	platformReaderSubject = "platform-reader@example.com"
	platformReaderUserID  = "9c2e4a6b-8d0f-4b1a-a3c5-e7f9b1d3c5a7"
	platformReaderRoleID  = "contract-platform-reader"
)

// HandlePlatformReader seeds a public cloud organization and a user bearer that reads it through its
// global role binding alone: the user is not a member, so organization-scoped RBAC would refuse it.
func (sm *StateManager) HandlePlatformReader(ctx context.Context, setup bool, params map[string]any, authenticator *oauth2.Authenticator, issuer common.IssuerValue) error {
	orgID := getStringParam(unwrapPactParams(params), "organizationID", defaultEnvirOrganizationID)

	if !setup {
		envirBearer.set("")

		if err := sm.deleteRole(ctx, platformReaderRoleID); err != nil {
			return err
		}

		return sm.cleanupUserBearer(ctx, orgID, platformReaderUserID)
	}

	if err := sm.cleanupUserBearer(ctx, orgID, platformReaderUserID); err != nil {
		return err
	}

	if err := sm.setupOrganization(ctx, orgID); err != nil {
		return err
	}

	if err := sm.tagPublicCloud(ctx, orgID); err != nil {
		return err
	}

	scopes := unikornv1.RoleScopes{
		Global: []unikornv1.RoleScope{{Name: "identity:organizations", Operations: []unikornv1.Operation{unikornv1.Read}}},
	}

	if err := sm.createRole(ctx, platformReaderRoleID, scopes); err != nil {
		return err
	}

	token, err := sm.createUserSession(ctx, platformReaderUserID, platformReaderSubject, authenticator, issuer)
	if err != nil {
		return err
	}

	envirBearer.set(token)

	return nil
}
