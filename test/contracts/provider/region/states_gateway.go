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
	"errors"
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

// tagPublicCloud adds the public cloud tag to an existing organization.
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

// StatePlatformReader is named by the ai-gateway consumer pact. A caller with global read access to
// organizations gets every organization in the organization list. When that list is too big for
// ai-gateway's response limit, as it is in production, ai-gateway reads just the requested
// organization and admits the caller if it has the public cloud tag.
const StatePlatformReader = "the bearer belongs to a platform reader and the organization is a public cloud organization"

// The verifier's RBAC options bind platformReaderSubject to platformReaderRoleID at global scope.
// uni-identity issues this user's token itself, so the binding's issuer is the UNI sentinel.
// Deployments grant staff platform-reader with the same --global-role-binding flag, but their
// bindings name an external issuer and may use the wildcard subject, which RBAC clamps to read on
// a separate path that this state does not exercise. The role has only the scope needed to read
// organizations.
const (
	platformReaderSubject = "platform-reader@example.com"
	platformReaderUserID  = "9c2e4a6b-8d0f-4b1a-a3c5-e7f9b1d3c5a7"
	platformReaderRoleID  = "contract-platform-reader"
)

// HandlePlatformReader seeds a public cloud organization and a bearer for a user who is not a member
// of it. Organization-scoped RBAC would refuse the read, so it succeeds only through the user's
// global role binding.
func (sm *StateManager) HandlePlatformReader(ctx context.Context, setup bool, params map[string]any, authenticator *oauth2.Authenticator, issuer common.IssuerValue) error {
	orgID := getStringParam(unwrapPactParams(params), "organizationID", defaultEnvirOrganizationID)

	if !setup {
		envirBearer.set("")

		// Remove the user even if the role delete fails.
		return errors.Join(sm.deleteRole(ctx, platformReaderRoleID), sm.cleanupUserBearer(ctx, orgID, platformReaderUserID))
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
