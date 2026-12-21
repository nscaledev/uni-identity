//go:build integration
// +build integration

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

//nolint:revive,testpackage // dot imports and package naming standard for Ginkgo
package suites

import (
	"net/http"
	"slices"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	identityopenapi "github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/test/api"
)

var _ = Describe("Reader Role", Ordered, ContinueOnFailure, func() {
	var (
		readerClient *api.APIClient
		projectID    string
		projectName  string
	)

	BeforeAll(func() {
		roles, err := adminClient.ListRoles(ctx, config.OrgID)
		Expect(err).NotTo(HaveOccurred())

		roleIndex := slices.IndexFunc(roles, func(role identityopenapi.RoleRead) bool {
			return role.Metadata.Name == "reader"
		})
		Expect(roleIndex).To(BeNumerically(">=", 0), "the chart must install the reader role")
		Expect(roles[roleIndex].Grantable).To(BeTrue(), "an organization administrator must be able to grant the reader role")

		_, groupID := api.CreateGroupWithCleanup(adminClient, ctx, config,
			api.NewGroupPayload().WithRoleIDs([]string{roles[roleIndex].Metadata.Id}).Build())

		created, _ := api.CreateServiceAccountWithCleanup(adminClient, ctx, config,
			api.NewServiceAccountPayload().WithGroupIDs([]string{groupID}).Build())
		Expect(created.Status.AccessToken).NotTo(BeNil(), "the create response must carry the access token")

		readerClient = newBearerClient(config, *created.Status.AccessToken)

		payload := api.NewProjectPayload().WithGroupIDs([]string{groupID}).Build()
		projectName = payload.Metadata.Name

		_, projectID = api.CreateProjectWithCleanup(adminClient, ctx, config, payload)
		api.WaitForProjectProvisioned(adminClient, ctx, config, projectID)
		api.WaitForProjectInACL(readerClient, ctx, config, projectID)

		waitForEveryReplicaToExpireCachedACLs()
	})

	Context("When a group holding the reader role is linked to a project", func() {
		Describe("Given the service account in that group", func() {
			It("should grant only read operations in the organization and on the project", func() {
				project := api.WaitForProjectInACL(readerClient, ctx, config, projectID)

				Expect(project.Endpoints).To(ContainElement(HaveField("Name", "identity:projects")))

				endpoints := project.Endpoints

				acl, err := readerClient.GetOrganizationACL(ctx, config.OrgID)
				Expect(err).NotTo(HaveOccurred())
				Expect(acl.Organization).NotTo(BeNil())
				Expect(acl.Organization.Endpoints).NotTo(BeNil())
				Expect(*acl.Organization.Endpoints).To(ContainElement(HaveField("Name", "identity:quotas")))

				endpoints = append(endpoints, *acl.Organization.Endpoints...)

				for _, endpoint := range endpoints {
					Expect(endpoint.Operations).To(ConsistOf(identityopenapi.Read),
						"reader should only read %s", endpoint.Name)
				}
			})

			It("should allow reading the project", func() {
				project := expectProjectReadable(readerClient, projectID)

				Expect(project.Metadata.Id).To(Equal(projectID))
			})

			It("should refuse updating and deleting the project", func() {
				path := api.NewEndpoints().GetProject(config.OrgID, projectID)

				expectRequestForbidden(readerClient, "reader", http.MethodPut, path, projectWrite(projectName, []string{}))
				expectRequestForbidden(readerClient, "reader", http.MethodDelete, path, nil)

				expectProjectIntact(projectID)
			})

			It("should refuse creating a project", func() {
				expectRequestForbidden(readerClient, "reader", http.MethodPost,
					api.NewEndpoints().ListProjects(config.OrgID), api.NewProjectPayload().Build())
			})
		})
	})
})
