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
	"cmp"
	"errors"
	"net/http"
	"os"

	"github.com/google/uuid"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	coreconstants "github.com/unikorn-cloud/core/pkg/constants"
	coreopenapi "github.com/unikorn-cloud/core/pkg/openapi"
	coreclient "github.com/unikorn-cloud/core/pkg/testing/client"
	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/identity/pkg/handler/sso"
	"github.com/unikorn-cloud/identity/pkg/ids"
	identityopenapi "github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/test/api"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	kubeclient "sigs.k8s.io/controller-runtime/pkg/client"
)

// deleteJoinedUserOnCleanup registers the removal of the user that a join
// answered with, so the persistent test organization keeps no member.
func deleteJoinedUserOnCleanup(response *identityopenapi.PostApiV1OrganizationsOrganizationIDSsoJoinResponse) {
	GinkgoHelper()

	var user *identityopenapi.UserRead

	switch {
	case response.JSON201 != nil:
		user = response.JSON201
	case response.JSON200 != nil:
		user = response.JSON200
	default:
		return
	}

	id := user.Metadata.Id

	DeferCleanup(func() {
		err := adminClient.DeleteUser(ctx, config.OrgID, id)
		if errors.Is(err, coreclient.ErrResourceNotFound) {
			return
		}

		Expect(err).NotTo(HaveOccurred())
	})
}

var _ = Describe("Organization SSO join", Serial, func() {
	var (
		kube              kubeclient.Client
		identityNamespace string
		orgNamespace      string
		role              *unikornv1.Role
		group             *unikornv1.Group
		joiner            *api.APIClient
		member            string
	)

	BeforeEach(func() {
		var err error

		kube, err = api.NewKubernetesClient()
		if errors.Is(err, api.ErrNoKubeconfig) {
			Skip("no kubeconfig: this spec issues a client certificate and installs roles, groups and an SSO record")
		}

		Expect(err).NotTo(HaveOccurred())

		identityNamespace, orgNamespace, err = api.OrganizationNamespaces(ctx, kube, config.OrgID)
		Expect(err).NotTo(HaveOccurred())

		organizationID, err := ids.ParseOrganizationID(config.OrgID)
		Expect(err).NotTo(HaveOccurred())

		cleanup, err := api.ClaimOrganizationSSO(ctx, kube, orgNamespace, sso.Name(organizationID))
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(cleanup)

		roles := &unikornv1.RoleList{}
		Expect(kube.List(ctx, roles, kubeclient.InNamespace(identityNamespace), kubeclient.MatchingLabels{coreconstants.NameLabel: ssoServiceCN})).To(Succeed())

		if len(roles.Items) == 0 {
			Skip("no ci-sso-service role: the install maps no role to this system account")
		}

		if config.UserID == "" {
			Skip("TEST_USER_ID is required: the SSO record write impersonates that user")
		}

		installScopedUserGroup(kube, identityNamespace, orgNamespace)

		roleID := uuid.NewString()

		role = &unikornv1.Role{
			ObjectMeta: metav1.ObjectMeta{
				Name:      roleID,
				Namespace: identityNamespace,
				Labels:    map[string]string{coreconstants.NameLabel: "sso-join-reader-" + roleID[:8]},
			},
			Spec: unikornv1.RoleSpec{
				Scopes: unikornv1.RoleScopes{
					Organization: []unikornv1.RoleScope{{
						Name:       "identity:organizations",
						Operations: []unikornv1.Operation{unikornv1.Read},
					}},
					Project: []unikornv1.RoleScope{{
						Name:       "identity:projects",
						Operations: []unikornv1.Operation{unikornv1.Read},
					}},
				},
			},
		}

		cleanupRole, err := api.InstallFixture(ctx, kube, role)
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(cleanupRole)

		groupID := uuid.NewString()

		group = &unikornv1.Group{
			ObjectMeta: metav1.ObjectMeta{
				Name:      groupID,
				Namespace: orgNamespace,
				Labels: map[string]string{
					coreconstants.NameLabel:         "sso-join-default-" + groupID[:8],
					coreconstants.OrganizationLabel: config.OrgID,
				},
			},
			Spec: unikornv1.GroupSpec{RoleIDs: []string{roleID}},
		}

		cleanupGroup, err := api.InstallFixture(ctx, kube, group)
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(cleanupGroup)

		certificate, cleanupCertificate, err := api.IssueClientCertificate(ctx, kube, identityNamespace, ssoServiceCN+"-"+uuid.NewString()[:8], ssoServiceCN)
		DeferCleanup(cleanupCertificate)
		Expect(err).NotTo(HaveOccurred())

		caCertPath := cmp.Or(os.Getenv("IDENTITY_CA_CERT"), os.Getenv("SSL_CERT_FILE"))
		impersonated := readUser(config.UserID).Spec.Subject

		service, err := api.NewImpersonatingAPIClient(config, certificate, caCertPath, impersonated)
		Expect(err).NotTo(HaveOccurred())

		joiner, err = api.NewSystemAccountPrincipalAPIClient(config, certificate, caCertPath, impersonated)
		Expect(err).NotTo(HaveOccurred())

		payload := api.NewOrganizationSSOPayload()

		defaultGroupID, err := ids.ParseGroupID(groupID)
		Expect(err).NotTo(HaveOccurred())

		payload.Spec.DefaultGroupId = &defaultGroupID

		created := callUntil(func() (*identityopenapi.PostApiV1OrganizationsOrganizationIDSsoResponse, error) {
			return service.CreateOrganizationSSOWithResponse(ctx, config.OrgID, payload)
		}, func(r *identityopenapi.PostApiV1OrganizationsOrganizationIDSsoResponse) []byte { return r.Body }, http.StatusForbidden)

		Expect(created.StatusCode()).To(Equal(http.StatusCreated), string(created.Body))
		Expect(created.JSON201).NotTo(BeNil())
		Expect(created.JSON201.Spec.DefaultGroupId).NotTo(BeNil())
		Expect(*created.JSON201.Spec.DefaultGroupId).To(Equal(defaultGroupID))

		// A run that stopped before its cleanup leaves a member, and the first
		// join of the next run would answer 200.
		member = api.UserSubject(config, "sso-join-member")

		users, err := adminClient.ListUsers(ctx, config.OrgID)
		Expect(err).NotTo(HaveOccurred())

		for _, user := range users {
			if user.Spec.Subject != member {
				continue
			}

			err := adminClient.DeleteUser(ctx, config.OrgID, user.Metadata.Id)
			if !errors.Is(err, coreclient.ErrResourceNotFound) {
				Expect(err).NotTo(HaveOccurred())
			}
		}
	})

	Context("When the organization service joins a person on its own authority", func() {
		Describe("Given a default group whose roles only read", func() {
			It("adds a new person to the default group only and keeps a member unchanged", func() {
				subject := member

				created, err := joiner.JoinOrganizationSSOWithResponse(ctx, config.OrgID, subject)
				Expect(err).NotTo(HaveOccurred())

				deleteJoinedUserOnCleanup(created)

				Expect(created.StatusCode()).To(Equal(http.StatusCreated), string(created.Body))
				Expect(created.JSON201).NotTo(BeNil())
				Expect(created.JSON201.Metadata.Id).NotTo(BeEmpty())
				Expect(created.JSON201.Spec.Subject).To(Equal(subject))
				Expect(created.JSON201.Spec.GroupIDs).To(Equal([]string{group.Name}))

				again, err := joiner.JoinOrganizationSSOWithResponse(ctx, config.OrgID, subject)
				Expect(err).NotTo(HaveOccurred())

				Expect(again.StatusCode()).To(Equal(http.StatusOK), string(again.Body))
				Expect(again.JSON200).NotTo(BeNil())
				Expect(again.JSON200.Metadata.Id).To(Equal(created.JSON201.Metadata.Id))
				Expect(again.JSON200.Spec.GroupIDs).To(Equal([]string{group.Name}))
			})
		})

		Describe("Given a default group whose role also writes", func() {
			BeforeEach(func() {
				current := &unikornv1.Role{}
				Expect(kube.Get(ctx, kubeclient.ObjectKeyFromObject(role), current)).To(Succeed())

				current.Spec.Scopes.Organization[0].Operations = []unikornv1.Operation{unikornv1.Read, unikornv1.Update}
				Expect(kube.Update(ctx, current)).To(Succeed())
			})

			It("refuses a new person with 422 and writes nothing", func() {
				refused := api.UserSubject(config, "sso-join-refused-"+uuid.NewString()[:8])

				response, err := joiner.JoinOrganizationSSOWithResponse(ctx, config.OrgID, refused)
				Expect(err).NotTo(HaveOccurred())

				deleteJoinedUserOnCleanup(response)

				Expect(response.StatusCode()).To(Equal(http.StatusUnprocessableEntity), string(response.Body))
				Expect(response.JSON422).NotTo(BeNil())
				Expect(response.JSON422.Error).To(Equal(coreopenapi.UnprocessableContent))
				Expect(response.JSON422.ErrorDescription).To(Equal(sso.JoinGroupDescription))

				err = kube.Get(ctx, types.NamespacedName{Namespace: identityNamespace, Name: unikornv1.GlobalUserName(refused)}, &unikornv1.User{})
				Expect(kerrors.IsNotFound(err)).To(BeTrue(), "the refused join must not write a user: %v", err)

				// Name-independent checks: a user stored under any other name
				// would pass the lookup above.
				stored := &unikornv1.UserList{}
				Expect(kube.List(ctx, stored, kubeclient.InNamespace(identityNamespace))).To(Succeed())

				storedSubjects := make([]string, 0, len(stored.Items))
				for _, user := range stored.Items {
					storedSubjects = append(storedSubjects, user.Spec.Subject)
				}

				Expect(storedSubjects).NotTo(ContainElement(refused))

				members, err := adminClient.ListUsers(ctx, config.OrgID)
				Expect(err).NotTo(HaveOccurred())

				memberSubjects := make([]string, 0, len(members))
				for _, orgUser := range members {
					memberSubjects = append(memberSubjects, orgUser.Spec.Subject)
				}

				Expect(memberSubjects).NotTo(ContainElement(refused))
			})
		})
	})
})

var _ = Describe("Group patch with an optimistic lock", Serial, func() {
	var (
		kube         kubeclient.Client
		orgNamespace string
	)

	BeforeEach(func() {
		var err error

		kube, err = api.NewKubernetesClient()
		if errors.Is(err, api.ErrNoKubeconfig) {
			Skip("no kubeconfig: this spec patches a group on the API server of the test cluster")
		}

		Expect(err).NotTo(HaveOccurred())

		_, orgNamespace, err = api.OrganizationNamespaces(ctx, kube, config.OrgID)
		Expect(err).NotTo(HaveOccurred())
	})

	Context("When a group patch carries only a stale resource version", func() {
		Describe("Given the API server of the test cluster", func() {
			It("answers with a conflict", func() {
				groupID := uuid.NewString()

				group := &unikornv1.Group{
					ObjectMeta: metav1.ObjectMeta{
						Name:      groupID,
						Namespace: orgNamespace,
						Labels: map[string]string{
							coreconstants.NameLabel:         "sso-join-lock-" + groupID[:8],
							coreconstants.OrganizationLabel: config.OrgID,
						},
					},
				}

				cleanup, err := api.InstallFixture(ctx, kube, group)
				Expect(err).NotTo(HaveOccurred())
				DeferCleanup(cleanup)

				current := &unikornv1.Group{}
				Expect(kube.Get(ctx, kubeclient.ObjectKeyFromObject(group), current)).To(Succeed())

				first := current.DeepCopy()
				first.Labels["sso-join-probe"] = "1"
				Expect(kube.Patch(ctx, first, kubeclient.MergeFromWithOptions(current, &kubeclient.MergeFromWithOptimisticLock{}))).To(Succeed())

				// No field differs, so the patch carries only the old resource version.
				stale := current.DeepCopy()
				err = kube.Patch(ctx, stale, kubeclient.MergeFromWithOptions(current, &kubeclient.MergeFromWithOptimisticLock{}))
				Expect(kerrors.IsConflict(err)).To(BeTrue(), "a stale resource version must conflict: %v", err)
			})
		})
	})
})
