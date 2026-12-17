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
	"slices"
	"time"

	"github.com/google/uuid"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/onsi/gomega/types"

	coreconstants "github.com/unikorn-cloud/core/pkg/constants"
	coreopenapi "github.com/unikorn-cloud/core/pkg/openapi"
	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/identity/pkg/handler/sso"
	"github.com/unikorn-cloud/identity/pkg/ids"
	identityopenapi "github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/test/api"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	kubeclient "sigs.k8s.io/controller-runtime/pkg/client"
)

const ssoScope = "identity:organizations/sso"

// ssoServiceCN is the certificate CN of the system account that the SSO spec
// uses.  hack/ci/test-values.yaml maps it to a role that holds the SSO scope.
const ssoServiceCN = "ci-sso-service"

// ssoAnyTag passes the request validator, so a write reaches the scope check
// and the caller guard, which refuse it before any record read.
const ssoAnyTag = `"any"`

// deleteSSORecordAtEnd registers the removal of the SSO record of the test
// organization through the Kubernetes API.  Call it right after a create that
// returned 201, so it removes only a record that the spec made.
func deleteSSORecordAtEnd(kube kubeclient.Client, orgNamespace string) {
	GinkgoHelper()

	organizationID, err := ids.ParseOrganizationID(config.OrgID)
	Expect(err).NotTo(HaveOccurred())

	record := &unikornv1.OrganizationSSO{
		ObjectMeta: metav1.ObjectMeta{Namespace: orgNamespace, Name: sso.Name(organizationID)},
	}

	DeferCleanup(func() error { return kubeclient.IgnoreNotFound(kube.Delete(ctx, record)) })
}

// callUntil repeats an SSO call while its status is one of transient, and
// returns the first response with another status.  Each replica caches ACLs
// and records, so a call can get a stale 403, 404 or 409 for a short time
// after a change.  body reads the response body, so a timeout shows the
// server's error text.  The caller asserts on the returned status and body.
func callUntil[T interface{ StatusCode() int }](call func() (T, error), body func(T) []byte, transient ...int) T {
	GinkgoHelper()

	var response T

	Eventually(func(g Gomega) {
		var err error

		response, err = call()
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(transient).NotTo(ContainElement(response.StatusCode()), "the call still gets a transient status: %s", body(response))
	}).WithTimeout(config.ACLCacheTimeout + 30*time.Second).WithPolling(time.Second).Should(Succeed())

	return response
}

// expectSSORoutesForbidden calls every SSO route as the given client and
// expects the typed forbidden response from each.  The description matcher
// tells which check refused the call: the scope check or the caller guard.
func expectSSORoutesForbidden(g Gomega, caller *api.APIClient, description types.GomegaMatcher) {
	GinkgoHelper()

	payload := api.NewOrganizationSSOPayload()

	get, err := caller.GetOrganizationSSOWithResponse(ctx, config.OrgID)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(get.StatusCode()).To(Equal(http.StatusForbidden), "a direct GET must be refused")
	g.Expect(get.JSON403).NotTo(BeNil())
	g.Expect(get.JSON403.Error).To(Equal(coreopenapi.Forbidden))
	g.Expect(get.JSON403.ErrorDescription).To(description)

	create, err := caller.CreateOrganizationSSOWithResponse(ctx, config.OrgID, payload)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(create.StatusCode()).To(Equal(http.StatusForbidden), "a direct POST must be refused")
	g.Expect(create.JSON403).NotTo(BeNil())
	g.Expect(create.JSON403.Error).To(Equal(coreopenapi.Forbidden))
	g.Expect(create.JSON403.ErrorDescription).To(description)

	update, err := caller.UpdateOrganizationSSOWithResponse(ctx, config.OrgID, ssoAnyTag, payload)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(update.StatusCode()).To(Equal(http.StatusForbidden), "a direct PUT must be refused")
	g.Expect(update.JSON403).NotTo(BeNil())
	g.Expect(update.JSON403.Error).To(Equal(coreopenapi.Forbidden))
	g.Expect(update.JSON403.ErrorDescription).To(description)

	remove, err := caller.DeleteOrganizationSSOWithResponse(ctx, config.OrgID, ssoAnyTag)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(remove.StatusCode()).To(Equal(http.StatusForbidden), "a direct DELETE must be refused")
	g.Expect(remove.JSON403).NotTo(BeNil())
	g.Expect(remove.JSON403.Error).To(Equal(coreopenapi.Forbidden))
	g.Expect(remove.JSON403.ErrorDescription).To(description)
}

// aclGrantsSSO reports whether an ACL grants every SSO operation in the test
// organization.
func aclGrantsSSO(acl *identityopenapi.Acl) bool {
	if acl == nil || acl.Organizations == nil {
		return false
	}

	for _, organization := range *acl.Organizations {
		if organization.Id != config.OrgID || organization.Endpoints == nil {
			continue
		}

		for _, endpoint := range *organization.Endpoints {
			if endpoint.Name == ssoScope && grantsEveryOperation(endpoint.Operations) {
				return true
			}
		}
	}

	return false
}

// grantsEveryOperation reports whether an ACL endpoint grants create, read,
// update and delete.
func grantsEveryOperation(operations identityopenapi.AclOperations) bool {
	for _, operation := range []identityopenapi.AclOperation{identityopenapi.Create, identityopenapi.Read, identityopenapi.Update, identityopenapi.Delete} {
		if !slices.Contains(operations, operation) {
			return false
		}
	}

	return true
}

// installScopedUserGroup installs a role that holds every SSO operation in the
// organization, and a group that binds the role with the test user as its
// member.  It registers the removal of each object right after its create.
func installScopedUserGroup(kube kubeclient.Client, identityNamespace, orgNamespace string) {
	GinkgoHelper()

	roleID := uuid.NewString()

	role := &unikornv1.Role{
		ObjectMeta: metav1.ObjectMeta{
			Name:      roleID,
			Namespace: identityNamespace,
			Labels:    map[string]string{coreconstants.NameLabel: "sso-fixture-" + roleID[:8]},
		},
		Spec: unikornv1.RoleSpec{
			Scopes: unikornv1.RoleScopes{
				Organization: []unikornv1.RoleScope{{
					Name:       ssoScope,
					Operations: []unikornv1.Operation{unikornv1.Create, unikornv1.Read, unikornv1.Update, unikornv1.Delete},
				}},
			},
		},
	}

	cleanupRole, err := api.InstallFixture(ctx, kube, role)
	Expect(err).NotTo(HaveOccurred())
	DeferCleanup(cleanupRole)

	groupID := uuid.NewString()

	group := &unikornv1.Group{
		ObjectMeta: metav1.ObjectMeta{
			Name:      groupID,
			Namespace: orgNamespace,
			Labels: map[string]string{
				coreconstants.NameLabel:         "sso-group-" + groupID[:8],
				coreconstants.OrganizationLabel: config.OrgID,
			},
		},
		Spec: unikornv1.GroupSpec{RoleIDs: []string{roleID}},
	}

	cleanupGroup, err := api.InstallFixture(ctx, kube, group)
	Expect(err).NotTo(HaveOccurred())
	DeferCleanup(cleanupGroup)

	seedGroupMember(kube, orgNamespace, groupID, config.UserID)
}

// ssoTag returns the entity tag of an SSO response and fails the spec when it
// has none.
func ssoTag(response *http.Response) string {
	GinkgoHelper()

	tag := response.Header.Get("ETag")
	Expect(tag).NotTo(BeEmpty(), "the response carries no ETag header")

	return tag
}

// ssoRecordKey is the key of the SSO record of the test organization.
func ssoRecordKey(orgNamespace string) kubeclient.ObjectKey {
	GinkgoHelper()

	organizationID, err := ids.ParseOrganizationID(config.OrgID)
	Expect(err).NotTo(HaveOccurred())

	return kubeclient.ObjectKey{Namespace: orgNamespace, Name: sso.Name(organizationID)}
}

// labelSSORecord sets a label on the stored record through the Kubernetes API.
// A label is metadata, so the generation, and with it the entity tag, stays.
func labelSSORecord(kube kubeclient.Client, orgNamespace, value string) {
	GinkgoHelper()

	record := &unikornv1.OrganizationSSO{}
	Expect(kube.Get(ctx, ssoRecordKey(orgNamespace), record)).To(Succeed())

	patch := kubeclient.MergeFrom(record.DeepCopy())
	record.Labels["example.com/sso-suite"] = value
	Expect(kube.Patch(ctx, record, patch)).To(Succeed())
}

var _ = Describe("Organization SSO configuration", Serial, func() {
	var (
		kube              kubeclient.Client
		identityNamespace string
		orgNamespace      string
	)

	BeforeEach(func() {
		var err error

		kube, err = api.NewKubernetesClient()
		if errors.Is(err, api.ErrNoKubeconfig) {
			// The service account spec needs no cluster, so it also runs
			// where KUBECONFIG is empty (the nightly staging run).  The
			// other specs skip on a nil client.
			kube = nil

			return
		}
		Expect(err).NotTo(HaveOccurred())

		identityNamespace, orgNamespace, err = api.OrganizationNamespaces(ctx, kube, config.OrgID)
		Expect(err).NotTo(HaveOccurred())

		organizationID, err := ids.ParseOrganizationID(config.OrgID)
		Expect(err).NotTo(HaveOccurred())

		// A record that exists now may belong to another party: stop before
		// any SSO call, so the spec neither changes nor deletes it.  Otherwise
		// remove, at the end, only a record that the suite made, so it cannot
		// leak into later specs.
		cleanup, err := api.ClaimOrganizationSSO(ctx, kube, orgNamespace, sso.Name(organizationID))
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(cleanup)
	})

	Context("When a service account of the organization administrator group calls the SSO routes", func() {
		Describe("Given that the group holds no SSO scope", func() {
			It("should refuse every SSO route with 403 from the scope check", func() {
				expectSSORoutesForbidden(Default, adminClient, ContainSubstring("on endpoint '"+ssoScope+"'"))
			})
		})
	})

	Context("When a user calls the SSO routes directly", func() {
		Describe("Given that the user's group binds a role that holds the SSO scope", func() {
			BeforeEach(func() {
				if kube == nil {
					Skip("no kubeconfig: this spec installs a role and a group")
				}

				if userClient == nil || config.UserID == "" {
					Skip("USER_AUTH_TOKEN and TEST_USER_ID are required for a user in a scoped group")
				}

				installScopedUserGroup(kube, identityNamespace, orgNamespace)

				// Wait until the user's own ACL carries the scope, so a 403
				// below comes from the caller guard and not from a stale ACL.
				Eventually(func(g Gomega) {
					acl, err := userClient.GetOrganizationACL(ctx, config.OrgID)
					g.Expect(err).NotTo(HaveOccurred())
					g.Expect(aclGrantsSSO(acl)).To(BeTrue(), "the user's ACL does not carry the SSO scope yet")
				}).WithTimeout(config.ACLCacheTimeout + 30*time.Second).WithPolling(time.Second).Should(Succeed())
			})

			It("should refuse every SSO route with 403 from the caller guard", func() {
				// Each replica caches ACLs, so a replica can still refuse
				// on a stale ACL after the check above.  Retry until every
				// route gives the guard refusal.  A missing guard never
				// gives it, so the retry cannot hide a regression.
				Eventually(func(g Gomega) {
					expectSSORoutesForbidden(g, userClient, Equal("the SSO API admits only a system account whose role holds the SSO scope"))
				}).WithTimeout(config.ACLCacheTimeout + 30*time.Second).WithPolling(time.Second).Should(Succeed())
			})
		})
	})

	Context("When a system account impersonates a user to call the SSO routes", func() {
		Describe("Given that the user's group binds a role that holds the SSO scope", func() {
			var service *api.APIClient

			BeforeEach(func() {
				if kube == nil {
					Skip("no kubeconfig: this spec issues a client certificate and installs a role and a group")
				}

				if config.UserID == "" {
					Skip("TEST_USER_ID is required for a user in a scoped group")
				}

				// Outside kind no role maps the ci-sso-service CN, and the server
				// answers 500.  Skip there, before the spec installs anything or
				// issues a certificate that the ingress trusts.
				roles := &unikornv1.RoleList{}
				Expect(kube.List(ctx, roles, kubeclient.InNamespace(identityNamespace), kubeclient.MatchingLabels{coreconstants.NameLabel: ssoServiceCN})).To(Succeed())

				if len(roles.Items) == 0 {
					Skip("no ci-sso-service role: the install maps no role to this system account")
				}

				installScopedUserGroup(kube, identityNamespace, orgNamespace)

				certificate, cleanup, err := api.IssueClientCertificate(ctx, kube, identityNamespace, ssoServiceCN+"-"+uuid.NewString()[:8], ssoServiceCN)
				DeferCleanup(cleanup)
				Expect(err).NotTo(HaveOccurred())

				caCertPath := cmp.Or(os.Getenv("IDENTITY_CA_CERT"), os.Getenv("SSL_CERT_FILE"))

				service, err = api.NewImpersonatingAPIClient(config, certificate, caCertPath, readUser(config.UserID).Spec.Subject)
				Expect(err).NotTo(HaveOccurred())
			})

			It("should create, read, update and delete the SSO record", func() {
				payload := api.NewOrganizationSSOPayload()

				created := callUntil(func() (*identityopenapi.PostApiV1OrganizationsOrganizationIDSsoResponse, error) {
					return service.CreateOrganizationSSOWithResponse(ctx, config.OrgID, payload)
				}, func(r *identityopenapi.PostApiV1OrganizationsOrganizationIDSsoResponse) []byte { return r.Body }, http.StatusForbidden)

				Expect(created.StatusCode()).To(Equal(http.StatusCreated), string(created.Body))

				deleteSSORecordAtEnd(kube, orgNamespace)

				Expect(created.JSON201).NotTo(BeNil())
				Expect(created.JSON201.Metadata.Id).NotTo(BeEmpty())
				Expect(created.JSON201.Spec.State).To(Equal(identityopenapi.OrganizationSSOStateTrial))
				Expect(created.JSON201.Spec.ConnectionId).To(HaveValue(Equal(*payload.Spec.ConnectionId)))

				read := callUntil(func() (*identityopenapi.GetApiV1OrganizationsOrganizationIDSsoResponse, error) {
					return service.GetOrganizationSSOWithResponse(ctx, config.OrgID)
				}, func(r *identityopenapi.GetApiV1OrganizationsOrganizationIDSsoResponse) []byte { return r.Body }, http.StatusForbidden, http.StatusNotFound)

				Expect(read.StatusCode()).To(Equal(http.StatusOK), string(read.Body))
				Expect(read.JSON200).NotTo(BeNil())
				Expect(read.JSON200.Metadata.Id).To(Equal(created.JSON201.Metadata.Id))
				Expect(read.JSON200.Spec.ConnectionId).To(HaveValue(Equal(*payload.Spec.ConnectionId)))

				tag := read.HTTPResponse.Header.Get("ETag")
				Expect(tag).NotTo(BeEmpty(), "a GET must give the entity tag")
				Expect(tag).To(Equal(created.HTTPResponse.Header.Get("ETag")), "a GET must give the tag of the create")

				connectionName := "Integration test connection"
				update := payload
				update.Spec.ConnectionName = &connectionName

				updated := callUntil(func() (*identityopenapi.PutApiV1OrganizationsOrganizationIDSsoResponse, error) {
					return service.UpdateOrganizationSSOWithResponse(ctx, config.OrgID, tag, update)
				}, func(r *identityopenapi.PutApiV1OrganizationsOrganizationIDSsoResponse) []byte { return r.Body }, http.StatusForbidden, http.StatusNotFound, http.StatusConflict)

				Expect(updated.StatusCode()).To(Equal(http.StatusOK), string(updated.Body))
				Expect(updated.JSON200).NotTo(BeNil())
				Expect(updated.JSON200.Metadata.Id).To(Equal(created.JSON201.Metadata.Id))
				Expect(updated.JSON200.Spec.State).To(Equal(identityopenapi.OrganizationSSOStateTrial))
				Expect(updated.JSON200.Spec.ConnectionName).To(HaveValue(Equal(connectionName)))

				removed := callUntil(func() (*identityopenapi.DeleteApiV1OrganizationsOrganizationIDSsoResponse, error) {
					return service.DeleteOrganizationSSOWithResponse(ctx, config.OrgID, updated.HTTPResponse.Header.Get("ETag"))
				}, func(r *identityopenapi.DeleteApiV1OrganizationsOrganizationIDSsoResponse) []byte { return r.Body }, http.StatusForbidden)

				Expect(removed.StatusCode()).To(Equal(http.StatusOK), string(removed.Body))

				gone := callUntil(func() (*identityopenapi.GetApiV1OrganizationsOrganizationIDSsoResponse, error) {
					return service.GetOrganizationSSOWithResponse(ctx, config.OrgID)
				}, func(r *identityopenapi.GetApiV1OrganizationsOrganizationIDSsoResponse) []byte { return r.Body }, http.StatusForbidden, http.StatusOK)

				Expect(gone.StatusCode()).To(Equal(http.StatusNotFound), string(gone.Body))
				Expect(gone.JSON404).NotTo(BeNil())
				Expect(gone.JSON404.Error).To(Equal(coreopenapi.NotFound))
			})

			It("should accept tags without a name and refuse a PUT whose tag is older than the stored record", func() {
				payload := api.NewOrganizationSSOPayload()
				tags := coreopenapi.TagList{{Name: "suite", Value: "sso"}}
				payload.Metadata = &identityopenapi.OrganizationSSOWriteMetadata{Tags: &tags}

				created := callUntil(func() (*identityopenapi.PostApiV1OrganizationsOrganizationIDSsoResponse, error) {
					return service.CreateOrganizationSSOWithResponse(ctx, config.OrgID, payload)
				}, func(r *identityopenapi.PostApiV1OrganizationsOrganizationIDSsoResponse) []byte { return r.Body }, http.StatusForbidden)

				Expect(created.StatusCode()).To(Equal(http.StatusCreated), string(created.Body))
				deleteSSORecordAtEnd(kube, orgNamespace)
				Expect(created.JSON201).NotTo(BeNil())
				Expect(created.JSON201.Metadata.Name).To(Equal("sso"))
				Expect(created.JSON201.Metadata.Tags).To(HaveValue(Equal(tags)))

				read := ssoTag(created.HTTPResponse)

				firstName := "first writer"
				first := payload
				first.Spec.ConnectionName = &firstName

				updated := callUntil(func() (*identityopenapi.PutApiV1OrganizationsOrganizationIDSsoResponse, error) {
					return service.UpdateOrganizationSSOWithResponse(ctx, config.OrgID, read, first)
				}, func(r *identityopenapi.PutApiV1OrganizationsOrganizationIDSsoResponse) []byte { return r.Body }, http.StatusForbidden)

				Expect(updated.StatusCode()).To(Equal(http.StatusOK), string(updated.Body))
				Expect(ssoTag(updated.HTTPResponse)).NotTo(Equal(read), "a change of the spec must give a new tag")

				secondName := "second writer"
				second := payload
				second.Spec.ConnectionName = &secondName

				stale := callUntil(func() (*identityopenapi.PutApiV1OrganizationsOrganizationIDSsoResponse, error) {
					return service.UpdateOrganizationSSOWithResponse(ctx, config.OrgID, read, second)
				}, func(r *identityopenapi.PutApiV1OrganizationsOrganizationIDSsoResponse) []byte { return r.Body }, http.StatusForbidden)

				Expect(stale.StatusCode()).To(Equal(http.StatusConflict), string(stale.Body))
				Expect(stale.JSON409).NotTo(BeNil())
				Expect(stale.JSON409.Error).To(Equal(coreopenapi.Conflict))
				Expect(stale.JSON409.ErrorDescription).To(Equal(sso.ChangedDescription))

				current := callUntil(func() (*identityopenapi.GetApiV1OrganizationsOrganizationIDSsoResponse, error) {
					return service.GetOrganizationSSOWithResponse(ctx, config.OrgID)
				}, func(r *identityopenapi.GetApiV1OrganizationsOrganizationIDSsoResponse) []byte { return r.Body }, http.StatusForbidden)

				Expect(current.StatusCode()).To(Equal(http.StatusOK), string(current.Body))
				Expect(current.JSON200).NotTo(BeNil())
				Expect(current.JSON200.Spec.ConnectionName).To(HaveValue(Equal(firstName)))
			})

			It("should accept a PUT and a DELETE after a label change on the record", func() {
				payload := api.NewOrganizationSSOPayload()

				created := callUntil(func() (*identityopenapi.PostApiV1OrganizationsOrganizationIDSsoResponse, error) {
					return service.CreateOrganizationSSOWithResponse(ctx, config.OrgID, payload)
				}, func(r *identityopenapi.PostApiV1OrganizationsOrganizationIDSsoResponse) []byte { return r.Body }, http.StatusForbidden)

				Expect(created.StatusCode()).To(Equal(http.StatusCreated), string(created.Body))
				deleteSSORecordAtEnd(kube, orgNamespace)

				labelSSORecord(kube, orgNamespace, "before-put")

				name := "after a label change"
				update := payload
				update.Spec.ConnectionName = &name

				updated := callUntil(func() (*identityopenapi.PutApiV1OrganizationsOrganizationIDSsoResponse, error) {
					return service.UpdateOrganizationSSOWithResponse(ctx, config.OrgID, ssoTag(created.HTTPResponse), update)
				}, func(r *identityopenapi.PutApiV1OrganizationsOrganizationIDSsoResponse) []byte { return r.Body }, http.StatusForbidden)

				Expect(updated.StatusCode()).To(Equal(http.StatusOK), string(updated.Body))
				Expect(updated.JSON200).NotTo(BeNil())
				Expect(updated.JSON200.Spec.ConnectionName).To(HaveValue(Equal(name)))

				record := &unikornv1.OrganizationSSO{}
				Expect(kube.Get(ctx, ssoRecordKey(orgNamespace), record)).To(Succeed())
				Expect(record.Labels).To(HaveKeyWithValue("example.com/sso-suite", "before-put"), "a PUT must keep a label that another writer set")
				Expect(record.Labels).To(HaveKeyWithValue(coreconstants.NameLabel, "sso"))

				labelSSORecord(kube, orgNamespace, "before-delete")

				removed := callUntil(func() (*identityopenapi.DeleteApiV1OrganizationsOrganizationIDSsoResponse, error) {
					return service.DeleteOrganizationSSOWithResponse(ctx, config.OrgID, ssoTag(updated.HTTPResponse))
				}, func(r *identityopenapi.DeleteApiV1OrganizationsOrganizationIDSsoResponse) []byte { return r.Body }, http.StatusForbidden)

				Expect(removed.StatusCode()).To(Equal(http.StatusOK), string(removed.Body))
				Expect(kerrors.IsNotFound(kube.Get(ctx, ssoRecordKey(orgNamespace), &unikornv1.OrganizationSSO{}))).To(BeTrue(), "the DELETE must remove the record")
			})

			It("should refuse a DELETE whose read predates a delete and a create of the record", func() {
				payload := api.NewOrganizationSSOPayload()

				created := callUntil(func() (*identityopenapi.PostApiV1OrganizationsOrganizationIDSsoResponse, error) {
					return service.CreateOrganizationSSOWithResponse(ctx, config.OrgID, payload)
				}, func(r *identityopenapi.PostApiV1OrganizationsOrganizationIDSsoResponse) []byte { return r.Body }, http.StatusForbidden)

				Expect(created.StatusCode()).To(Equal(http.StatusCreated), string(created.Body))
				deleteSSORecordAtEnd(kube, orgNamespace)

				read := ssoTag(created.HTTPResponse)

				record := &unikornv1.OrganizationSSO{}
				Expect(kube.Get(ctx, ssoRecordKey(orgNamespace), record)).To(Succeed())
				Expect(kube.Delete(ctx, record)).To(Succeed())

				recreated := callUntil(func() (*identityopenapi.PostApiV1OrganizationsOrganizationIDSsoResponse, error) {
					return service.CreateOrganizationSSOWithResponse(ctx, config.OrgID, payload)
				}, func(r *identityopenapi.PostApiV1OrganizationsOrganizationIDSsoResponse) []byte { return r.Body }, http.StatusForbidden)

				Expect(recreated.StatusCode()).To(Equal(http.StatusCreated), string(recreated.Body))
				deleteSSORecordAtEnd(kube, orgNamespace)
				Expect(ssoTag(recreated.HTTPResponse)).NotTo(Equal(read), "a new create must give a new tag")

				stale := callUntil(func() (*identityopenapi.DeleteApiV1OrganizationsOrganizationIDSsoResponse, error) {
					return service.DeleteOrganizationSSOWithResponse(ctx, config.OrgID, read)
				}, func(r *identityopenapi.DeleteApiV1OrganizationsOrganizationIDSsoResponse) []byte { return r.Body }, http.StatusForbidden)

				Expect(stale.StatusCode()).To(Equal(http.StatusConflict), string(stale.Body))
				Expect(stale.JSON409).NotTo(BeNil())
				Expect(stale.JSON409.Error).To(Equal(coreopenapi.Conflict))
				Expect(stale.JSON409.ErrorDescription).To(Equal(sso.ChangedDescription))

				current := callUntil(func() (*identityopenapi.GetApiV1OrganizationsOrganizationIDSsoResponse, error) {
					return service.GetOrganizationSSOWithResponse(ctx, config.OrgID)
				}, func(r *identityopenapi.GetApiV1OrganizationsOrganizationIDSsoResponse) []byte { return r.Body }, http.StatusForbidden)

				Expect(current.StatusCode()).To(Equal(http.StatusOK), string(current.Body))
				Expect(current.JSON200).NotTo(BeNil())
				Expect(current.JSON200.Spec.ConnectionId).To(HaveValue(Equal(*payload.Spec.ConnectionId)))
			})

			It("should refuse a PUT and a DELETE that carry no entity tag with 400", func() {
				payload := api.NewOrganizationSSOPayload()

				update := callUntil(func() (*identityopenapi.PutApiV1OrganizationsOrganizationIDSsoResponse, error) {
					return service.UpdateOrganizationSSOWithResponse(ctx, config.OrgID, "", payload)
				}, func(r *identityopenapi.PutApiV1OrganizationsOrganizationIDSsoResponse) []byte { return r.Body }, http.StatusForbidden)

				Expect(update.StatusCode()).To(Equal(http.StatusBadRequest), string(update.Body))
				Expect(update.JSON400).NotTo(BeNil())
				Expect(update.JSON400.Error).To(Equal(coreopenapi.InvalidRequest))
				Expect(update.JSON400.ErrorDescription).To(ContainSubstring("If-Match"))

				remove := callUntil(func() (*identityopenapi.DeleteApiV1OrganizationsOrganizationIDSsoResponse, error) {
					return service.DeleteOrganizationSSOWithResponse(ctx, config.OrgID, "")
				}, func(r *identityopenapi.DeleteApiV1OrganizationsOrganizationIDSsoResponse) []byte { return r.Body }, http.StatusForbidden)

				Expect(remove.StatusCode()).To(Equal(http.StatusBadRequest), string(remove.Body))
				Expect(remove.JSON400).NotTo(BeNil())
				Expect(remove.JSON400.Error).To(Equal(coreopenapi.InvalidRequest))
				Expect(remove.JSON400.ErrorDescription).To(ContainSubstring("If-Match"))
			})
		})
	})

	Context("When a client writes an SSO record to the Kubernetes API directly", func() {
		Describe("Given a state that needs a connection and no connection ID", func() {
			BeforeEach(func() {
				if kube == nil {
					Skip("no kubeconfig: this spec writes to the Kubernetes API")
				}
			})

			It("should refuse the record with the connection rule of the CRD", func() {
				empty := ""

				for _, spec := range []unikornv1.OrganizationSSOSpec{
					{State: unikornv1.OrganizationSSOStateTrial},
					{State: unikornv1.OrganizationSSOStateEnforced, ConnectionID: &empty},
				} {
					record := &unikornv1.OrganizationSSO{
						ObjectMeta: metav1.ObjectMeta{Namespace: orgNamespace, Name: uuid.NewString()},
						Spec:       spec,
					}

					err := kube.Create(ctx, record)
					if err == nil {
						DeferCleanup(func() error { return kubeclient.IgnoreNotFound(kube.Delete(ctx, record)) })
					}

					Expect(kerrors.IsInvalid(err)).To(BeTrue(), "the API server must refuse state %s with no connection ID: %v", spec.State, err)
					Expect(err.Error()).To(ContainSubstring("connectionID is required when the state is trial, enabled or enforced"))
				}
			})
		})
	})
})
