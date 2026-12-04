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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/unikorn-cloud/identity/test/api"
)

// expectTokenAccepted waits until the client's token authenticates as the given
// service account. The server checks a service account token against the stored
// one through an informer cache, so a fresh token can lag a write by a moment.
func expectTokenAccepted(c *api.APIClient, serviceAccountID string) {
	GinkgoHelper()

	eventuallySucceeds(func(g Gomega) {
		userinfo, err := c.GetUserinfo(ctx)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(userinfo.Sub).To(Equal(serviceAccountID))
	})
}

// expectTokenRefused waits until the client's token is refused with 401.
func expectTokenRefused(c *api.APIClient) {
	GinkgoHelper()

	eventuallySucceeds(func(g Gomega) {
		resp, _, err := c.DoRequest(ctx, http.MethodGet, api.NewEndpoints().GetUserinfo(), nil, 0)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(resp.StatusCode).To(Equal(http.StatusUnauthorized), "a revoked token must not authenticate")
	})
}

func createServiceAccountClient() (*api.APIClient, string) {
	GinkgoHelper()

	created, saID := api.CreateServiceAccountWithCleanup(client, ctx, config, api.NewServiceAccountPayload().Build())
	Expect(created.Status.AccessToken).NotTo(BeNil(), "the create response must carry the access token")

	c := newBearerClient(config, *created.Status.AccessToken)
	expectTokenAccepted(c, saID)

	return c, saID
}

var _ = Describe("Service Account Token Revocation", func() {
	Context("When an administrator rotates a service account token", func() {
		Describe("Given the token issued at creation", func() {
			It("should refuse the old token and accept the new one", func() {
				oldClient, saID := createServiceAccountClient()

				rotated, err := client.RotateServiceAccount(ctx, config.OrgID, saID)
				Expect(err).NotTo(HaveOccurred())
				Expect(rotated.Status.AccessToken).NotTo(BeNil())

				expectTokenRefused(oldClient)
				expectTokenAccepted(newBearerClient(config, *rotated.Status.AccessToken), saID)
			})
		})
	})

	Context("When an administrator deletes a service account", func() {
		Describe("Given a token that authenticated before the delete", func() {
			It("should refuse the token", func() {
				saClient, saID := createServiceAccountClient()

				Expect(client.DeleteServiceAccount(ctx, config.OrgID, saID)).To(Succeed())

				expectTokenRefused(saClient)
			})
		})
	})

	Context("When a service account rotates its own token", func() {
		Describe("Given the account's current token", func() {
			It("should return a new token and refuse the old one", func() {
				selfClient, saID := createServiceAccountClient()

				rotated, err := selfClient.RotateServiceAccount(ctx, config.OrgID, saID)
				Expect(err).NotTo(HaveOccurred(), "a service account must be able to rotate itself")
				Expect(rotated.Status.AccessToken).NotTo(BeNil())

				expectTokenRefused(selfClient)
				expectTokenAccepted(newBearerClient(config, *rotated.Status.AccessToken), saID)
			})
		})

		Describe("Given another service account in the same organization", func() {
			It("should refuse the rotation and leave the other token working", func() {
				selfClient, _ := createServiceAccountClient()
				otherClient, otherID := createServiceAccountClient()

				expectRequestForbidden(selfClient, "service account", http.MethodPost,
					api.NewEndpoints().RotateServiceAccount(config.OrgID, otherID), nil)

				// A revocation reaches each replica's informer cache after the write, so a
				// single check straight after the 403 could miss one. Keep checking for a while.
				Consistently(func(g Gomega) {
					userinfo, err := otherClient.GetUserinfo(ctx)
					g.Expect(err).NotTo(HaveOccurred(), "a refused rotation must not revoke the other account's token")
					g.Expect(userinfo.Sub).To(Equal(otherID))
				}).WithTimeout(15 * time.Second).WithPolling(time.Second).Should(Succeed())
			})
		})
	})
})
