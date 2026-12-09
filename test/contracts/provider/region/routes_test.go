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
	"net/http"
	"net/http/httptest"

	. "github.com/onsi/ginkgo/v2" //nolint:revive
	. "github.com/onsi/gomega"    //nolint:revive

	"github.com/unikorn-cloud/identity/test/api"
)

// These specs need no cluster. They cover the route predicates and the request filter, which the
// pacts alone cannot pin: a request that is not routed to production authentication falls through
// to the mock ACL, which allows it.
var _ = Describe("Contract verifier routing", func() {
	endpoints := api.NewEndpoints()
	organization := endpoints.GetOrganization(defaultEnvirOrganizationID)

	Context("When matching a request to a route", func() {
		DescribeTable("isGetOrganization",
			func(method, path string, expected bool) {
				Expect(isGetOrganization(httptest.NewRequest(method, path, nil))).To(Equal(expected))
			},
			Entry("matches a read of one organization", http.MethodGet, organization, true),
			Entry("rejects DELETE on the same path", http.MethodDelete, organization, false),
			Entry("rejects the organization list", http.MethodGet, endpoints.ListOrganizations(), false),
			Entry("rejects an empty organization ID", http.MethodGet, endpoints.ListOrganizations()+"/", false),
			Entry("rejects a path nested under an organization", http.MethodGet, endpoints.ListProjects(defaultEnvirOrganizationID), false),
			Entry("rejects the path *", http.MethodGet, "*", false),
		)

		DescribeTable("isAuthenticatedRoute for a GET",
			func(path string, expected bool) {
				Expect(isAuthenticatedRoute(httptest.NewRequest(http.MethodGet, path, nil))).To(Equal(expected))
			},
			Entry("matches the global ACL", endpoints.GetGlobalACL(), true),
			Entry("matches the organization list", endpoints.ListOrganizations(), true),
			Entry("matches a read of one organization", organization, true),
			Entry("rejects userinfo", endpoints.GetUserinfo(), false),
			Entry("rejects an organization's ACL", endpoints.GetOrganizationACL(defaultEnvirOrganizationID), false),
		)
	})

	Context("When the request filter handles an authenticated route", func() {
		var forwarded *http.Request

		serve := func(authorization string) *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodGet, organization, nil)
			if authorization != "" {
				r.Header.Set("Authorization", authorization)
			}

			forwarded = nil
			recorder := httptest.NewRecorder()

			envirRequestFilter(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				forwarded = r
			})).ServeHTTP(recorder, r)

			return recorder
		}

		Describe("Given a state issued a bearer", func() {
			BeforeEach(func() {
				envirBearer.set("issued-token")
				DeferCleanup(envirBearer.set, "")
			})

			It("replaces the pact's example bearer with the issued token", func() {
				serve(envirExampleBearer)

				Expect(forwarded).NotTo(BeNil())
				Expect(forwarded.Header.Get("Authorization")).To(Equal("Bearer issued-token"))
			})

			It("forwards a request that has no Authorization header without one", func() {
				serve("")

				Expect(forwarded).NotTo(BeNil())
				Expect(forwarded.Header).NotTo(HaveKey("Authorization"))
			})
		})

		Describe("Given no state issued a bearer", func() {
			BeforeEach(func() {
				envirBearer.set("")
			})

			It("fails a request that carries the example bearer", func() {
				recorder := serve(envirExampleBearer)

				Expect(forwarded).To(BeNil())
				Expect(recorder.Code).To(Equal(http.StatusInternalServerError))
			})
		})
	})
})
