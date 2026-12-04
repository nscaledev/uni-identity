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
	"encoding/json"
	"net/http"
	"net/url"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	coreopenapi "github.com/unikorn-cloud/core/pkg/openapi"
	identityopenapi "github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/test/api"
)

func getWithoutAuth(path string, into any) {
	GinkgoHelper()

	resp, body, err := newBearerClient(config, "").DoRequest(ctx, http.MethodGet, path, nil, http.StatusOK)
	Expect(err).NotTo(HaveOccurred(), "GET %s without a token should succeed", path)
	Expect(resp).NotTo(BeNil())
	Expect(json.Unmarshal(body, into)).To(Succeed())
}

var _ = Describe("OIDC Discovery", func() {
	Context("When a client discovers the identity service without a token", func() {
		Describe("Given the OpenID configuration document", func() {
			It("should name endpoints under the issuer and serve the advertised JWKS", func() {
				var discovery identityopenapi.OpenidConfiguration

				endpoints := api.NewEndpoints()
				getWithoutAuth(endpoints.GetOpenIDConfiguration(), &discovery)

				Expect(discovery.Issuer).NotTo(BeEmpty())
				Expect(discovery.TokenEndpoint).To(Equal(discovery.Issuer + endpoints.Token()))
				Expect(discovery.UserinfoEndpoint).To(Equal(discovery.Issuer + endpoints.GetUserinfo()))
				Expect(discovery.JwksUri).To(Equal(discovery.Issuer + endpoints.GetJWKS()))
				Expect(discovery.GrantTypesSupported).To(ContainElements(
					identityopenapi.UrnIetfParamsOauthGrantTypeTokenExchange,
					identityopenapi.ClientCredentials,
				))

				// The issuer host can differ from the test base URL, so fetch the advertised path here.
				jwksURI, err := url.Parse(discovery.JwksUri)
				Expect(err).NotTo(HaveOccurred())

				var jwks identityopenapi.JwksResponse

				getWithoutAuth(jwksURI.Path, &jwks)
				Expect(jwks.Keys).NotTo(BeNil(), "the advertised JWKS must publish its keys")
				Expect(*jwks.Keys).NotTo(BeEmpty(), "the advertised JWKS must publish a signing key")
			})
		})

		Describe("Given the protected resource document", func() {
			It("should name an authorization server and header bearer tokens", func() {
				var resource coreopenapi.OpenidProtectedResource

				getWithoutAuth(api.NewEndpoints().GetOpenIDProtectedResource(), &resource)

				Expect(resource.Resource).NotTo(BeEmpty())
				Expect(resource.AuthorizationServers).NotTo(BeEmpty())
				Expect(resource.BearerMethodsSupported).To(ContainElement(coreopenapi.Header))
			})
		})
	})
})
