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

//nolint:revive // dot imports are the standard Ginkgo DSL
package sso

import (
	"errors"
	"fmt"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var errStoreDown = errors.New("store down")

func TestSSOInternal(t *testing.T) {
	t.Parallel()

	RegisterFailHandler(Fail)
	RunSpecs(t, "SSO Internal Suite")
}

var _ = Describe("The default-group refusal", func() {
	Context("When the default-group rule refuses the group", func() {
		Describe("Given a cause of the rule", func() {
			DescribeTable("reports a refusal",
				func(err error) {
					Expect(refusedDefaultGroup(err)).To(BeTrue())
				},
				Entry("for a record with no default group", ErrNoDefaultGroup),
				Entry("for a group that is not in the organization", fmt.Errorf("%w: x", ErrGroupNotFound)),
				Entry("for a role that does not resolve", fmt.Errorf("%w: x", ErrRoleUnresolved)),
				Entry("for a role that grants more than read", fmt.Errorf("%w: x", ErrRoleNotReadOnly)),
			)
		})
	})

	Context("When a read fails", func() {
		Describe("Given an error of the store", func() {
			It("reports no refusal", func() {
				Expect(refusedDefaultGroup(errStoreDown)).To(BeFalse())
			})
		})
	})
})
