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
package identity_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// probeRecipe prints the GOTOOLCHAIN value that a recipe of the Makefile sees.
const probeRecipe = "print-gotoolchain:\n\t@printf '%s\\n' \"$$GOTOOLCHAIN\"\n"

func TestMakefile(t *testing.T) {
	t.Parallel()

	RegisterFailHandler(Fail)
	RunSpecs(t, "Makefile Suite")
}

// goModToolchain returns "go" plus the go directive of go.mod.
func goModToolchain() string {
	data, err := os.ReadFile("go.mod")
	Expect(err).NotTo(HaveOccurred())

	for line := range strings.Lines(string(data)) {
		if fields := strings.Fields(line); len(fields) == 2 && fields[0] == "go" {
			return "go" + fields[1]
		}
	}

	Fail("go.mod has no go directive")

	return ""
}

// recipeGoToolchain runs the probe recipe with the Makefile and returns the
// GOTOOLCHAIN value that the recipe sees. The environment of the command is
// the test environment without GOTOOLCHAIN and without the make variables
// that a parent make passes down, plus env.
func recipeGoToolchain(ctx context.Context, env ...string) string {
	// make reads the Makefile in a child process, which the go test cache does
	// not see. Read it here too, so that a change to the Makefile runs the test
	// again and does not replay a cached result.
	_, err := os.ReadFile("Makefile")
	Expect(err).NotTo(HaveOccurred())

	probe := filepath.Join(GinkgoT().TempDir(), "probe.mk")
	Expect(os.WriteFile(probe, []byte(probeRecipe), 0o600)).To(Succeed())

	cmdEnv := slices.Clone(env)

	for _, kv := range os.Environ() {
		switch strings.SplitN(kv, "=", 2)[0] {
		case "GOTOOLCHAIN", "MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES":
		default:
			cmdEnv = append(cmdEnv, kv)
		}
	}

	cmd := exec.CommandContext(ctx, "make", "--no-print-directory", "-s", "-f", "Makefile", "-f", probe, "print-gotoolchain")
	cmd.Env = cmdEnv

	out, err := cmd.Output()
	Expect(err).NotTo(HaveOccurred())

	return strings.TrimSpace(string(out))
}

var _ = Describe("Makefile Go toolchain", func() {
	Context("When a recipe runs a Go command", func() {
		Describe("Given no caller GOTOOLCHAIN", func() {
			It("exports go plus the go directive of go.mod", func(ctx SpecContext) {
				Expect(recipeGoToolchain(ctx)).To(Equal(goModToolchain()))
			})
		})

		Describe("Given GOTOOLCHAIN=local in the environment", func() {
			It("keeps the caller value", func(ctx SpecContext) {
				Expect(recipeGoToolchain(ctx, "GOTOOLCHAIN=local")).To(Equal("local"))
			})
		})
	})
})
