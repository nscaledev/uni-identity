# hack/ci — Composable CI Scripts

This directory contains the integration test infrastructure for identity. The scripts follow
the **composable install model**: each service defines its own `hack/ci/install` unit, and
higher-level services call it directly to deploy dependencies. Fix once, fix everywhere.

## Scripts

| Script | Called by | Purpose |
|--------|-----------|---------|
| `setup-infra` | CI workflow, `make integration-infra` | Installs cluster-level prerequisites (cert-manager, ingress-nginx, unikorn-core). Idempotent. |
| `install` | CI workflow, `make integration-install`, downstream services | Deploys identity into a running cluster with a given namespace and release name. Outputs a `.env` fragment to stdout. |
| `fixtures/main.go` | CI workflow, `make integration-fixtures` | Creates test resources via the identity API using mTLS. Outputs a `.env` fragment to stdout. |
| `loadfixtures/` | Load Test workflow | Builds the load test's data (through the identity API, or straight into Kubernetes for the medium and web datasets) and Auth0-shaped tokens. See [`../../test/load/README.md`](../../test/load/README.md). |
| `internal/fixturelib/` | `fixtures`, `loadfixtures` | Identity API helpers shared by the fixture programs. |
| `sweep/` | API Tests workflow (`run-api-suite.yaml`) | Deletes the test objects earlier runs left in a deployed environment's test organization, and undoes an organization rename. Reads the suite's configuration; standing `identity-api-tests-*` fixtures never match. |

## Output contracts

### `install` stdout

```
IDENTITY_BASE_URL=https://identity-<suffix>.<ingress-ip>.nip.io
IDENTITY_NAMESPACE=unikorn-identity-<suffix>
IDENTITY_RELEASE=identity-<suffix>
IDENTITY_CA_CERT=/path/to/hack/ci/ca-bundle.pem
ACL_CACHE_TIMEOUT=5s
```

Redirect to a file (`> test/.env.install`) and source it before running fixtures.
`ACL_CACHE_TIMEOUT` is read from the deployed server's `--acl-cache-timeout` flag
(set in `test-values.yaml`) and is omitted if the flag isn't set; `make
integration-fixtures` copies it into `test/.env`.

### `fixtures` stdout

```
IDENTITY_BASE_URL=https://identity-<suffix>.<ingress-ip>.nip.io
IDENTITY_CA_CERT=/absolute/path/to/hack/ci/ca-bundle.pem
TEST_ORG_ID=<uuid>
TEST_PROJECT_ID=<uuid>
TEST_ADMIN_GROUP_ID=<uuid>
TEST_USER_GROUP_ID=<uuid>
TEST_ADMIN_SA_ID=<uuid>
TEST_USER_SA_ID=<uuid>
ADMIN_AUTH_TOKEN=<jwt>   # administrator role — full org-level identity CRUD
USER_AUTH_TOKEN=<jwt>    # user role — project-scoped access
TEST_SUBJECT_SUFFIX=<8 random chars>  # ends every user subject the suite creates
```

Redirect to `test/.env`. The Ginkgo e2e suite reads this file via `viper`.

## Files

| File | Purpose |
|------|---------|
| `kind-config.yaml` | KinD cluster config (ingress-ready node label) |
| `test-values.yaml` | Helm value overrides for CI: pre-configures the `ci-fixtures` system account, and the `ci-sso-service` system account with its role for the SSO integration specs. The join spec also calls the join on the authority of the `ci-sso-service` account, with no impersonation |
| `test-values-runtime-schema-validation-off.yaml` | Extra Helm values for the second CI integration run. Turns response-body validation off, as in production |
| `load-kind-config.yaml`, `load-audit-policy.yaml` | Load Test only: `kind-config.yaml` plus the kube-apiserver audit log, limited to identity's server ServiceAccount |
| `load-values.yaml` | Load Test only: trusts the load test's stand-in identity provider, keeps the default ACL cache timeout and lowers the server's CPU request so a rolling restart fits |
| `ca-bundle.pem` | CA cert extracted by `setup-infra` — **gitignored**, regenerated per cluster |

## Running locally

**Prerequisites:** `kind`, `kubectl`, `helm`, `jq`, `yq`, `openssl`, Go, Docker.  
On macOS also install [Colima](https://github.com/abiosoft/colima) and start it with enough resources:

```sh
colima start --cpu 6 --memory 8 --disk 60
```

**One-time DNS fix (macOS only)** — your router won't forward nip.io queries:

```sh
sudo mkdir -p /etc/resolver && echo "nameserver 8.8.8.8" | sudo tee /etc/resolver/nip.io
```

**Cluster setup (first time):**

```sh
make kind-cluster       # creates the KinD cluster
```

```sh
make integration-infra  # bootstraps cloud-provider-kind if needed, then installs
                        # cert-manager, ingress-nginx, unikorn-core — idempotent
```

**Run the tests:**

```sh
make integration-test
```

To run in production mode, with response-body validation off:

```sh
make integration-test INTEGRATION_EXTRA_VALUES=hack/ci/test-values-runtime-schema-validation-off.yaml
```

## Composability example

A downstream service (e.g. compute) that depends on identity calls this script directly:

```sh
# In compute's CI:
../identity/hack/ci/setup-infra          # idempotent — safe to call multiple times
../identity/hack/ci/install \
  --namespace "unikorn-identity-${RAND}" \
  --release-name "identity-${RAND}" \
  --values ../identity/hack/ci/test-values.yaml \
  > identity.env
. identity.env
# ... install region, then compute, then run compute's own fixtures and tests
```

Identity's install logic is defined once here. Downstream services never duplicate it.
