#!/usr/bin/env bash
# Runs merge.yaml's recording step against stubbed gh, curl and docker. Needs yq and jq.
# Usage: record_development_test.sh
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKFLOW="${HERE}/../../.github/workflows/merge.yaml"
STEP='.jobs.RecordDevelopment.steps[] | select(.name == "Record Deployment if this commit is still main'"'"'s tip")'
failed=0

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
yq -r "${STEP} | .run" "${WORKFLOW}" > "${WORK}/step.sh"
[[ -s "${WORK}/step.sh" ]] || { echo "FAIL the recording step is missing from ${WORKFLOW}"; exit 1; }

# GitHub runs only "shell: bash" with pipefail; without it a failed curl leaves an empty count.
if [[ "$(yq -r "${STEP} | .shell" "${WORKFLOW}")" == bash ]]; then echo "ok   shell-bash"; else echo "FAIL shell-bash: the step must set shell: bash"; failed=1; fi

# With no if:, the job runs only when ContractDeployment succeeded, so a failed or partial
# verification is never recorded.
if [[ "$(yq -r '.jobs.RecordDevelopment.if' "${WORKFLOW}")" == null ]]; then echo "ok   passed-only"; else echo "FAIL passed-only: RecordDevelopment must not override needs with if:"; failed=1; fi

mkdir "${WORK}/bin"
cat > "${WORK}/bin/gh" <<'EOF'
#!/usr/bin/env bash
echo "${TIP}"
EOF
cat > "${WORK}/bin/curl" <<'EOF'
#!/usr/bin/env bash
for arg in "$@"; do [[ "${arg}" == http* ]] && echo "${arg}" > "${WORK}/url"; done
[[ -z "${CURL_FAIL:-}" ]] || exit 22
echo "${MATRIX}"
EOF
cat > "${WORK}/bin/docker" <<'EOF'
#!/usr/bin/env bash
echo "$*" > "${WORK}/recorded"
EOF
chmod +x "${WORK}/bin/"*

SHA=aaa
# row PROVIDER_VERSION RESULT: one matrix row; RESULT is a JSON value or null.
row() { echo "{\"provider\":{\"version\":{\"number\":\"$1\"}},\"verificationResult\":$2}"; }

# expect NAME TIP MATRIX WANT_STATUS WANT_RECORDED [CURL_FAIL]
expect() {
  rm -f "${WORK}/recorded" "${WORK}/url"
  local status=0
  env -i PATH="${WORK}/bin:${PATH}" WORK="${WORK}" TIP="$2" MATRIX="$3" CURL_FAIL="${6:-}" SHA="${SHA}" \
    REPOSITORY=nscaledev/uni-identity PACT_BROKER_BASE_URL=https://broker.example/ \
    PACT_BROKER_USERNAME=u PACT_BROKER_PASSWORD=p \
    bash --noprofile --norc -eo pipefail "${WORK}/step.sh" > "${WORK}/out" 2>&1 || status=$?
  local recorded=no
  [[ -f "${WORK}/recorded" ]] && grep -q -- "--version=${SHA} --environment=development" "${WORK}/recorded" && recorded=yes
  local ok=1
  if [[ "$4" == fail ]]; then [[ "${status}" != 0 ]] || ok=0; else [[ "${status}" == 0 ]] || ok=0; fi
  [[ "${recorded}" == "$5" ]] || ok=0
  if [[ -f "${WORK}/url" && "$(cat "${WORK}/url")" != https://broker.example/matrix ]]; then ok=0; fi
  if (( ok )); then echo "ok   $1"; else echo "FAIL $1: status ${status}, recorded ${recorded}, url $(cat "${WORK}/url" 2>/dev/null)"; cat "${WORK}/out"; failed=1; fi
}

expect passed          "${SHA}" "{\"matrix\":[$(row "${SHA}" '{"success":true}')]}"  ok   yes
expect failed          "${SHA}" "{\"matrix\":[$(row "${SHA}" '{"success":false}')]}" ok   yes
expect not-tip         bbb      "{\"matrix\":[$(row "${SHA}" '{"success":true}')]}"  ok   no
expect no-results      "${SHA}" "{\"matrix\":[$(row "${SHA}" null)]}"                ok   no
expect empty-matrix    "${SHA}" '{"matrix":[]}'                                     ok   no
expect other-version   "${SHA}" "{\"matrix\":[$(row bbb '{"success":true}')]}"      ok   no
expect broker-unread   "${SHA}" '' fail no 1

exit "${failed}"
