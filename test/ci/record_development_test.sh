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

# check NAME YQ_EXPR WANT: the workflow value at YQ_EXPR must equal WANT.
check() {
  local got
  got="$(yq -r "$2" "${WORKFLOW}")"
  if [[ "${got}" == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: got ${got}, want $3"; failed=1; fi
}
VERIFY='.jobs.ContractDeployment.steps[] | select(.name == "Verify consumer contracts against main")'
check provider-version "${VERIFY} | .env.PROVIDER_VERSION" '${{ github.sha }}'
check provider-branch  "${VERIFY} | .env.GIT_BRANCH" main
check one-merge-at-a-time '.jobs.ContractDeployment.concurrency.queue' max
check after-verify     '.jobs.RecordDevelopment.needs' ContractDeployment
# Failed verifications are recorded too; only a cancelled run is not.
check after-failure    '.jobs.RecordDevelopment.if' '${{ !cancelled() }}'

mkdir "${WORK}/bin"
cat > "${WORK}/bin/gh" <<'EOF'
#!/usr/bin/env bash
[[ "$*" == "api repos/nscaledev/uni-identity/commits/main --jq .sha" ]] || { echo "unexpected gh $*" >&2; exit 2; }
echo "${TIP}"
EOF
cat > "${WORK}/bin/curl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$@" > "${WORK}/curl-args"
fail=""
for arg in "$@"; do [[ "${arg}" == --fail || "${arg}" =~ ^-[a-zA-Z]*f ]] && fail=1; done
# Like curl: an HTTP error exits 22 only with -f; without it the (empty) body is printed.
if [[ -n "${CURL_FAIL:-}" ]]; then [[ -n "${fail}" ]] && exit 22; exit 0; fi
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
  rm -f "${WORK}/recorded" "${WORK}/curl-args"
  local status=0
  env -i PATH="${WORK}/bin:${PATH}" WORK="${WORK}" TIP="$2" MATRIX="$3" CURL_FAIL="${6:-}" SHA="${SHA}" \
    REPOSITORY=nscaledev/uni-identity PACT_BROKER_BASE_URL=https://broker.example/ \
    PACT_BROKER_USERNAME=u PACT_BROKER_PASSWORD=p \
    bash --noprofile --norc -eo pipefail "${WORK}/step.sh" > "${WORK}/out" 2>&1 || status=$?
  local recorded=no
  [[ -f "${WORK}/recorded" ]] && grep -q -- "--pacticipant=uni-identity --version=${SHA} --environment=development" "${WORK}/recorded" && recorded=yes
  local ok=1
  if [[ "$4" == fail ]]; then [[ "${status}" != 0 ]] || ok=0; else [[ "${status}" == 0 ]] || ok=0; fi
  [[ "${recorded}" == "$5" ]] || ok=0
  # Every case reads the broker: the matrix URL without a double slash, for this commit of uni-identity.
  local want
  for want in https://broker.example/matrix "q[][pacticipant]=uni-identity" "q[][version]=${SHA}"; do
    grep -qxF -- "${want}" "${WORK}/curl-args" 2>/dev/null || ok=0
  done
  if (( ok )); then echo "ok   $1"; else echo "FAIL $1: status ${status}, recorded ${recorded}, curl $(tr '\n' ' ' < "${WORK}/curl-args" 2>/dev/null)"; cat "${WORK}/out"; failed=1; fi
}

expect passed          "${SHA}" "{\"matrix\":[$(row "${SHA}" '{"success":true}')]}"  ok   yes
expect failed          "${SHA}" "{\"matrix\":[$(row "${SHA}" '{"success":false}')]}" ok   yes
expect not-tip         bbb      "{\"matrix\":[$(row "${SHA}" '{"success":true}')]}"  ok   no
expect no-results      "${SHA}" "{\"matrix\":[$(row "${SHA}" null)]}"                ok   no
expect empty-matrix    "${SHA}" '{"matrix":[]}'                                     ok   no
expect other-version   "${SHA}" "{\"matrix\":[$(row bbb '{"success":true}')]}"      ok   no
expect empty-body      "${SHA}" ''                                                  ok   no
expect broker-unread   "${SHA}" '' fail no 1

exit "${failed}"
