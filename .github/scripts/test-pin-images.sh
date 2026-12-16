#!/usr/bin/env bash
# Offline tests: every gh invocation is intercepted. No image or log is written.
set -euo pipefail
readonly ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
mkdir -p "${work}/.github/scripts" "${work}/bin"
cp "${ROOT}/.github/scripts/pin-images.sh" "${work}/.github/scripts/"
cp "${ROOT}/tinfoil-config.json" "${work}/tinfoil-config.json"
export PIN_TEST_DIR="${work}"
export PATH="${work}/bin:${PATH}"
readonly TAG="sha-$(printf 'a%.0s' {1..40})"
printf 'sha256:%064d\n' 1 > "${work}/digest"
cat > "${work}/proof.json" <<'JSON'
[{"verificationResult":{"signature":{"certificate":{
  "sourceRepositoryURI":"https://github.com/tinfoilsh/verifiable-reviewer",
  "sourceRepositoryIdentifier":"123456",
  "sourceRepositoryRef":"refs/heads/main",
  "sourceRepositoryDigest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "buildSignerURI":"https://github.com/tinfoilsh/verifiable-reviewer/.github/workflows/build-image.yml@refs/heads/main"
}}}}]
JSON
cp "${work}/proof.json" "${work}/valid-proof.json"
cat > "${work}/bin/gh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "${PIN_TEST_DIR}/calls"
case "$1 $2" in
  'api --paginate') cat "${PIN_TEST_DIR}/digest" ;;
  'attestation verify')
    [[ ! -e "${PIN_TEST_DIR}/fail-verify" ]] || exit 1
    cat "${PIN_TEST_DIR}/proof.json"
    ;;
  *) echo "unexpected gh call" >&2; exit 1 ;;
esac
SH
chmod +x "${work}/bin/gh" "${work}/.github/scripts/pin-images.sh"
readonly SCRIPT="${work}/.github/scripts/pin-images.sh"

"${SCRIPT}" "${TAG}" > /dev/null
jq -e '
  .containers[0].image == "ghcr.io/tinfoilsh/verifiable-reviewer@sha256:0000000000000000000000000000000000000000000000000000000000000001" and
  .containers[0].provenance.github == {
    repository:"tinfoilsh/verifiable-reviewer", repository_id:"123456",
    workflow:"build-image.yml", ref:"refs/heads/main",
    commit:"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  } and .containers[0].keys == ["receipts"] and .cpus == 2
' "${work}/tinfoil-config.json" > /dev/null
# The identity comes from the verified certificate; require the hosted runner.
grep -q -- '--deny-self-hosted-runners --format json' "${work}/calls"
grep -q -- '/orgs/tinfoilsh/packages/container/verifiable-reviewer/versions' "${work}/calls"
cp "${work}/tinfoil-config.json" "${work}/before.json"

expect_failure() {
  if "${SCRIPT}" "$@" > /dev/null 2>&1; then
    echo "unexpected successful pin: $*" >&2
    exit 1
  fi
  cmp "${work}/before.json" "${work}/tinfoil-config.json"
}
expect_failure
expect_failure 'bad"tag'
expect_failure "sha-$(printf 'b%.0s' {1..40})"
printf 'not-a-digest\n' > "${work}/digest"
expect_failure "${TAG}"
printf 'sha256:%064d\n' 0 > "${work}/digest"
expect_failure "${TAG}"
printf 'sha256:%064d\n' 1 > "${work}/digest"
touch "${work}/fail-verify"
expect_failure "${TAG}"
rm "${work}/fail-verify"
jq '.[0].verificationResult.signature.certificate.sourceRepositoryURI="https://github.com/other/repo"' \
  "${work}/valid-proof.json" > "${work}/proof.json"
expect_failure "${TAG}"
jq '.[0].verificationResult.signature.certificate.buildSignerURI="https://github.com/tinfoilsh/verifiable-reviewer/.github/workflows/wrong.yml@refs/heads/main"' \
  "${work}/valid-proof.json" > "${work}/proof.json"
expect_failure "${TAG}"
jq '. + [.[0] | .verificationResult.signature.certificate.sourceRepositoryDigest="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]' \
  "${work}/valid-proof.json" > "${work}/proof.json"
expect_failure "${TAG}"
echo "pin-images: verified pin and failure/atomicity checks passed"
