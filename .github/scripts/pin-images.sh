#!/usr/bin/env bash
# Adapted from tinfoilsh/inference/.github/scripts/pin-images.sh.
# Pin the normal checked-in config to an already-built image and its verified
# GitHub build identity. This does not build, release, deploy or publish a config.
# usage: .github/scripts/pin-images.sh <image-tag>
set -euo pipefail

readonly OWNER="tinfoilsh"
readonly REPOSITORY="verifiable-reviewer"
readonly IMAGE="ghcr.io/${OWNER}/${REPOSITORY}"
readonly WORKFLOW="build-image.yml"
readonly ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly CONFIG="${ROOT}/tinfoil-config.json"

if [[ $# != 1 || ! "$1" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]]; then
  echo "usage: .github/scripts/pin-images.sh <image-tag>" >&2
  exit 1
fi
readonly TAG="$1"

# Like inference, resolve the published image tag through GHCR's package API.
# Resolve and verify everything before touching the config.
digest="$(
  gh api --paginate "/orgs/${OWNER}/packages/container/${REPOSITORY}/versions" \
    --jq ".[] | select(.metadata.container.tags | index(\"${TAG}\")) | .name"
)"
if [[ ! "${digest}" =~ ^sha256:[0-9a-f]{64}$ || "${digest}" == "sha256:$(printf '%064d' 0)" ]]; then
  echo "expected one image tagged ${TAG}, found: ${digest:-none}" >&2
  exit 1
fi

# Unlike inference's tag-only releases, this repo also builds branch images.
# Read the source ref from the VERIFIED certificate, not from the image tag.
build="$(
  gh attestation verify "oci://${IMAGE}@${digest}" --repo "${OWNER}/${REPOSITORY}" \
    --deny-self-hosted-runners --format json |
  jq -e --arg repo "${OWNER}/${REPOSITORY}" --arg workflow "${WORKFLOW}" '
    if type != "array" or length == 0 then error("no verified build proof") else . end |
    map(.verificationResult.signature.certificate |
      if .sourceRepositoryURI != ("https://github.com/" + $repo)
        or (.sourceRepositoryIdentifier | type != "string")
        or (.sourceRepositoryIdentifier | test("^[1-9][0-9]*$") | not)
        or (.sourceRepositoryRef | type != "string")
        or (.sourceRepositoryRef | test("^refs/(heads|tags)/[^[:space:]]+$") | not)
        or (.sourceRepositoryDigest | type != "string")
        or (.sourceRepositoryDigest | test("^[0-9a-f]{40}$") | not)
        or .buildSignerURI != ("https://github.com/" + $repo + "/.github/workflows/" + $workflow + "@" + .sourceRepositoryRef)
      then error("unexpected build identity")
      else {
        repository: $repo,
        repository_id: .sourceRepositoryIdentifier,
        workflow: $workflow,
        ref: .sourceRepositoryRef,
        commit: .sourceRepositoryDigest
      } end) |
    unique |
    if length == 1 then .[0] else error("conflicting build identities") end'
)"
if [[ "${TAG}" =~ ^sha-([0-9a-f]{40})$ ]] && [[ "$(jq -r .commit <<<"${build}")" != "${BASH_REMATCH[1]}" ]]; then
  echo "image build commit does not match its sha tag" >&2
  exit 1
fi

tmp="$(mktemp "${CONFIG}.XXXXXX")"
trap 'rm -f "${tmp}"' EXIT
jq --indent 2 --arg image "${IMAGE}" --arg digest "${digest}" --argjson build "${build}" '
  if (.containers | length) != 1 or .containers[0].name != "verifiable-reviewer"
    or (.containers[0].image | startswith($image + "@sha256:") | not)
  then error("unexpected reviewer container config")
  else .containers[0].image = ($image + "@" + $digest)
    | .containers[0].provenance = {github: $build}
  end' "${CONFIG}" > "${tmp}"
chmod 0644 "${tmp}"
mv "${tmp}" "${CONFIG}"
echo "Pinned tinfoil-config.json to ${TAG} (${digest}); review and commit the diff."
