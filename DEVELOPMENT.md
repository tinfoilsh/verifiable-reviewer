# Development

Use Go 1.27.4 or newer and Python 3. Tests make no public log writes or OpenAI calls.

```sh
go test ./...
go test -race ./...
go vet ./...
python3 -m unittest discover -s scripts -p 'test_*.py' -v
```

Build the service and checker locally without publishing anything.

```sh
go build -o /tmp/verifiable-reviewer .
go build -o /tmp/verify-review ./cmd/verify-review
```

## Private launch config

Build and push an attested branch image only when explicitly wanted; this creates
no Git tag, GitHub release, or registry config. The dispatch workflow must first
be available on the default branch. Do not run this merely to test the PR.

```sh
gh workflow run build-image.yml --ref YOUR_BRANCH -f publish_image=true
gh run list --workflow build-image.yml
gh run view RUN_ID --log
```

Copy that build's image digest. The generator checks GitHub's signed build proof,
pins its source identity, validates the config, and writes canonical JSON.

```sh
export IMAGE_DIGEST='sha256:REPLACE_WITH_BUILT_IMAGE_DIGEST'
python3 scripts/generate-config.py --image-digest "$IMAGE_DIGEST" > private-config.json
```

To enable public review statements, opt in before launch; the generator also
adds the log host to the egress rules. The full bundle is not uploaded to the log.

```sh
python3 scripts/generate-config.py --image-digest "$IMAGE_DIGEST" \
  --rekor-url https://rekor.sigstore.dev > private-config.json
```

For a local-only image without GitHub build proof, explicitly opt out; this does
not prove a source-code-to-image link and must not be presented as doing so.

```sh
python3 scripts/generate-config.py --image-digest "$IMAGE_DIGEST" --allow-unattested-image > private-config.json
```

Create a private secrets file from exported values; neither file is committed.

```sh
umask 077
python3 - <<'PY'
import json, os
from pathlib import Path
Path('external-config.json').write_text(json.dumps({'secrets': {
    name: os.environ[name] for name in ('OPENAI_API_KEY', 'REVIEWER_API_KEY')
}}))
PY
```

On an authorized test host with current tinfoild/tinctl, launch the released
runtime with the private config, real hardware protection, and no debug access.

```sh
tinctl dev-launch --published-cvm --config private-config.json \
  --external-config external-config.json --debug=false \
  --name reviewer-receipts --watch
```

Save the response on the caller's machine; `--fail-with-body` keeps the signed
bundle even if optional log publication fails with HTTP 502.

```sh
export REVIEWER_URL='https://REPLACE_WITH_DEPLOYMENT_HOST'
curl --fail-with-body -sS "$REVIEWER_URL/review" \
  -H "Authorization: Bearer $REVIEWER_API_KEY" \
  -H 'Content-Type: application/json' \
  --data '{"repo":"tinfoilsh/cvmimage","prev_tag":"v0.15.7","current_tag":"v0.15.8"}' \
  -o receipt.json
```

## Offline audit

Fetch candidate runtime/platform files from GitHub, then review their source and
build proofs before choosing them as audit inputs. Do not extract trust from the receipt.

```sh
mkdir -p audit-inputs
gh release download v0.15.8 --repo tinfoilsh/cvmimage \
  --pattern tinfoil-inference-v0.15.8-manifest.json --dir audit-inputs
gh release download platform-v0.1.20 --repo tinfoilsh/cvmimage \
  --pattern platform-endorsements.json --dir audit-inputs
gh attestation verify audit-inputs/tinfoil-inference-v0.15.8-manifest.json --repo tinfoilsh/cvmimage
gh attestation verify audit-inputs/platform-endorsements.json --repo tinfoilsh/cvmimage
```

Check against the exact config saved before launch and independently chosen
runtime/platform files. The checker has no fallback to Tinfoil approval keys.

```sh
go run ./cmd/verify-review --bundle receipt.json --config private-config.json \
  --runtime audit-inputs/tinfoil-inference-v0.15.8-manifest.json \
  --platform audit-inputs/platform-endorsements.json
```

Add a separately obtained log key to require the saved Rekor proof.

```sh
go run ./cmd/verify-review --bundle receipt.json --config private-config.json \
  --runtime audit-inputs/tinfoil-inference-v0.15.8-manifest.json \
  --platform audit-inputs/platform-endorsements.json --rekor-key trusted-rekor-public-key.pem
```

Stop and remove only the test deployment after keeping the bundle and trusted config.

```sh
tinctl ls
tinctl rm DEPLOYMENT_ID
```
