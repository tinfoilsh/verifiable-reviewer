# Development

Use Go 1.27.4 or newer. Image pinning uses `gh` and `jq`, like inference.
Tests make no public log writes or OpenAI calls; the pinning test stubs every GH call.

```sh
go test ./...
go test -race ./...
go vet ./...
bash .github/scripts/test-pin-images.sh
```

Build the service and checker locally without publishing anything.

```sh
go build -o /tmp/verifiable-reviewer .
go build -o /tmp/verify-review ./cmd/verify-review
```

## Raw capture through ngrok

Start the dev server. Its first run creates a private, ignored `dev/.env`.

```sh
python3 dev/capture_server.py
```

Start ngrok in another terminal, then save the private URLs without printing them.

```sh
ngrok http http://127.0.0.1:9010
python3 dev/capture_server.py --save-tunnel
```

Use `MOCK_TRANSPARENCY_LOG_URL` and `MOCK_REGISTRY_URL` from `dev/.env` for the
test enclave. The paths are `/rekor` and `/registry`, each with an access key in
the query string. Supply these URLs as guest secrets, not literal public config
values. Keep ngrok's own login in its existing local config.

Every POST is saved byte-for-byte as `dev/data/rekor/<id>/body.bin` or
`dev/data/registry/<id>/body.bin`, with `meta.json` beside it. Captures, env files,
and logs are ignored. The server does not read work from these files or make a
real signed log proof. HEAD checks save nothing.

```sh
python3 -m unittest discover -s dev -p 'test_capture_server.py' -v
```

## Local registry and mock log

Run the local store; it only saves finished records and log captures.

```sh
go run ./registry --listen 127.0.0.1:9010 --data-dir registry/data
```

Use these URLs when the reviewer can reach that same host.

```sh
export MOCK_TRANSPARENCY_LOG_URL=http://127.0.0.1:9010/log
export MOCK_REGISTRY_URL=http://127.0.0.1:9010/reviews
curl -I "$MOCK_REGISTRY_URL"
curl -sS 'http://127.0.0.1:9010/reviews?status=done'
```

## Update the checked-in config

The image hash in `tinfoil-config.json` is zero until a real build exists.
An explicitly requested branch-image build creates no Git tag, GitHub release,
or registry config. The workflow must first be available on the default branch.
Do not run this merely to test the PR.

```sh
gh workflow run build-image.yml --ref YOUR_BRANCH -f publish_image=true
gh run list --workflow build-image.yml
gh run view RUN_ID --log
```

After building, pin the existing config using the same approach as inference.
The helper checks the image's signed build proof and edits the config in place.

```sh
.github/scripts/pin-images.sh sha-FULL_BUILD_COMMIT_SHA
git diff -- tinfoil-config.json
```

Review and commit the resulting image/build pins; this does not publish a config.

```sh
git add tinfoil-config.json
git commit -m 'chore: pin reviewer image'
```

## Private launch

Make an exact canonical copy for launch and later audit using the standard CLI.
This is formatting the existing config, not publishing it to the registry.

```sh
go run github.com/tinfoilsh/tinfoil-config/cmd/tinfoil-config@v0.3.2 \
  --json tinfoil-config.json > private-config.json
```

Replace the example URLs with reachable endpoints you own. `/log` receives the
log request; `/reviews` receives one final record, with a signed bundle if one
was made. Both URLs are required. Loopback on a guest is not the workstation.
The checked-in config currently permits outgoing access.

```sh
jq '.containers[0].env = [
      {"MOCK_TRANSPARENCY_LOG_URL":"https://capture.example/log"},
      {"MOCK_REGISTRY_URL":"https://capture.example/reviews"}
    ]' tinfoil-config.json > /tmp/reviewer-with-uploads.json
go run github.com/tinfoilsh/tinfoil-config/cmd/tinfoil-config@v0.3.2 \
  --json /tmp/reviewer-with-uploads.json > private-config.json
```

For public Rekor submission instead, replace `MOCK_TRANSPARENCY_LOG_URL` with
`REKOR_URL` set to `https://rekor.sigstore.dev`. The registry setting is independent.

Create a private secrets file from exported values; neither file is committed.

```sh
umask 077
jq -en '{secrets: {
  OPENAI_API_KEY: (env.OPENAI_API_KEY // error("export OPENAI_API_KEY")),
  REVIEWER_API_KEY: (env.REVIEWER_API_KEY // error("export REVIEWER_API_KEY"))
}}' > external-config.json
```

On an authorized test host with current tinfoild/tinctl, launch the released
runtime with the private config, real hardware protection, and no debug access.

```sh
tinctl dev-launch --published-cvm --config private-config.json \
  --external-config external-config.json --debug=false \
  --name reviewer-receipts --watch
```

The call returns 202 and a review ID. Work continues inside the enclave after
the caller closes the connection.

```sh
export REVIEWER_URL='https://REPLACE_WITH_DEPLOYMENT_HOST'
curl --fail-with-body -sS "$REVIEWER_URL/review" \
  -H "Authorization: Bearer $REVIEWER_API_KEY" \
  -H 'Content-Type: application/json' \
  --data '{"repo":"tinfoilsh/cvmimage","prev_tag":"v0.15.7","current_tag":"v0.15.8"}' \
  -o /tmp/reviewer-accepted.json
```

Find the finished record and download its bundle. No registry record exists
while the review runs.

```sh
export REGISTRY_URL='https://capture.example'
curl -sS "$REGISTRY_URL/reviews?repo=tinfoilsh/cvmimage&current_tag=v0.15.8"
REVIEW_ID=$(jq -r .id /tmp/reviewer-accepted.json)
curl --fail -sS "$REGISTRY_URL/reviews/$REVIEW_ID/bundle" -o receipt.json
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
