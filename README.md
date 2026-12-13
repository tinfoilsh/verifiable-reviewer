# verifiable-reviewer

A Tinfoil enclave service that fetches a GitHub diff, sends it to OpenAI for a
review, and signs the result. It returns the signed review and supporting proof
so the review can be checked later, even after the enclave has stopped.

OpenAIs endpoint is assumed trusted.

See [Development commands](docs/DEVELOPMENT.md) for development commands.

## API

`POST /review`, with `Authorization: Bearer <REVIEWER_API_KEY>`:

```json
{
  "repo": "tinfoilsh/cvmimage",
  "prev_tag": "v0.15.7",
  "current_tag": "v0.15.8"
}
```

The endpoint/model are constants in `config.go`, built into the image.
Required secrets: `OPENAI_API_KEY`, `REVIEWER_API_KEY`. `provider`, if supplied,
must be `openai`.

The response is the signed review and its supporting evidence.

Set `MOCK_TRANSPARENCY_LOG_URL` to a full HTTP(S) capture URL to inspect uploads.
It receives the same request as Rekor, overrides `REKOR_URL`, and accepts any 2xx
response. For Rekor, set `REKOR_URL` to its HTTPS origin instead. With neither
log URL set, no log upload is made.

Set `MOCK_REGISTRY_URL` to a full HTTP(S) URL to POST the complete receipt bundle,
including its attestation, config, input and output. Any 2xx response is accepted.
Log uploads contain only the signed review and public key; registry uploads
contain the full bundle. Both configured uploads are attempted independently.
Destinations must be permitted by the config's network rules.

An upload failure returns HTTP
502 **with the signed bundle**, marked `X-Receipt-Publication: failed`. Other
failures return an error and no signed review. `/healthz` is a liveness check.

## Check a saved receipt

The checking code lives in [verify/](verify/).

```sh
go run ./cmd/verify-review --bundle receipt.json --config trusted-config.json \
  --runtime trusted-runtime-manifest.json --platform trusted-platform-policy.json
```

Supply the exact config you chose to trust, not a config copied blindly out of
the receipt. The runtime file and platform rules must also be chosen independently;
there is no fallback to Tinfoil approval keys. [Receipt format](docs/format.md)
describes the saved proof, time claims, and optional public-log checks.

## Reporting Vulnerabilities

Please report security vulnerabilities by either:

- Emailing [security@tinfoil.sh](mailto:security@tinfoil.sh)
- Opening an issue on GitHub on this repository

We aim to respond to (legitimate) security reports within 24 hours.
