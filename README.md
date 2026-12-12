# verifiable-reviewer

A Tinfoil enclave service that fetches a GitHub diff, sends it to OpenAI for a
review, and signs the result. It returns the signed review and supporting proof
so the review can be checked later, even after the enclave has stopped.

OpenAI is a trusted party: the receipt proves the reviewer's call and returned
answer, not OpenAI's internals or whether its judgment is correct.

See [DEVELOPMENT.md](DEVELOPMENT.md) for development commands.

## API

`POST /review`, with `Authorization: Bearer <REVIEWER_API_KEY>`:

```json
{"repo":"tinfoilsh/cvmimage","prev_tag":"v0.15.7","current_tag":"v0.15.8"}
```

The endpoint/model are pinned in `reviewer-config.json` inside the built image.
Required secrets: `OPENAI_API_KEY`, `REVIEWER_API_KEY`. `provider`, if supplied,
must be `openai`.

The response is the full receipt bundle: **save it**, including its exact input,
request, reply, config, and v3 evidence. It contains no authorization headers.
Treat it as private: it includes the reviewed diff and model conversation.

Public logging is off by default. Setting `REKOR_URL` enables legacy Rekor
`intoto/v0.0.1` publication; the destination must also be allowed in the config.
Only the signed statement goes to the log, including review text and metadata;
the full evidence must be kept separately. A publication failure returns HTTP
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
there is no fallback to Tinfoil approval keys. [The receipt contract](docs/receipt-format.md)
describes the saved proof, time claims, and optional public-log checks.

## Reporting Vulnerabilities

Please report security vulnerabilities by either:

- Emailing [security@tinfoil.sh](mailto:security@tinfoil.sh)
- Opening an issue on GitHub on this repository

We aim to respond to (legitimate) security reports within 24 hours.
