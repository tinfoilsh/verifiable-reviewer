# verifiable-reviewer

This service runs in a Tinfoil enclave. It gets a GitHub diff, asks OpenAI to
review it, signs the result, and has the enclave attest it. You can check the
saved result after the enclave has stopped. We trust OpenAI to serve the model and
return its reply.

[Development commands](docs/DEVELOPMENT.md)

## Ask for a review

Send `POST /review` with `Authorization: Bearer <REVIEWER_API_KEY>`:

```json
{
  "repo": "tinfoilsh/cvmimage",
  "prev_tag": "v0.15.7",
  "current_tag": "v0.15.8"
}
```

The service needs `OPENAI_API_KEY` and `REVIEWER_API_KEY`. The OpenAI address and
model are fixed in the code.

The service checks that the registry is reachable, starts the review inside the
enclave, then returns **202 Accepted**:

```json
{"id": "<review ID>"}
```

The client can close the connection. The work stays in enclave memory until it
ends. The registry receives nothing about the review while it runs.

If the registry is down, or the enclave is busy, the call returns HTTP 503
without starting a review. Each accepted call starts a new review. A stopped
enclave loses unfinished work; there is no outside queue or resume step.
`GET /healthz` only checks that the reviewer service is up.

## Where uploads go

`MOCK_REGISTRY_URL` is the full URL for the final record, such as
`http://127.0.0.1:9010/reviews`. It is required and must be reachable when a
review is accepted.

## Find a finished review

The local registry service is in [registry/](registry/). It saves final records
on disk, without a queue or progress updates. It listens on loopback by default
and has no access control. Do not expose this draft as a public service.

- `POST /reviews`: save one final record. Existing records cannot be changed.
- `GET /reviews/<id>`: read a final record.
- `GET /reviews?repo=owner/repo&current_tag=v2`: find records without keeping an ID.
- Add `status=done` or `status=failed` to filter the list.
- `GET /reviews/<id>/bundle`: download the statement, its proof and the saved bytes.

The enclave does the review, signs it, gets its attestation document, then
makes **one final POST** to the registry. If a step fails, that POST holds a failure record
instead. If the registry POST itself fails, the enclave logs the error; it does
not read or resume from the store.

There is no registry record while the review runs. A missing ID can also mean
that the enclave stopped or could not upload. The record's status is plain
metadata that nothing attests. Use the check below before trusting a review.

## What the enclave signs and attests

The enclave writes one small statement:

```json
{
  "timestamp": "<enclave clock when the statement was written>",
  "repo": "<owner/repo>",
  "prev_tag": "<old tag or commit>",
  "current_tag": "<new tag or commit>",
  "github_sha256": "<hash of the fetched diff, the truncation flag and the left-out files>",
  "malicious": "no",
  "reasoning": "<the model's short explanation, unchanged>"
}
```

`malicious` can be `yes`, `no`, or `unclear`. The reasoning must be 1–4,096
bytes. We keep it unchanged or fail the review; we do not cut it.

The enclave hashes the statement's exact bytes and signs the hash with its
`receipts` key. cvmimage makes that key new at each boot, and only this
service's container can read it. The enclave then asks cvmimage for an
attestation document that binds the same hash. Every
attestation document names the public half of the key.

Anyone can ask for such a document, so the signature is what shows that this
service wrote the statement. The key alone is not enough either: each statement
needs its own document, and only the running enclave gives those out.

## What we save in the registry

```json
{
  "id": "<review ID>",
  "review": {
    "repo": "<owner/repo>",
    "prev_tag": "<old tag or commit>",
    "current_tag": "<new tag or commit>"
  },
  "status": "done",
  "started_at": "<enclave clock at the start>",
  "finished_at": "<enclave clock at the end>",
  "bundle": {
    "statement": "<the exact statement bytes>",
    "signature": "<the receipts key's signature over the statement's hash>",
    "attestation": "<the full attestation document that binds the statement>",
    "github": "<the fetched diff, the truncation flag and the left-out files, packed together>",
    "trace": {
      "request": "<the OpenAI request body>",
      "response": "<the full OpenAI reply>"
    }
  }
}
```

A failure has `status: "failed"`, plus `stage` and `error`, and no `bundle`.
`GET /reviews/<id>/bundle` returns just the bundle, ready for the checker.

The four top `bundle` fields and the two inside `trace` hold exact bytes
packed as text. Request headers,
which carry the API keys, are not saved.

`github`, once unpacked, holds:

```json
{
  "diff": "<all fetched file diffs together, packed as text>",
  "truncated": true,
  "omitted_files": ["<a file left out of the model's input>"]
}
```

This keeps the full fetched diff, even if only part went to the model.
`truncated` says whether the service left files out of the model's input, and
`omitted_files` names them. The same diff always leaves out the same files.

`trace` is a record of the model call. Nothing binds it: whoever stores the
bundle could change it. The verdict and reasoning the
enclave took from the reply are in the statement.

## How we check the saved data

The registry is a store, not a source of trust. It can return bad or old data.

1. Hash the statement bytes. The attestation document must bind that hash.
2. Check the attestation document with the config and CPU rules you chose. Use
   the runtime file whose hash is in the config. The check runs at the
   statement's `timestamp`.
3. Take the `receipts` key the checked document names. It must have signed the
   statement's hash.
4. Hash the `github` bytes. The statement must name that hash.
5. Pack the saved diff again. It must leave out the same files `github` names.
6. Check the statement's repo and tags. They must be the ones you wanted.

```sh
go run ./cmd/verify-review --bundle bundle.json --config trusted-config.json \
  --runtime trusted-runtime-manifest.json --platform trusted-platform-policy.json
```

Choose the config and CPU rules yourself. Do not trust them because the
registry sent them. The runtime file must match the hash in your chosen config.
The checker does not fall back to Tinfoil approval keys.

See the [full format and time rules](docs/format.md) and [checking code](verify/).

## Reporting Vulnerabilities

Please report security vulnerabilities by either:

- Emailing [security@tinfoil.sh](mailto:security@tinfoil.sh)
- Opening an issue on GitHub on this repository

We aim to respond to (legitimate) security reports within 24 hours.
