# verifiable-reviewer

This service runs in a Tinfoil enclave. It gets a GitHub diff, asks OpenAI to
review it, and signs the result. You can check the saved result after the enclave
has stopped. We trust OpenAI to serve the model and return its reply.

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

The service checks that the log and registry are reachable, starts the review
inside the enclave, then returns **202 Accepted**:

```json
{"id": "<review ID>"}
```

The client can close the connection. The work stays in enclave memory until it
ends. The registry receives nothing about the review while it runs.

If either service is down, or the enclave is busy, the call returns HTTP 503
without starting a review. Each accepted call starts a new review. A stopped
enclave loses unfinished work; there is no outside queue or resume step.
`GET /healthz` only checks that the reviewer service is up.

## Where uploads go

- `REKOR_URL`: the real Rekor log's HTTPS address.
- `MOCK_TRANSPARENCY_LOG_URL`: a full URL that gets the same request instead of
  Rekor. The service uses this URL if both log URLs are set.
- `MOCK_REGISTRY_URL`: the full URL for the final record, such as
  `http://127.0.0.1:9010/reviews`.

A registry URL and one log URL are required. The mock log accepts a 2xx reply;
its URL must also answer a reachability check. Both services must be reachable
when a review is accepted.

## Find a finished review

The local registry service is in [registry/](registry/). It saves final records
on disk, without a queue or progress updates. It listens on loopback by default
and has no access control. Do not expose this draft as a public service.

- `POST /reviews`: save one final record. Existing records cannot be changed.
- `GET /reviews/<id>`: read a final record.
- `GET /reviews?repo=owner/repo&current_tag=v2`: find records without keeping an ID.
- Add `status=done` or `status=failed` to filter the list.
- `GET /reviews/<id>/bundle`: download the signed review and its evidence.

The enclave does the review, signs it, sends it to the log, then makes **one final
POST** to the registry. If a step fails, that POST holds a failure record instead.
A log failure keeps any signed bundle in that final record. If the registry POST
itself fails, the enclave logs the error; it does not read or resume from the store.

There is no registry record while the review runs. A missing ID can also mean
that the enclave stopped or could not upload. The record's status is plain
metadata, not signed proof. Use the checks below before trusting a review.

## What we send to Rekor

These examples show the current format. Words in `<...>` describe the data;
they are not real values. The code packs some bytes as text so they fit in JSON.
Only the signed review and public key go to Rekor. The registry holds the full
evidence; the caller only gets the review ID.

```json
{
  "kind": "intoto",
  "apiVersion": "0.0.1",
  "spec": {
    "content": {
      "envelope": "<the signed review, as JSON text>"
    },
    "publicKey": "<the 'receipts' public key exposed by the enclave, packed as text>"
  }
}
```

The private `receipts` key stays in the enclave. It makes the review's signature.
The public `receipts` key lets us check that signature.

### The signed review

The `envelope` text holds this object:

```json
{
  "payloadType": "application/vnd.in-toto+json",
  "payload": "<the review data, packed as text>",
  "signatures": [{ "sig": "<signature from the receipts key, packed as text>" }]
}
```

Once unpacked, `payload` names `repo@current_tag` and gives the file context's hash.
Its `predicate` holds these review fields:

```json
{
  "repo": "<owner/repo>",
  "prev_tag": "<old tag or commit>",
  "current_tag": "<new tag or commit>",
  "system_prompt_sha256": "<hash of the exact system prompt>",
  "file_context_sha256": "<hash of the full diff and omitted-file list>",
  "file_context_bytes": 1234,
  "review_text": "<the short final response, unchanged>",
  "malicious": "no",
  "provider": "openai",
  "endpoint": "https://api.openai.com",
  "model": "<the fixed model name>",
  "truncated": true,
  "started_at": "<enclave clock before the diff fetch>",
  "completed_at": "<enclave clock after the model's reply>",
  "ts": "<enclave clock after it got the attestation document>",
  "attestation_nonce": "<fresh random text sent with the proof request>",
  "signing_key_id": "receipts",
  "config_sha256": "<hash of the config>",
  "attestation_sha256": "<hash of the full enclave proof>",
  "request_sha256": "<hash of the OpenAI request body>",
  "response_sha256": "<hash of the full OpenAI reply, including its final answer>"
}
```

`malicious` can be `yes`, `no`, or `unclear`. `truncated` says whether the service
left files out of the model's input. Their names stay in the saved file context,
not in the log. The full reply stays in the registry; its hash covers all returned
reasoning and the final answer. We cannot save reasoning the API does not return.

The final response must be 1–4,096 bytes. We keep it unchanged or fail the review;
we do not cut it. Large prompts, contexts and explanations do not grow the log
record.

If the `envelope` JSON is more than 97,280 bytes, the log upload fails.
The log's proof links the signed review's hash, the review data's hash, and the
public key. Our request to Rekor is **not** a hash-only request.

## What we save in the registry

The final POST has this shape. Here `envelope` is an object, not JSON text:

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
    "version": 2,
    "envelope": {
      "payloadType": "application/vnd.in-toto+json",
      "payload": "<the same review data>",
      "signatures": [{ "sig": "<the same signature from the receipts key>" }]
    },
    "evidence": {
      "attestation": "<the full v3 attestation document from the enclave>",
      "config": "<the exact config bytes>",
      "system_prompt": "<the exact system prompt>",
      "file_context": "<the full diff and omitted-file list, packed together>",
      "request": "<the OpenAI request body>",
      "response": "<the full OpenAI reply, including its final answer>"
    }
  }
}
```

A failure has `status: "failed"`, plus `stage` and `error`. It has a `bundle`
only if the review was already signed. `GET /reviews/<id>/bundle` returns just
the bundle, ready for the checker.

The six `evidence` fields hold exact bytes packed as text. Request headers,
which carry the API keys, are not saved.

The current `file_context`, once unpacked, holds:

```json
{
  "diff": "<all fetched file diffs together, packed as text>",
  "omitted_files": ["<a file left out of the model's input>"]
}
```

This keeps the full fetched diff, even if only part went to the model. The saved
`request` shows the exact input the model received. The signer takes the system
prompt and file context as arguments and hashes their bytes without changing them.

If the real log returns a reply, the `bundle` also has:

```json
{
  "rekor": {
    "url": "<the log entry's URL>",
    "entry": { "<log entry ID>": {} }
  }
}
```

`entry` keeps the full log reply and its proof. The example leaves those fields
out. The mock log returns no signed log proof. A reply from the real log may need
more proof added later before it can pass the log check.

## How we check the saved data

The registry is a store, not a source of trust. It can return bad or old data.

1. Check the CPU proof with the config and CPU rules you chose. Use the runtime
   file whose hash is in the config. This also checks the `receipts` key.
2. Use that key to check the signed review.
3. Check that each saved file matches the hash in the signed review.
4. With a log key you trust, check the log's proof. Check that it names the same
   signed review, review data and public key as the registry copy.
5. Check the signed repo, tags and file-context hash. They must be the ones you wanted.

Without a trusted log key, the checker does not claim that the log proof passed.
The log shows the review existed by the end of its recorded second. It does
not prove when the work ran.
The log's hashes cannot bring back lost evidence.

```sh
go run ./cmd/verify-review --bundle receipt.json --config trusted-config.json \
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
