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

The reply holds the signed review and the evidence below. If an upload fails,
the service returns HTTP 502 **with the signed review and evidence**, and sets
`X-Receipt-Publication: failed`. Other errors return no signed review.
`GET /healthz` checks that the service is up, not that a review will work.

## Where uploads go

- `REKOR_URL`: the real Rekor log's HTTPS address.
- `MOCK_TRANSPARENCY_LOG_URL`: a full URL that gets the same request instead of
  Rekor. The service uses this URL if both log URLs are set.
- `MOCK_REGISTRY_URL`: a full URL that gets the review and all its evidence.
  The store for this data is not built yet.

Both mock URLs accept any 2xx reply. With no log URL, the service skips the log
upload. With no registry URL, it skips the registry upload.

## What we send to Rekor

These examples show the current format. Words in `<...>` describe the data;
they are not real values. The code packs some bytes as text so they fit in JSON.
Only the signed review and public key go to Rekor. The full evidence is in the
reply and also goes to the registry if its URL is set.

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

Once unpacked, `payload` names `repo@current_tag` and gives the full diff's hash.
Its `predicate` holds these review fields:

```json
{
  "repo": "<owner/repo>",
  "prev_tag": "<old tag or commit>",
  "current_tag": "<new tag or commit>",
  "diff_sha256": "<hash of the full fetched diff>",
  "diff_bytes": 1234,
  "review_text": "<the model's review>",
  "malicious": "no",
  "malicious_reasoning": "<why the model chose this answer>",
  "provider": "openai",
  "endpoint": "https://api.openai.com",
  "model": "<the fixed model name>",
  "truncated": true,
  "omitted_files": ["<a file left out of the model's input>"],
  "started_at": "<enclave clock before the diff fetch>",
  "completed_at": "<enclave clock after the model's reply>",
  "ts": "<enclave clock after it got the attestation document>",
  "attestation_nonce": "<fresh random text sent with the proof request>",
  "signing_key_id": "receipts",
  "config_sha256": "<hash of the config>",
  "attestation_sha256": "<hash of the full enclave proof>",
  "request_sha256": "<hash of the OpenAI request body>",
  "response_sha256": "<hash of the OpenAI reply body>"
}
```

`malicious` can be `yes`, `no`, or `unclear`. `truncated` says whether the service
left files out. `omitted_files` is the full list, not a hash of the list.
`diff_bytes` is the size of the full fetched diff, not only the part sent to OpenAI.

If the `envelope` JSON is more than 97,280 bytes, the log upload fails.
The log's proof links the signed review's hash, the review data's hash, and the
public key. Our request to Rekor is **not** a hash-only request.

## What we save in the registry

The registry gets this JSON object. Here `envelope` is an object, not JSON text:

```json
{
  "version": 1,
  "envelope": {
    "payloadType": "application/vnd.in-toto+json",
    "payload": "<the same review data>",
    "signatures": [{ "sig": "<the same signature from the receipts key>" }]
  },
  "evidence": {
    "attestation": "<the full v3 attestation document from the enclave>",
    "config": "<the exact config bytes>",
    "diff": "<the full fetched GitHub diff>",
    "request": "<the OpenAI request body>",
    "response": "<the OpenAI reply body>"
  }
}
```

The five `evidence` fields hold bytes packed as text. Request headers, which
carry the API keys, are not saved. If the real log returns a reply, the bundle
also has:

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
5. Check the signed repo, tags and diff hash. They must be the ones you wanted.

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
