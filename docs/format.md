# Review bundle format

A bundle is evidence that a particular enclave program performed a review. The
program, its dependencies, the measured cvmimage, the hardware vendor, GitHub's
builder, GitHub's diff service, and OpenAI's endpoint are part of that claim's
trust assumptions. Attestation does not prove that a model's judgment is correct.

## Saved bytes

The saved bundle has four byte arrays and a `trace` object with two more, all
base64 in JSON. Decoding and saving them
must preserve the original bytes, not formatted/re-serialized JSON.

- `statement`: a JSON object with `timestamp`, `repo`, `prev_tag`,
  `current_tag`, `github_sha256`, `malicious` and `reasoning`;
- `signature`: an ASN.1 ECDSA P-256 signature over the SHA-256 of the exact
  `statement` bytes;
- `attestation`: the complete v3 document obtained through cvmimage's local
  attestation socket after the model call;
- `github`: a JSON object with the full fetched `diff`, a `truncated` flag and
  the `omitted_files` list. The inner `diff` field is base64, preserving even
  non-UTF-8 patch bytes;
- `trace`: an object with `request` and `response`, the exact bodies of the
  successful OpenAI call. Authorization headers and secret environment
  variables are not saved.

`github_sha256` is the SHA-256 of the exact `github` bytes. Tag names are
observed labels, not immutable commit IDs; that hash is what fixes the reviewed
code. `github` keeps all fetched diff bytes, while the saved request shows the
exact, possibly smaller input actually sent to OpenAI.

The reasoning is preserved verbatim, with a 4,096-byte limit; oversized
reasoning is rejected, not truncated.

`trace` is bound by nothing. It is a record for readers, not evidence.

## Binding

The attestation document is cvmimage's nonce kind, with
`report_data_algorithm` `https://tinfoil.sh/report-data/v1`. It binds a caller's
nonce. The nonce is the SHA-256 of the exact `statement` bytes.

cvmimage serves this kind to any caller, so the document alone does not show
who wrote the statement. The signature does. The config's `attested-keys` list
declares an ECDSA P-256 key named `receipts`, which cvmimage generates at each
boot and mounts only into the reviewer's container. Every attestation document
endorses its public half as a `crypto_material` entry with that name.

A reboot replaces the key. Each statement needs its own document, so a copy of
the key is of no use once that boot has stopped.

## Delivery

`POST /review` returns 202 with an ID once work starts in enclave memory. It does
not return a bundle or place work in the registry. The enclave never reads work
or saved results from the registry. A stopped enclave loses unfinished work.

After the attempt ends, the enclave makes one registry POST: a final record with
`id`, `review`, `status`, `started_at`, `finished_at`, and an optional `bundle`.
Failures also have `stage` and `error`, and no bundle. The local store serves
the raw bundle at `GET /reviews/{id}/bundle`.

Record metadata and failure messages are not attested. Only the bundle's
attestation document, statement, signature and GitHub bytes support
verification. The
registry is append-only storage, not a queue or an authority.

## Time

The time a bundle proves is the statement's `timestamp`. The reviewer reads
the enclave's clock for it, in whole seconds, after the model's reply. The
signature and the attestation document both bind it. `started_at` and `finished_at` in the record are unattested metadata.

In the pinned runtime, cvmimage sets its clock using checked outside timestamp
services before starting workloads, uses a CPU-protected timer, and periodically
corrects drift. This is a clock estimate, not a zero-error time measurement.

## Independent offline checking

The checker follows no URLs. The auditor supplies the expected config
separately. The v3 verifier checks that this config is bound into the CPU
quote, and that its runtime, platform policy, hardware evidence and required
container builds pass, all at the statement's `timestamp`. The document must
bind the statement's hash, the `receipts` key it endorses must have signed
that hash, and the statement must name the hash of the saved GitHub bytes. The checker also packs the saved diff again with the reviewer's
own packing code, and requires the same `truncated` flag and `omitted_files`.

The checker requires separately chosen runtime manifest bytes with `--runtime`
and platform-policy bytes with `--platform`, as well as the config. There is no
fallback to Tinfoil's config or artifact approval keys. These flags pin bytes,
not whatever artifacts an untrusted archive names. The runtime manifest must
match the config's runtime digest. Hardware roots and the config's required
container build proofs are still checked. The auditor must review how the
chosen artifacts map to source code and which platform rules they enforce.
