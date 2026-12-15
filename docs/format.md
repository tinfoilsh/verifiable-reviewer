# Review receipt format, version 2

A receipt is evidence that a particular enclave program performed a review. The
program, its dependencies, the measured cvmimage, the hardware vendor, GitHub's
builder, GitHub's diff service, and OpenAI's endpoint are part of that claim's
trust assumptions. Attestation does not prove that a model's judgment is correct.

## Saved bytes

The saved bundle has `version: 2`, a DSSE `envelope`, an `evidence` object, and an
optional `rekor` receipt. Evidence byte arrays are base64 in JSON. Decoding and
saving them must preserve the original bytes, not formatted/re-serialized JSON.

The evidence contains:

- `attestation`: the complete nonce-bound v3 document obtained through
  cvmimage's local attestation socket after the model call;
- `config`: the exact `/tinfoil/config.json` bytes;
- `system_prompt`: the exact system prompt bytes;
- `file_context`: an opaque byte string provided to the signer. The current
  producer JSON-encodes the full fetched diff plus the omitted-file list in it.
  The inner `diff` field is base64, preserving even non-UTF-8 patch bytes;
- `request` and `response`: the exact bodies of the successful OpenAI call.
  Authorization headers and secret environment variables are not archived.

The DSSE payload is an in-toto Statement/v1 with predicate type
`https://tinfoil.sh/predicate/code-review/v3`. Its subject names the reviewed
repository/current ref and hashes the exact `file_context` bytes. The predicate
records that range, the short final answer and verdict, provider/endpoint/model,
a truncation flag, and SHA-256 of every saved evidence item. The system prompt,
file context, and full API response have separate hashes. The response hash
covers every returned byte, including any visible reasoning and the final answer;
it does not assert access to hidden model reasoning.

Full omitted filenames stay inside `file_context`, not the signed predicate.
The final answer is preserved verbatim, with a 4,096-byte limit; oversized answers
are rejected, not truncated. Tag names are observed labels, not immutable commit
IDs. The context keeps all fetched diff bytes, while the archived request shows
the exact, possibly smaller input actually sent to OpenAI.

This changes the receipt format, not the v3 hardware document. The checker
requires version 2 bundles and rejects the prior receipt schema.

The signature is ECDSA P-256/SHA-256 over the standard DSSE PAE bytes. Its key is
`receipts`, format `https://tinfoil.sh/key/spki/v1`, in the CPU-bound v3
`crypto_material` section. This key is separate from TLS and only granted to the
reviewer container in the expected config. A bare public key supplied alongside
a receipt is not an authority.

## Delivery

`POST /review` returns 202 with an ID once work starts in enclave memory. It does
not return a bundle or place work in the registry. The enclave never reads work
or saved results from the registry. A stopped enclave loses unfinished work.

After the attempt ends, the enclave makes one registry POST: a final record with
`id`, `review`, `status`, `started_at`, `finished_at`, and an optional `bundle`.
Failures also have `stage` and `error`. The log upload happens before this POST.
A failed log upload can therefore leave a signed bundle in a failure record.
The local store serves the raw bundle at `GET /reviews/{id}/bundle`.

Record metadata and failure messages are not signed proof. Only the bundle's
signature, exact evidence bytes, and independently checked log proof support
verification. The registry is append-only storage, not a queue or an authority.

## Time

The reviewer reads cvmimage's clock for `started_at` before fetching the diff,
`completed_at` after a successful model result, and `ts` after collecting the
v3 document. It accepts no caller-supplied dates, statements, or result text.
The readings must satisfy `started_at <= completed_at <= ts`.

In the pinned runtime, cvmimage sets its clock using checked outside timestamp
services before starting workloads, uses a CPU-protected timer, and periodically
corrects drift. This is a clock estimate, not a zero-error time measurement. A
claim about that clock depends on the audited code actually reading and signing
it, on that runtime's clock behavior, and on the key staying secret.

`VerifyV3At(..., ts)` repeats all attestation checks as of that recorded time. It
does not itself prove a date: the signed program statement and the audited clock
path supply that claim. The SDK's output `verified_at` only reports the input
clock used for checking certificate and approval validity.

When a Rekor log response is present, its authenticated integration time is a
separate outside **existing-by** bound. It is not the time the review began or
the calculation finished. The checker reports the end of the recorded second
as `rekor_existing_by` to account for the log's second precision. Delayed
publication does not make the review happen later.

## Independent offline checking

The checker accepts no archived SDK report as proof and follows no URLs. The
auditor supplies the expected config separately. It must equal the archived
bytes and match the signed config hash. The v3 verifier then checks that this
config is bound into the CPU quote; that its runtime, platform policy, hardware
evidence and required container builds pass; and that the receipt key is one
of the keys bound into that quote. The receipt signature and all evidence hashes
must also match. The untrusted signed time is only used as a candidate until
all those checks succeed.

The checker requires separately chosen runtime manifest bytes with `--runtime`
and platform-policy bytes with `--platform`, as well as the config. There is no
fallback to Tinfoil's config or artifact approval keys. These flags pin bytes,
not whatever artifacts an untrusted archive names. The runtime manifest must
match the config's runtime digest. Hardware roots and the config's required
container build proofs are still checked. The auditor must review how the
chosen artifacts map to source code and which platform rules they enforce.

If `--rekor-key` is supplied, the checker requires the saved Rekor response and
uses that independently obtained public key to verify the signed entry time,
inclusion proof, signed checkpoint, receipt-envelope/payload hashes, and receipt
signing key. The archive's log URL and log ID never select trusted keys. Only
legacy Rekor `intoto/v0.0.1` receipts are supported here. A successful submission
may return before inclusion evidence is complete. In that case obtain the
completed proof from the chosen log and update the bundle's unsigned `rekor.entry`
without changing the signed envelope. The checker still requires that proof to
bind the same receipt and key; supplying `--rekor-key` with incomplete evidence
fails. Without a log key the output explicitly marks any attached log evidence
**UNVERIFIED** and makes no independent outside-time claim.

The full bundle must remain available separately from Rekor. A logged statement
contains its evidence hashes, not the potentially large/private evidence bytes.
Neither a public log URL nor a signed summary can recover a lost bundle.
