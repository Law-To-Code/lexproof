# Lexproof record format v0.1

Normative companion to the JSON Schemas in this directory and `docs/adr/0002-record-format.md`.

## Conventions

- UTF-8 JSON. Unknown members are rejected (`additionalProperties: false`).
- Every record has `lexproof_version: "0.1"` and `kind`.
- Canonical bytes: RFC 8785 JCS. Signatures: Ed25519 over
  `ASCII(domain) || "\n" || JCS(record without top-level "signature")`.
- Domain prefixes: `lexproof.release.v1`, `lexproof.review.v1` (others reserved).
- Digests: SHA-256 lowercase hex.
- Timestamps: `YYYY-MM-DDTHH:MM:SSZ` (UTC, no fractional seconds).
- Dates: `YYYY-MM-DD`.
- Public keys: `ed25519:<base64url, no padding, 32 bytes>`.
- Key id: lowercase hex of the first 16 bytes of
  `SHA-256("lexproof.key.v1\n" || public_key_bytes)`; derived, not stored as authoritative.
- Signatures: `{ "alg": "Ed25519", "key": "<public key>", "domain": "lexproof.<kind>.v1",
  "value": "<base64url, no padding, 64 bytes>" }`.
- Pack ids: `[a-z0-9][a-z0-9-]{0,63}`. Versions: SemVer. Rule and citation ids are unique
  within a release.
- `quote.sha256` is SHA-256 of the UTF-8 quote text exactly as stored.
- Text normalisation for matching is `lp-norm-v1`: Unicode NFKC; collapse whitespace runs to
  one U+0020; remove U+00AD and U+200B–U+200D, U+FEFF; trim. Case and diacritics are preserved.
  Matching requires exact containment after normalisation; no fuzzy matching.
- Quotes shorter than 40 non-whitespace characters are valid but produce a warning.

## Files in this directory

| File | Record |
|---|---|
| `citation.schema.json` | One quote from an official source |
| `review.schema.json` | A reviewer's signed decision over a release and scope |
| `release.schema.json` | The signed release manifest |
| `currency.schema.json` | Last known check that sources have or have not changed |
| `key.schema.json` | Public key identity record (credentials self-attested) |

## Derived values

- **Release id**: `SHA-256(JCS(release without "signature"))`.
- **Citations digest**: `SHA-256(JCS(citation records sorted by id ascending))`.
- **Tests digest**: `SHA-256(JCS(tests))` when both `tests` and `digests.tests_sha256` are present.
- There is no reviews digest in the release (ADR-0003).

## Snapshot convention

When a citation has `source.snapshot`, the snapshot file is the extracted source text (UTF-8).
`source.snapshot.path` is relative to the directory of the citations file. Verification checks
that the file's SHA-256 equals `source.snapshot.sha256` and that the quote is found in it under
`lp-norm-v1`. Without a snapshot, offline verification is limited to internal consistency:
the quote hash, the record schema, the signed release and any snapshot digest.

## Release directory

```
release.json
citations.json     array of citation records
reviews.json       array of review records
keys.json          array of key records
currency.json      optional
```

## Verification and exit codes

Checks: `schema`, `digests`, `citations`, `release_signature`, `reviews`, `tests`, and
`currency` when present. Verdicts: `verified` (exit 0), `verified_with_warnings` (exit 3),
`invalid` (exit 1); usage or I/O errors exit 2. `--strict` turns warnings into failure.

A signature proves that a key signed a specific canonical record. It does not prove the
signer's identity, qualification, or that a source is official or in force.
