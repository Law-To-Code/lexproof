# ADR-0002: Record format v0.1

- Date: 2026-12-25
- Status: accepted (owner decision)
- Scope: `spec/v0.1/`, `lexproof-core`

## Context

Records must be verifiable by any implementation, offline, without trusting the producer. The format is small enough to audit and strict enough to fail closed.

## Decision

### Conventions

- Every record has `lexproof_version: "0.1"` and `kind`.
- JSON only. Unknown fields are rejected by every schema.
- Canonical bytes for hashing and signing: RFC 8785 JCS.
- Signature object: `{ "alg": "Ed25519", "key": "ed25519:<base64url>", "domain": "lexproof.<kind>.v1", "value": "<base64url>" }`.
- Signed message: ASCII `domain` + `\n` + JCS(record with top-level `signature` removed). The `signature` field is the only field removed.
- Digests: SHA-256 lowercase hex (64 chars).
- Timestamps: RFC 3339 UTC, `Z`, no fractional seconds (`YYYY-MM-DDTHH:MM:SSZ`).
- Public keys: `ed25519:` + base64url (no padding) of 32 bytes.
- Key id: lowercase hex of the first 16 bytes of `SHA-256("lexproof.key.v1\n" || public_key_bytes)` (32 hex chars).
- Pack ids: `[a-z0-9][a-z0-9-]{0,63}`. Versions: SemVer. Citation ids are unique in a pack.
- A quote's `sha256` is SHA-256 of the UTF-8 quote text exactly as stored.
- Normalisation for matching is `lp-norm-v1`: NFKC; collapse Unicode whitespace runs to one U+0020; remove soft hyphens (U+00AD) and zero-width characters (U+200B–U+200D, U+FEFF); trim. Case and diacritics preserved. Match is exact containment after normalisation; no fuzzy matching.
- Short quotes (under 40 normalised characters) are allowed but flagged as a warning.

### Records

1. **Citation** — `id`, `instrument`, `provision`, `quote`, `source`, `match`, `checked`, optional `notes`.
2. **Review** — `pack`, `pack_version`, `pack_sha256`, `scope` (list of rule ids) or `["all"]`, `decision` (`approved` / `approved_with_notes` / `rejected`), `notes`, `reviewer` (name, role, jurisdiction, optional organisation, key, `credentials: "self-attested"`), `reviewed_at`, `signature`.
3. **Release** — `pack`, `version`, `created_at`, `rules` (rule ids), `law` (id, jurisdiction, title, status, dates, checked_on, checked_by), `digests` (`citations_sha256`, optional `tests_sha256`; see ADR-0003 for why no `reviews_sha256`), optional `tests`, `changelog`, `licences`, `compatibility`, optional `signature`.
4. **Currency** — `pack`, `pack_version`, `checked_at`, `result`, `sources[]`, `tool`.
5. **Key** — `key`, `name`, `role`, `jurisdiction`, optional `organisation`/`contact`, `created_at`, `revoked_at`, `credentials: "self-attested"`.

### Derived values

- **Release id** — `SHA-256(JCS(release without signature))`. It is not stored inside the release.
- **Record-set digest** (for `citations_sha256`) — `SHA-256(JCS(array of records sorted by id ascending))`.
- **Tests digest** — when both `tests` and `digests.tests_sha256` are present, `SHA-256(JCS(tests))`.
- **Key id** — as above; shown as `key_id` by the CLI, derived, never stored as authoritative.

### Release directory

```
release.json      release record
citations.json    array of citation records
reviews.json      array of review records
keys.json         array of key records (publisher and reviewers)
currency.json     optional currency record
```

### Verification checks

`schema`, `digests`, `citations`, `release_signature`, `reviews`, `tests`, and `currency` when a currency record is present. Verdict: `verified` (exit 0), `verified_with_warnings` (exit 3), `invalid` (exit 1). `--strict` turns warnings into failure.

## Consequences

- A verifier never needs the network to check internal consistency.
- A signature proves a key signed a specific canonical record; it does not prove identity, qualification, or that the source is official or in force. Output and docs must say so.
- Changing any convention requires a new `lexproof_version` and a migration note.
