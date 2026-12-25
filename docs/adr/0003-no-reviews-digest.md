# ADR-0003: No reviews digest inside the release record

- Date: 2026-12-25
- Status: accepted (implementation decision)
- Amends: ADR-0002

## Context

ADR-0002 originally placed `reviews_sha256` in the release record's `digests`, alongside
`citations_sha256`. Implementation exposed a circular dependency:

- the release id is `SHA-256(JCS(release without signature))`;
- a review record binds `pack_sha256` to that release id;
- if the release also contains a digest of the reviews, then the release id depends on the
  reviews, and each review depends on the release id.

No valid signing order exists.

## Decision

Remove `reviews_sha256` from the release record and from `Digests`. The release record keeps
`citations_sha256` and optional `tests_sha256`. Reviews are individually signed Ed25519 records
that bind `pack_sha256` (= release id), `pack`, `pack_version` and `scope`; they do not need to be
digested inside the release because:

1. each review's own signature covers its content;
2. each review is bound to the exact release id;
3. coverage of every rule in the release is checked directly;
4. adding another valid review for the same release is harmless; removing one fails coverage.

The registry may publish a digest of the reviews collection for indexing, but it is not part of
the signed release.

## Consequences

- Release id is a pure function of the release content without signatures.
- A reviewer can sign a release without knowing which other reviews will exist.
- `reviews_digest` remains a utility (sorted-by-id JCS array hash) but nothing in verification
  requires it.
- ADR-0002's `digests` line is updated accordingly.
