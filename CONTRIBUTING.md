# Contributing

Lexproof is a small, evidence-first project. Contributions that keep the trust chain boring
and checkable are welcome.

## Ground rules

- Every record change must update the schema, the spec prose and the test vectors.
- No new dependency without a reason in the PR description and a licence that passes `cargo deny`.
- No network in `lexproof-core` or `lexproof-verify`.
- No `unsafe`.
- Plain language in user-facing output; say what failed, where, and why.

## Development

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Review of law packs

Pack content (quotes, rules, legal review) is governed by the registry's contribution rules, not
this repository. A review record is a named person's self-attested statement about a specific
release; it is not an endorsement by Law to Code.
