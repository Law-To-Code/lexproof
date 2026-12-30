# Lexproof

**Provenance, review and a registry for law packs.**

Lexproof makes the legal inputs of a law pack checkable: the exact quote, the official source and its hash, the reviewer's signature over a specific version, and whether the law has moved since.

> Evidence for a human to check. Not legal advice, not a certification.

Status: **v0.1 development**. See:

- [Proposal and delivery plan](docs/proposal.md) — scope, spec, roadmap, decisions.
- [ADR-0001: Stack](docs/adr/0001-stack.md)
- [ADR-0002: Record format](docs/adr/0002-record-format.md)

## Crates

| Crate | What |
|---|---|
| `lexproof-core` | Records, RFC 8785 canonicalisation, SHA-256 digests, Ed25519 signatures, verification |
| `lexproof-cli` | `lexproof` command: `keygen`, `key id`, `cite`, `review`, `pack`, `currency`, `registry` |
| `lexproof-verify` | Minimal offline verifier binary |

## What works now (v0.1 development)

- `lexproof keygen` (passphrase-encrypted private key by default; `--passphrase-file`, `LEXPROOF_PASSPHRASE`, or prompt; `--no-passphrase` legacy mode), `lexproof key id`
- `lexproof cite add` (HTML or plain-text source, or a local source file), `cite check` (offline; `--online` compares source hashes), `cite list`
- `lexproof pack build`, `pack sign`, `pack verify` (with `--max-currency-days`, default 180), `pack id`, `pack diff`
- `lexproof review sign`
- `lexproof currency check --pack DIR --online` — re-fetch source URLs and write `currency.json`
- `lexproof registry build` / `registry search` (static `index.json` + HTML, see [docs/registry.md](docs/registry.md))
- `action.yml` — composite GitHub Action for `lexproof pack verify`
- `lexproof-verify <release-dir>` — minimal offline verifier
- `packs/kh-pdpl/` — Khmer/English draft Cambodia PDPL scaffold (see its README; not reviewed, not law)

Evidex integration lives in the Evidex repository (`docs/lexproof.md` there): both the Python reference and the Rust CLI (`rust/app`, `rust/validation-rs`, `rust/eval-core-rs`) support `evidex lexproof export`, `evidex bundle --lexproof DIR`, `evidex verify` (calling `lexproof_core::verify_dir_with_signers_at` directly in Rust), and the `evidex doctor` Lexproof trust line. Note: `lexproof-core` is currently `publish = false` in a private repository, so Evidex uses a local path dependency pending a distribution decision.

Key storage: [docs/adr/0004-key-storage.md](docs/adr/0004-key-storage.md).

CI: `.github/workflows/ci.yml` runs fmt, clippy and tests on Linux, macOS and Windows.

## Build and test

```sh
cargo test --workspace
cargo run -p lexproof-cli -- --help
```

Or offline verification only:

```sh
cargo run -p lexproof-verify -- path/to/release-dir
```

## Licensing

- Code: Apache-2.0 (`LICENSE`).
- Spec, documentation and rule packs: CC-BY-4.0 (`LICENSE-SPEC`).
