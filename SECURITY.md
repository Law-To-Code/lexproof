# Security policy

Lexproof verifies trust records, so its own code and release path are part of the trust chain.

## Reporting a vulnerability

Please report security issues privately to **hello@lawtocode.org** or through GitHub's private
vulnerability reporting on the repository. Do not open a public issue with details.

We aim to acknowledge within 3 working days.

## Scope

In scope: `lexproof-core`, `lexproof-cli`, `lexproof-verify`, the JSON Schemas and the registry CI.

## Design commitments

- No telemetry, no analytics, no update checks.
- Core and offline verification make no network connections.
- No `unsafe` in Lexproof crates.
- No YAML parsing in the signed path.
- Dependencies pinned by `Cargo.lock`; CI runs `cargo deny` (planned) and `cargo audit` (planned).
- Releases are built from a public workflow with checksums, an SBOM and a signature.

## Out of scope

- The truth or legal effect of any quote, review or law.
- Reviewer credentials: they are self-attested in v0.1.
- The security of the registry's hosting provider.
