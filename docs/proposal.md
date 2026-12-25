# Lexproof — Proposal and Delivery Plan

**Working name:** Lexproof (trademark check pending)  
**Version:** 0.1 draft for approval  
**Date:** 25 December 2026  
**Prepared for:** Law to Code  
**Status:** Proposal — no code yet

---

## Contents

1. [Decision summary](#0-decision-summary)
2. [Executive summary](#1-executive-summary)
3. [Problem and opportunity](#2-problem-and-opportunity)
4. [Vision, principles and non-goals](#3-vision-principles-and-non-goals)
5. [Users and use cases](#4-users-and-use-cases)
6. [Scope and requirements](#5-scope-and-requirements)
7. [Architecture](#6-architecture)
8. [Specification design](#7-specification-design-v01)
9. [CLI design](#8-cli-design)
10. [Registry and governance](#9-registry-and-governance)
11. [Evidex integration](#10-evidex-integration)
12. [Security and threat model](#11-security-and-threat-model)
13. [Interoperability and standards](#12-interoperability-and-standards)
14. [Quality, testing, CI/CD and release](#13-quality-testing-cicd-and-release)
15. [Delivery plan](#14-delivery-plan)
16. [Risks and mitigations](#15-risks-and-mitigations)
17. [Legal, licensing and privacy](#16-legal-licensing-and-privacy)
18. [Success metrics](#17-success-metrics)
19. [Open questions and decisions needed](#18-open-questions-and-decisions-needed)
20. [Appendices A–E](#appendix-a--v01-record-examples)

---

## 0. Decision summary

**What I am asking you to approve:**

- Build **Lexproof** as an open format, a Rust CLI and a static registry for the provenance of law packs.
- Rust (stable, edition 2024) for the core, CLI and verifier. No Blood in the trust path. No Python in the new code.
- Wire format is canonical JSON (RFC 8785) signed with Ed25519. YAML is not in the signed path in v0.1.
- v0.1 deliverable in **6 weeks**: `lexproof-core` crate, `lexproof` CLI, `lexproof-verify` minimal binary, JSON Schemas + test vectors, GitHub Action, static registry with `eu-gdpr` as entry #1, Evidex integration, and one Khmer/English pack scaffold.
- Evidex is the first consumer; Lexproof stays a separate repo and neutral format.
- Licences: Apache-2.0 for code; CC-BY-4.0 for spec, docs and packs.

**Decisions requested from you** (details in §18):

1. Name: **Lexproof** or one of the alternatives (`Citechain`, `Ruleproof`, `Packproof`, `OpenLawPacks`).
2. Repos: `Law-To-Code/lexproof` (spec + code) and `Law-To-Code/lexproof-registry` (packs + static site).
3. Signed format is JSON only in v0.1; YAML authoring stays outside the trust path.
4. Reviewers are named human keys; credentials are self-attested and visibly labelled.
5. Evidex depends on `lexproof-core` as a Rust crate; no second implementation in Python.
6. First non-EU pilot pack: Cambodia draft PDPL (recommended) or a TRC/IRC instrument.

---

## 1. Executive summary

2026 filled the open-source compliance space with scanners, generators and checklists: GDPR code scanners, DPIA/RoPA tools, EU AI Act CI checkers, CRA/SBOM kits, agent-evidence SDKs and single-jurisdiction citation checkers. Each of them, at bottom, asserts that its legal inputs are sound. Almost none makes that assertion checkable.

Evidex proved a different posture: deterministic checks, exact quotes, human-confirmed facts, offline operation, signed bundles, visible blind spots, and a second lawyer's review before release. Lexproof extracts that posture into a reusable layer:

- **citation records** — the exact quote, the official source, the source hash, the retrieval date, the match method;
- **review records** — a named reviewer's Ed25519 signature over a specific pack version and digest;
- **release manifests and currency records** — what the pack contains, which citations and reviews it carries, whether the law has moved since.

Around those records, Lexproof ships a Rust CLI and GitHub Action (`cite`, `review sign`, `pack verify`, `pack diff`), a minimal standalone offline verifier, conformance test vectors, and a git-backed static registry of packs at versions. Evidex becomes consumer #1. Law to Code stops being one tool for one law and becomes the place where a law pack's trust is visible and verifiable.

The build is deliberately small: roughly 25 working days across six weeks, one Rust workspace, no server, no database, no telemetry, no new crypto.

---

## 2. Problem and opportunity

### 2.1 The trust gap

The 2026 market shipped an extraordinary number of compliance tools:

- privacy code scanners (Etalon, Svikruti, Booltools GDPR, PrivacyGuard, Themida, Fides, Kodex);
- DPIA and RoPA tools (Qedro, ROPA30, DPIA Sentinel, dpia-lite-mcp);
- EU AI Act CI checkers (OpenComplAI, airblackbox, GOPAL, EU AI Act toolkit, Themida);
- CRA/SBOM kits (OSCRAT, OCCTET, cra-kit, AlfAxis, plusultra-tools);
- AI-agent and MCP evidence tools (Microsoft agent-governance-toolkit, OWASP MCP Governance, mcp-audit(s), AgentLens, AgentLedger, ProbityAI vectors);
- citation verifiers (cite.review, KrokAI Law, Legaion, legal-cite-pl, jurisatlas);
- law-text and law-change infrastructure (Legalize, LawVM, emendrix).

Every one of them needs legal inputs: quotes from articles, rules derived from those quotes, and someone who checked the derivation. Today those inputs are asserted in READMEs, spreadsheets, or code comments. The concrete failure modes are ordinary:

1. **Stale quotes** — the article was amended after the quote was copied.
2. **Extraction errors** — a PDF column or OCR error changed a word, or dropped a sub-paragraph.
3. **Silent edits** — a rule pack changes between releases without anyone noting what was reviewed.
4. **Unaccountable review** — "reviewed by a lawyer" with no name, version, scope or date.
5. **AI-generated "law packs"** — plausible text, no provenance, no reviewer.
6. **Tool-local trust** — the scanner that produces the evidence is also the only thing that can verify it.

The market has answer for tools (many), law texts (some), and citation lookups (several). It has no open, portable answer for: **which exact words of the law, from which official source, on which date, signed by whom, for which version of which pack — and is the source still the same today?**

### 2.2 What exists adjacent to the gap

| Work | What it does | What it does not do |
|---|---|---|
| Evidex (`packs/`, `signoff.md`, `pack-currency.md`, `verify`) | Quotes, status, human confirmation, signed bundles, currency warnings | The provenance is repo-local, not a portable record; reviewers are not cryptographically bound; no registry |
| Evidence Ledger Schema (CC BY 4.0) | Claim/source/quote record with `quote_hash` and human/agent provenance | Generic scholarly citations; no pack, reviewer signature, currency or registry model |
| `legalise` | Human sign-off + tamper-evident audit for AI-assisted legal work (E&W) | AI work product, not law packs; no portable citation records |
| Secruna counsel audit trail | Counsel identity + rule-version hash + decision + non-repudiation (proprietary) | Vendor-specific; not an open format, not a registry |
| IETF `draft-sato-soos-cap-rrs-04` | Signed Regulation Record packages (`cmr://`), Ed25519, semver, changelogs | Concept draft; no implementation, registry or reviewer model |
| Legalize, LawVM, emendrix | Versioned law texts, point-in-time state, amendment diffs | Text infrastructure; no rule-pack provenance or review |
| Citation verifiers | Check a citation against a register now | No portable, signed evidence record; mostly one jurisdiction |
| Rule engines (Blawx, L4, Axiom, tpt-law) | Execute rules | No provenance layer |

Lexproof does not compete with any row. It is the connective layer they can all emit to or consume from.

### 2.3 Why Law to Code is well placed

- Evidex already implements the hard habits: exact quotes, citation status, human-confirmed facts, deterministic evaluation, signed bundles, currency warnings, a written threat model, a benchmark.
- Law to Code is a research lab, not a scanner vendor; a neutral provenance layer is credible from a lab.
- The crosswalk design already names Vietnam, Thailand and Cambodia; the `kh-regulators` corpus (87 TRC PDFs, ~2,500 OCR'd pages; 202 IRC PDFs, 699 articles) is ready for a non-EU pilot.

---

## 3. Vision, principles and non-goals

**Vision.** A law pack anyone can trust without trusting its author: every quote traceable to an official source, every version signed, every review attributable, every change visible.

**Principles**

1. **Evidence, not advice.** Verify facts about documents and signatures; never say a system or pack is "compliant" or "certified".
2. **Offline by default.** Core and verifier never touch the network. Network access is an explicit command and is reported.
3. **Never guess.** A quote either matches exactly after a published normalisation, or it is marked mismatch/ocr/refused. No fuzzy match.
4. **Visible limits.** Every record states what it does not prove; verification output says what was not checked.
5. **Boring trust chain.** Mature crates (Ed25519, SHA-256, RFC 8785, JSON Schema), pinned versions, audited releases. No new crypto, no new language in the TCB.
6. **Human accountability is visible.** A reviewer's name and public key, a scope, a version, a date. No anonymous "reviewed" badge.
7. **Format first, platform second.** Spec and test vectors are the product; the CLI and registry are reference implementations.
8. **Minimal, public, no telemetry.** Static files, git history, plain JSON. No accounts, no server, no analytics.

**Non-goals for v0.1**

- Not a rules engine, not an OPA runner, not a code scanner (that is Evidex and others).
- Not a legal-text archive or a full statute database.
- Not a certification body, not bar-credential verification, not a law firm.
- No hosted SaaS, accounts, database or web application server.
- No browser signer or WASM verifier (planned for v0.2).
- No Sigstore/Rekor anchoring, no in-toto/DSSE export in v0.1 (planned as exports later).
- No key revocation protocol in v0.1 beyond a `revoked` key flag checked by the verifier.
- No YAML parsing in the signed path (JSON only; authoring tools may add YAML later).

---

## 4. Users and use cases

### 4.1 Personas

| ID | User | What they need |
|---|---|---|
| P1 | **Pack author** (legal researcher, engineer, lawyer) | A quick way to turn quotes into checked, signed, publishable records |
| P2 | **Reviewing lawyer** | To see exactly what they are signing, at which version, and to sign it without learning a toolchain |
| P3 | **Tool builder** (Evidex, OpenComplAI, GOPAL, a scanner) | A crate/CLI to verify packs and show trust in reports without re-implementing citations |
| P4 | **Auditor / regulator / court** | Offline verification, plain-language result, no vendor dependency |
| P5 | **Registry maintainer** | Mechanical CI checks, clear policies, no legal liability for content |

### 4.2 User stories (v0.1 acceptance)

| ID | Story | Acceptance |
|---|---|---|
| US-01 | As a pack author, I add a quote from an official source and get a citation record | `lexproof cite add` fetches or reads the source, confirms an exact normalised match, writes a valid citation record; mismatch exits non-zero and writes nothing |
| US-02 | As a pack author, I check all citations offline | `lexproof cite check` verifies every record against its archived snapshot digest without network; `--online` reports source changes |
| US-03 | As a reviewing lawyer, I sign a review at a pack version | `lexproof review sign` shows a summary of scope, pack digest and date, then writes a review record signed by my key |
| US-04 | As a reviewer, I see what changed since I reviewed | `lexproof pack diff <old> <new>` lists changed rules, quotes, citations and law status |
| US-05 | As a consumer, I verify a pack release offline | `lexproof pack verify` validates schema, digests, citations, review scope/signature and currency; exits 0 only when valid |
| US-06 | As an auditor, I verify without installing a toolchain | download the static `lexproof-verify` binary; run it; read plain-language output and exit code |
| US-07 | As a tool builder, I depend on the core crate | `lexproof-core` exposes `verify_release(&Release) -> Verdict` with no network feature required |
| US-08 | As a maintainer, I accept a pack by PR | registry CI runs `lexproof pack verify --strict`; only mechanically valid entries appear on the site |
| US-09 | As a user, I confirm a pack's currency | `lexproof currency check --online` writes a currency record; stale/source-changed flags appear in verify and on the site |
| US-10 | As Law to Code, I publish the first registry entry | `eu-gdpr` release with citation records, review record, tests and manifest is live and verifies |

---

## 5. Scope and requirements

### 5.1 v0.1 in scope

- `lexproof-core`: record types, JSON Schema validation, RFC 8785 canonicalisation, SHA-256 digests, Ed25519 sign/verify, verification verdicts.
- `lexproof` CLI: keygen, cite add/check/list, review sign, pack build/verify/diff, currency check, registry build/search.
- Citation fetching for: HTML pages (text extraction), PDF (best-effort text extraction), and **manual snapshot** (a local text/JSON file with provenance metadata). EUR-Lex HTML is the first tested adapter.
- Static registry: `index.json`, per-pack pages, build and verification CI; deploy on Cloudflare Pages (or GitHub Pages).
- GitHub Action (composite) to verify a pack or registry PR.
- `lexproof-verify`: minimal offline verifier binary (no network, no clock dependence beyond optional staleness warning).
- Test vectors and JSON Schema files in `spec/v0.1/`.
- Evidex integration: `eu-gdpr` pack exported to records; `evidex bundle`/`verify`/`doctor` consume them.
- Documentation: spec, CLI reference, "How to make a law pack trustworthy", threat model, non-claims, contributing.
- Release v0.1.0 with signed binaries, SBOM and checksums.

### 5.2 Out of scope for v0.1

- Browser UI, WASM verifier, browser signing; in-toto/DSSE/Sigstore export; RFC 3161 timestamps; SCITT; revocation lists beyond a flag; multi-pack index search ranking; OCR engines; non-EU automated source adapters beyond a scaffold; fuzzing infrastructure beyond initial targets; translations.

### 5.3 Planned after v0.1

| Version | Theme | Highlights |
|---|---|---|
| 0.2 | Interop | DSSE/in-toto export, RFC 3161 timestamping, Sigstore/Rekor anchoring; key revocation records; browser signer (WASM); Python/JS verifier vector check |
| 0.3 | Sources | Source adapters (national gazettes, Cambodia/Thailand/Vietnam), PDF page anchors, OCR pipeline integration, snapshot bundles |
| 0.4 | Packs | More pack families (AI Act, CRA, PDPL); registry search and dependency links; pack templates |
| 1.0 | Freeze | Schema stability, compatibility policy, independent implementations, governance charter |

### 5.4 Requirements

**Functional**

| ID | Requirement |
|---|---|
| FR-REC-01 | Every record has `lexproof_version`, `kind` and validates against a published JSON Schema |
| FR-REC-02 | Canonical bytes for signing are RFC 8785 JCS; signatures use Ed25519 with domain separation |
| FR-CIT-01 | `cite add` records quote text, quote SHA-256, source URL, retrieval time, source content SHA-256, extraction metadata, match type |
| FR-CIT-02 | Quote matching uses one published normalisation (`lp-norm-v1`), requires exact containment after normalisation, and refuses fuzzy matches |
| FR-CIT-03 | `cite check` verifies offline against stored digests/snapshots; `--online` reports changed/unreachable sources without silently rewriting records |
| FR-REV-01 | `review sign` signs over the pack digest, version and explicit scope; the signed payload excludes the `signature` field |
| FR-REV-02 | A review is only shown as "reviewed" when signature, scope coverage and pack digest all verify |
| FR-PACK-01 | A release is identified by the SHA-256 of JCS(release record minus signature); the manifest includes digests of citations, reviews and tests |
| FR-PACK-02 | `pack verify` prints per-check statuses (`schema`, `digests`, `citations`, `review`, `tests`, `currency`) and one overall verdict; `--json` is machine-readable |
| FR-PACK-03 | `pack diff` lists added/removed/changed rules, citations, reviews and law status between two releases |
| FR-CUR-01 | `currency check --online` writes a currency record: unchanged / changed / unreachable per source |
| FR-KEY-01 | `keygen` creates an Ed25519 keypair; private key written encrypted (passphrase) or with 0600 permissions and a warning; public key written as a key record |
| FR-REG-01 | `registry build` reads a packs directory and emits `index.json` + static HTML with no server-side code |
| FR-REG-02 | Registry CI rejects entries that fail `lexproof pack verify --strict` or lack required metadata |
| FR-EVI-01 | `evidex pack export` emits citation/review/release records for the installed pack; `evidex verify` verifies embedded records |
| FR-ACT-01 | A reusable GitHub Action runs `lexproof pack verify --strict` on a path and outputs JSON |

**Non-functional**

| ID | Requirement |
|---|---|
| NFR-01 | Offline by default: core and verify make no network calls; a test blocks network and passes |
| NFR-02 | Determinism: same inputs produce byte-identical canonical output; covered by golden tests |
| NFR-03 | No telemetry, no analytics, no update checks, no accounts |
| NFR-04 | Platforms: Linux x86_64/aarch64 (glibc + musl), macOS arm64/x86_64, Windows x86_64 |
| NFR-05 | Performance: verify a 100-citation pack in < 250 ms; final binary under 10 MB per platform |
| NFR-06 | Dependencies: mature, actively maintained, licence-allowlisted; `cargo deny` + `cargo audit` green; no OpenSSL |
| NFR-07 | Input limits: caps on file size, JSON depth, string length, number of records; hostile inputs fail closed with clear errors |
| NFR-08 | Plain-language output: every failure names what, where and why; `--json` for scripts |
| NFR-09 | Documentation sufficient for a lawyer to sign a report and an engineer to publish a pack in under 30 minutes |
| NFR-10 | Reproducible builds and signed release artefacts with SBOM and checksums |

---

## 6. Architecture

### 6.1 Component view

```mermaid
flowchart LR
  subgraph Authoring
    SRC[Official source<br/>EUR-Lex · gazette · manual snapshot] --> FETCH[lexproof cite<br/>fetch · normalise · match]
    FETCH --> CREC[Citation records]
    REV[Reviewing lawyer] --> SIGN[lexproof review sign]
    SIGN --> RREC[Review record]
    CREC --> BUILD[lexproof pack build]
    RREC --> BUILD
    BUILD --> REL[Release manifest]
  end
  REL --> REG[(Git registry<br/>packs + index.json)]
  REG --> SITE[Static site<br/>Cloudflare Pages]
  REG --> CONSUMER[lexproof pack verify]
  CONSUMER --> EV[Evidex Rust app]
  EV --> BUNDLE[Signed evidence bundle]
  REG --> VER[lexproof-verify<br/>offline binary]
  BUNDLE --> VER
```

### 6.2 Crates

| Crate | Type | Responsibility | Network |
|---|---|---|---|
| `lexproof-core` | lib | Records, JSON Schema validation, JCS, digests, Ed25519, verification verdicts | never |
| `lexproof-cli` (bin `lexproof`) | bin + lib | Commands, file layout, registry build, optional source fetching behind features | only explicit `online` commands |
| `lexproof-verify` | bin | Minimal offline verifier: load release directory or bundle slice, verify, print | never |
| `lexproof-sources` (optional, v0.2) | lib | Source adapters (EUR-Lex, gazettes), HTML/PDF extraction | yes |

No async runtime. No web framework. CLI parsing with `clap`; errors with `thiserror` (library) and `anyhow` (binary). The static registry is generated by `lexproof registry build`; no server.

### 6.3 Trust boundaries and data flow

1. **Author → source.** Online fetch happens only in `cite add`, `cite check --online`, `currency check --online`; TLS via rustls; responses capped in size; extracted text hashed.
2. **Author → records.** Records are plain JSON; schema-validated; signed only by explicit commands.
3. **Records → registry.** Registry CI re-runs verification from a clean checkout; nothing is trusted because a PR says so.
4. **Registry → consumer.** Consumer verifies signatures and digests offline; online re-fetch is optional and never changes a verdict silently.
5. **Pack → engine (Evidex).** Evidex reads records as data; no code from a pack executes in the verifier.

### 6.4 Dependency policy

- Cargo.lock committed; exact versions pinned in release; `cargo deny` allowlist (Apache-2.0, MIT, BSD-2/3, ISC, Unicode-3.0, Zlib, MPL-2.0 for tools only if needed).
- No `unsafe` in our crates (`#![forbid(unsafe_code)]`).
- Approved core dependencies: `serde`, `serde_json`, `serde_jcs` (RFC 8785), `sha2`, `ed25519-dalek` v2, `zeroize`, `base64`, `jsonschema`, `clap` 4, `thiserror`, `time` (or `jiff`), `url`.
- Online-only: `ureq` + `rustls` (no OpenSSL), HTML extraction crate, PDF extraction crate (best-effort; optional feature).
- Dev: `proptest`, `assert_cmd`, `predicates`, `tempfile`.
- CI tools: `cargo-deny`, `cargo-audit`, `dist`/cargo-dist, `cargo-cyclonedx`, `cosign`.
- Explicitly not used: async runtimes, `serde_yaml` (unmaintained), `OpenSSL`, `rust-anything` (an Evidex migration tool, not relevant here), Blood (see §18).

### 6.5 Repository layout

```
lexproof/
  Cargo.toml                  # workspace
  rust-toolchain.toml         # pinned stable, edition 2024
  crates/
    lexproof-core/
    lexproof-cli/
    lexproof-verify/
  spec/
    v0.1/
      *.schema.json
      README.md               # normative prose
      test-vectors/
        jcs/
        records/
        verify/
  packs/                      # optional local sample; real packs in registry repo
  docs/
    design/
    adr/
      0001-stack.md
      0002-record-format.md
      0003-threat-model.md
    cli.md
    non-claims.md
  .github/workflows/
  action.yml
  Cargo.lock
  deny.toml
  LICENSE                     # Apache-2.0 (code)
  LICENSE-SPEC                # CC-BY-4.0 (spec, docs)
  SECURITY.md
  CONTRIBUTING.md
  CITATION.cff
```

Registry repo:

```
lexproof-registry/
  packs/<pack>/<version>/     # release record + citations + reviews + tests digest
  keys/<key-id>.json          # public key records
  index.json                  # generated, committed
  site/                       # generated static site (or built in CI and deployed)
  README.md
  GOVERNANCE.md
```

---

## 7. Specification design (v0.1)

### 7.1 Conventions

| Item | Rule |
|---|---|
| Wire encoding | UTF-8 JSON only; canonical bytes are RFC 8785 JCS |
| Version field | `lexproof_version: "0.1"` on every record; `kind` names the record |
| Signatures | Ed25519 (RFC 8032); 64-byte signature, base64url without padding; public keys `ed25519:<base64url(32 bytes)>` |
| Domain separation | Signature message = ASCII domain prefix + `\n` + JCS(record without `signature`). Prefixes: `lexproof.citation.v1`, `lexproof.review.v1`, `lexproof.release.v1`, `lexproof.currency.v1`, `lexproof.key.v1` |
| Digests | SHA-256 hex, lowercase; `quote.sha256` over UTF-8 quote text exactly as stored; `source.content_sha256` over raw fetched bytes; release id = SHA-256(JCS(release without `signature`)) |
| IDs | Pack ids `[a-z0-9][a-z0-9-]{0,63}`; citation ids `[a-z0-9][a-z0-9._/-]{0,127}` unique in a pack; versions are SemVer |
| Timestamps | RFC 3339 UTC, `Z`, no fractional seconds (`2026-12-25T12:00:00Z`) |
| Numbers | Integers only in signed records except explicit schema-constrained metrics; no floats where avoidable |
| Unknown fields | Rejected by default in v0.1 schemas (`additionalProperties: false`) so a signed record cannot hide meaning |
| Keys and identity | Key record has name, role, jurisdiction, optional organisation/contact, `credentials: "self-attested"`; key id = first 16 hex bytes of SHA-256(`lexproof.key.v1\n` + public key bytes) |
| File names | `release.json`, `citations.json`, `reviews.json`, `keys.json`, optional `currency.json`; a release directory is self-contained |

### 7.2 Citation record

| Field | Meaning |
|---|---|
| `id` | Stable citation id in the pack (e.g. `eu-gdpr/art-13/para-1`) |
| `instrument` | `jurisdiction`, `title`, `official_id` (e.g. `CELEX:32016R0679`, ELI URI), optional `language` |
| `provision` | `article`, optional `paragraph`, `point`, `annex`, `language` |
| `quote` | `text` (exact), `language`, `sha256` (of UTF-8 text), optional `context_before` / `context_after` (short) |
| `source` | `url`, `retrieved_at`, `http_status`, `content_type`, `content_sha256`, `extraction` (`method`, `tool`, optional `page`, `anchor`), optional `snapshot` (local path/digest reference) |
| `match` | `type` (`exact` / `normalised` / `ocr`), `normalisation` (`lp-norm-v1`), `offset`, `occurrences` |
| `checked` | `by` (`tool`), `at`, `tool` + version |
| `notes` | Free text, optional |

**Normalisation `lp-norm-v1`** (published, versioned): Unicode NFKC; replace every run of Unicode whitespace with one U+0020; remove soft hyphens (U+00AD) and zero-width characters (U+200B–U+200D, U+FEFF); trim. Case is preserved. Diacritics are preserved. No stemming, no punctuation removal. Matching is exact substring containment of `norm(quote.text)` in `norm(extracted_text)`. Short quotes (< 40 normalised characters) produce a warning in the record and in verification output; they are allowed but flagged. If the source text is from OCR, `match.type` is `ocr` and the record must carry an OCR warning.

**What offline verification proves:** the quote text hashes to `quote.sha256`, the citation record is included in the signed release, and the recorded source snapshot digest (if supplied) matches. It does **not** prove the source is the official text unless the reviewer/source attestation is trusted. Online verification re-fetches the URL, compares the content hash, and reports `source_changed`, `source_unreachable`, or `unchanged` — it never rewrites a citation.

**Snapshots.** To allow offline re-checking of the quote against source text, a release may include a snapshot bundle (extracted text plus hash), stored outside the git repo by default (or in `snapshots/` if licence permits). Without a snapshot, offline verification is limited to internal consistency and the reviewer's signature; the verifier must say so.

### 7.3 Review record

| Field | Meaning |
|---|---|
| `pack`, `pack_version`, `pack_sha256` | The exact release being reviewed (release id) |
| `scope` | Non-empty list of rule ids and/or citation ids, or `"all"`; `scope_digest` optional |
| `reviewer` | `name`, `role`, `jurisdiction`, optional `organisation`, `key` (public key), `credentials: "self-attested"` |
| `decision` | `approved`, `approved_with_notes`, `rejected` |
| `notes` | Required for `approved_with_notes` and `rejected`; optional otherwise |
| `reviewed_at` | UTC timestamp |
| `signature` | `{ "alg": "Ed25519", "value": …, "domain": "lexproof.review.v1" }` |

Rules: a review covers only rules present in `scope`; `pack_sha256` must equal the release id; a signature made over a different digest or scope is invalid; if a key record is marked `revoked_at` earlier than `reviewed_at`, verification reports revoked; if later, verification reports a warning. The schema forbids claiming verified credentials.

### 7.4 Release manifest

| Field | Meaning |
|---|---|
| `pack`, `version` | Identity |
| `created_at` | UTC timestamp |
| `law` | `id`, `jurisdiction`, `title`, `status` (`draft`/`enacted`/`in_force`/`repealed`), `adopted_on`, `applies_from`, `repealed_on`, `checked_on`, `checked_by` (`computer`/`human`) |
| `digests` | `citations_sha256`, optional `tests_sha256` (no reviews digest: see ADR-0003) |
| `tests` | `suite`, `cases`, optional `metrics` (precision/recall), `digest` |
| `changelog` | Plain text |
| `licences` | `code`, `pack` |
| `compatibility` | `lexproof`, optional `evidex_pack_schema` |
| `signature` | Publisher key signature, domain `lexproof.release.v1` |

A release record has **no self-digest field**; its id is computed as SHA-256(JCS(release without `signature`)). The registry index records that id. One publisher key signs the release; reviewer keys sign review records.

### 7.5 Currency record

`pack`, `pack_version`, `checked_at`, `result` (`current` / `source_changed` / `unreachable` / `partial`), `sources[]` each with `url`, `prior_sha256`, `current_sha256`, `status` (`unchanged` / `changed` / `unreachable`), optional `note`, `tool`. A currency record is informational; verification flags a currency check older than a configurable window (default 180 days) as a warning, not a failure.

### 7.6 Key record

`key` (public key string), `name`, `role`, `jurisdiction`, optional `organisation`/`contact`, `created_at`, `revoked_at` (nullable), `credentials: "self-attested"`. Key id is derived, not asserted. The key record is published in the registry and inside the release for self-containment.

### 7.7 Verification levels and verdicts

| Check | What passes it |
|---|---|
| `schema` | Every record validates against the v0.1 schema |
| `digests` | Release id matches; citation/review/test digests match the listed files |
| `citations` | Every citation schema-valid; offline: quote hash matches and yes/no snapshot match; online (optional): source content hash matches or change reported |
| `review` | For each rule id in the release: covered by at least one valid `approved` or `approved_with_notes` review at this release id; signature verifies; key not revoked before review |
| `tests` | Declared tests digest matches the pack's tests record (if included) |
| `currency` | Currency record present and within window; no `source_changed` |
| `signature` | Release signature verifies against the embedded publisher key; key record present |

Verdicts: `VERIFIED` (no failures, no warnings), `VERIFIED WITH WARNINGS` (no failures, warnings listed), `INVALID` (one or more failures). Exit codes: `0` verified, `3` verified with warnings, `1` invalid, `2` usage/IO error, `4` network unavailable on an online command.

### 7.8 Versioning

Pre-1.0: `lexproof_version` is `0.1`, `0.2`, …; breaking schema changes bump the minor number with a written migration note. A release pins the schema version it validates against. After 1.0, SemVer applies to the spec and schemas, and old versions remain valid indefinitely (verifier supports all published versions).

---

## 8. CLI design

### 8.1 Commands (v0.1)

```
lexproof keygen --name NAME --role ROLE --jurisdiction XX [--out key.json]
lexproof key id KEY                  # fingerprint + key id
lexproof cite add URL --id ID --provision PROV --quote-file FILE [--language LANG]
                  [--snapshot FILE] [--extract html|pdf|text|manual] [--json]
lexproof cite check [--online] [--json]
lexproof cite list
lexproof review sign --pack DIR --key KEY.json --scope RULES --decision approved|approved_with_notes|rejected
                  [--notes TEXT] [--json]
lexproof pack build --pack DIR [--json]
lexproof pack verify [PATH] [--strict] [--max-currency-days 180] [--json]
lexproof pack diff OLD NEW [--json]
lexproof currency check --pack DIR --online [--json]
lexproof registry build --packs DIR --out DIST [--json]
lexproof registry search QUERY [--json]
lexproof-verify PATH [--json]       # minimal binary, offline only
```

### 8.2 Behaviour rules

- Online commands are explicit (`--online`, `cite add`); all others never open a socket. A test runs every command under a network blocker.
- Every command supports `--json` with a stable envelope: `{"ok": true|false, "command": "...", "data": {...}, "warnings": [...], "errors": [...]}`.
- Human output is plain English, one line per check plus a summary; no ANSI colour when not a TTY.
- `pack verify` defaults to the current directory if it contains `release.json`; otherwise takes a path or a release directory in the registry.
- `--strict` turns warnings into failures (exit 1), used by registry CI and release gates.
- Errors name the file, record id and field; never print secret key material.
- `review sign` prints a short human summary (pack, version, release id, scope, decision, date, key id) and requires `--yes` or a `y` confirmation before signing.
- Key handling: `keygen` writes private key encrypted with a passphrase (PKCS#8 EncryptedPrivateKeyInfo) by default; `--no-passphrase` requires `--i-know-what-i-am-doing` and writes with 0600 permissions; public key is written as a key record. Keys can be supplied by `--key` or `LEXPROOF_KEY`.

### 8.3 Author and verifier flows

```sh
# author
lexproof keygen --name "A. Reviewer" --role "Data protection lawyer" --jurisdiction EU --out reviewer.json
lexproof cite add https://eur-lex.europa.eu/eli/reg/2016/679/oj \
  --id eu-gdpr/art-13/para-1 --provision "article=13,paragraph=1" --quote-file art13.txt
lexproof cite check
lexproof review sign --pack eu-gdpr --key reviewer.json --scope "eu-gdpr-13" --decision approved
lexproof pack verify --strict
lexproof pack build --pack eu-gdpr
# verifier
lexproof-verify path/to/eu-gdpr@0.2.0
```

---

## 9. Registry and governance

### 9.1 Repository and index

- `packs/<pack>/<version>/release.json`, `citations.json`, `reviews.json` (optional `tests.json`, `snapshots/` if permitted).
- `keys/<key-id>.json`.
- `index.json` generated by `lexproof registry build`: array of entries with `pack`, `version`, `release_id`, `law`, `status`, `created_at`, `reviewed` (count + signer names), `currency`, `digests`, `path`.
- `site/` generated static pages: list, pack page, release page, key page. No JavaScript required to read; optional client-side search later.

### 9.2 CI and badges

On every PR, CI runs `lexproof pack verify --strict --json` from a clean checkout with a pinned release of the CLI. Required checks: schema, signatures, digests, review coverage, tests digest, currency window. A pack page shows only mechanical badges:

- `citations-verified` (n/n)
- `review-signed` (names, dates, self-attested credentials)
- `tests-pass` (digest present)
- `currency: current / source changed / stale`
- `draft law` (if `law.status` is draft)

It never shows "compliant", "certified" or "approved by Law to Code". Reviewer names are shown because they signed; the registry's role is hosting, not endorsement.

### 9.3 Governance

- Registry maintainers check mechanics only; content disputes are linked from the pack page to a public issue.
- Takedown: a maintainer may remove a release (kept in git history) for licence/privacy/legal reasons; a `yanked` flag in the index.
- Pack naming: unique pack id per instrument; disputes resolved in favour of the official instrument name; aliases listed in metadata.
- Versioning: immutable releases; corrections require a new version.
- Code of conduct and moderation policy; no accounts; contributions are PRs with signed-off commits.
- Later: a separate governance charter and advisory group for the spec (v1.0), not needed for v0.1.

### 9.4 Hosting

Static deploy on Cloudflare Pages (matches lawtocode.org) under `lawtocode.org/lexproof` or `lexproof.org` if acquired. Builds run in GitHub Actions; no server, no database. The generated JSON is the API.

---

## 10. Evidex integration

### 10.1 Current state

- Evidex is Python-first (`src/evidex/`, Python ≥ 3.10) with a Rust port in progress: waves 0–8 using rust-anything 6.3.0, `rust/app` as the whole-app front door, `core-data-rs` etc. ADR-028 keeps user YAML parsing in Python and embeds bundled catalogues in Rust.
- Evidex has the pack schema, citation status, `signoff.md`, `pack-currency.md`, `law-status.md`, `bundle`/`verify`, and the HireFlow benchmark.

### 10.2 Contract

- Lexproof is a separate Cargo workspace (`Lexproof` repo) publishing `lexproof-core`; Evidex depends on it (path while co-developing, then git tag or crates.io).
- `evidex pack export` (Rust, in `rust/app` or a companion crate) reads the installed pack YAML/Rego and emits `citations.json` + `release.json` (and copies existing review records).
- `evidex bundle` embeds the release directory under `lexproof/` inside the bundle; the bundle manifest records the release id.
- `evidex verify` calls `lexproof_core::verify_release` on the embedded directory and folds the result into its report; `evidex doctor` prints a short trust line: citations verified, review signer and date, currency status.
- `evidex run` / CI: fail or warn according to a config flag (`--require-lexproof`), default warn in v0.1.

### 10.3 Canonicalisation boundary

Evidex's `canon-rs` reproduces Python `json.dumps` bytes for internal report/bundle hashes. Lexproof's public records use RFC 8785 JCS. **These are different on purpose**; keep `canon-rs` untouched. Do not reuse Evidex's `canonical_bytes` for Lexproof signatures. A bridged record's digest is the SHA-256 of JCS bytes and is stored in the release.

### 10.4 Transition during the Python era

While Python Evidex is still the primary CLI, avoid reimplementing signing/JCS in Python:

- Python code may write citation records (plain JSON) and embed the release directory.
- Verification shells out to `lexproof verify --json` when present, and reports "lexproof not installed" otherwise.
- Once `rust/app` is the front door, call the crate directly and remove the subprocess.

### 10.5 Integration tasks

| Task | Where | Done when |
|---|---|---|
| Publish `lexproof-core` 0.1 | Lexproof | crates.io + tag |
| `evidex pack export` | Evidex Rust | `eu-gdpr` emits valid release directory |
| Embed in bundle | Evidex Rust | `evidex bundle` output contains `lexproof/` |
| Verify | Evidex Rust | `evidex verify` reports lexproof verdict |
| Doctor display | Evidex Rust | trust line shown |
| Python shell-out (temporary) | Evidex Python | falls back cleanly when binary absent |

---

## 11. Security and threat model

### 11.1 Assets and adversaries

Assets: integrity of quotes and records; authenticity of review signatures; correctness of verification verdicts; reviewer identity and key material; availability offline; user privacy.

Adversaries: malicious pack author; compromised reviewer/publisher key; attacker with a PR to the registry; supply-chain attacker (crate or release); hostile source file (PDF/HTML bomb); network attacker/man-in-the-middle; curious host (registry/site); malicious pack that tries to exploit the verifier.

### 11.2 Threat table

| Threat | Mitigation | Residual |
|---|---|---|
| Quote altered after review | Quote hash + release digest + review over release id; verifier recomputes | If both quote and review forged by a valid key, signature cannot help — identity is the trust anchor |
| Review copied to a different version/scope | Review binds `pack_version`, `pack_sha256`, explicit `scope`; verifier checks coverage | — |
| Fake or revoked reviewer key | Key records published; `revoked_at` checked; verifier prints key id, reviewer name, self-attested credentials | Self-attested identity can be stolen; no bar registry lookup |
| Registry tampering | Git signed commits/tags, branch protection; CI re-verifies; consumers verify locally; release ids are hashes | Git host compromise before signatures are checked; future transparency log |
| Malicious pack/JSON | JSON only; strict schema (`additionalProperties:false`); size/depth/string limits; no code execution; no YAML parsing; fuzz targets | Parser bugs in dependencies; pin and audit |
| Hostile source (PDF/HTML) | Fetch size cap; extraction in-process with limits; manual snapshot fallback; extraction marked `ocr`/`manual`; never execute source | Extraction library bugs; optional feature can be disabled |
| Network MITM on `--online` | TLS via rustls + webpki roots; URL recorded; content hash compared; failure reported as unreachable, never as unchanged | Compromised endpoint; reviewer can verify with independent copy |
| Supply chain (crates/releases) | Cargo.lock; `cargo-deny`; `cargo-audit`; pinned toolchain; signed releases + SBOM + checksums; no build scripts in our crates | Upstream crate compromise; keep dependency tree small |
| Key loss / compromise | Passphrase-encrypted key by default; keys never in git; revocation flag; new key + new review possible | Old signatures remain valid until revocation is published |
| Replay / cross-protocol signature | Domain-separated prefixes per record kind; version in prefix | — |
| Metadata/privacy leak | No telemetry; network only on explicit online commands; reviewer contact optional; static site | Registry host sees git traffic; no runtime data |
| DoS via huge pack | Caps on records, quote length, file size; `--max-*` overrides; fail closed | — |

### 11.3 What signatures do and do not prove

They prove that the holder of a given private key signed a given canonical byte string on a given record. They do not prove the signer's identity, qualification, good faith, or that the source is official or in force. Every verifier output repeats this in one line; `docs/non-claims.md` says it in full.

### 11.4 Incident response

`SECURITY.md` with private reporting; advisories for `lexproof`; ability to yank registry entries; documented key-revocation procedure; post-incident notes published.

---

## 12. Interoperability and standards

- **Canonicalisation:** RFC 8785 JCS; test against RFC 8785 Appendix B vectors plus our own.
- **Signatures:** Ed25519 (RFC 8032). Future: DSSE envelope (`application/vnd.dsse+json`) and in-toto Statement wrapper (`https://in-toto.io/Statement/v1`) as exports, not replacements.
- **Anchoring (later):** Sigstore/Rekor entry for release digests; RFC 3161 timestamp; SCITT receipts. Never required for offline verification.
- **Identifiers:** official instrument ids (CELEX, ELI) recorded as-is; no attempt to mint a canonical law identifier in v0.1.
- **Schemas:** JSON Schema 2020-12, published with stable `$id` URLs under `lawtocode.org/lexproof/schema/0.1/...` or raw GitHub URLs pinned by digest.
- **Media types (proposal):** `application/vnd.lexproof.release.v1+json`, `.citation.v1+json`, `.review.v1+json`, `.currency.v1+json`.
- **Adjacent standards:** align field names with Evidence Ledger Schema (quote hash, provenance) where cheap; track IETF `draft-sato-soos-cap-rrs` and be ready to provide an implementation/profile; emit `in-toto` attestations later so supply-chain tooling (cosign, slsa-verifier) can consume.
- **Conformance kit:** `spec/v0.1/test-vectors/` with positive and negative cases; a second small voter implementation (Python or JS) in CI ensures the vectors are not Rust-specific.

---

## 13. Quality, testing, CI/CD and release

### 13.1 Test layers

| Layer | What |
|---|---|
| Unit | Record parsing, JCS golden bytes, hashing, signature verify, normalisation (`lp-norm-v1`), exit codes |
| Golden vectors | `spec/v0.1/test-vectors/`: JCS vectors, record digests, signatures, tampered records, scope mismatches, revoked keys, stale currency |
| Integration | CLI end-to-end on temp packs: add → build → sign → verify → diff; online commands against local test server |
| Property | `proptest`: JCS round-trip, normalisation idempotence, verifier never accepts mutations |
| Fuzz | `cargo-fuzz` targets for record parser and verifier (nightly CI job, time-boxed) |
| Manual | Fresh-machine offline verify; no-network test; lawyer-usability walkthrough; Windows/macOS smoke |
| Cross-check | Independent Python verifier for vectors (stretch) |

### 13.2 CI

Jobs on push/PR: `fmt`, `clippy -D warnings`, `test` (Linux/macOS/Windows), `msrv`, `cargo-deny`, `cargo-audit`, `build --release --locked` (x86_64/aarch64 Linux glibc+musl, macOS, Windows), docs build, registry verify (for registry repo), no-network test.

### 13.3 Release

- `dist`/cargo-dist generated installers and archives; GitHub Release with sha256 checksums; Sigstore/cosign signature; CycloneDX SBOM; provenance attestation; `cargo install --locked lexproof-cli` documented.
- Version tags protected; `CHANGELOG.md`; `CITATION.cff`.
- v0.1.0 definition of done: all FR/NFR met; CI green on all platforms; docs complete; registry live with `eu-gdpr`; Evidex verify shows verdict; one external reviewer signature or a documented dry run with a test key; security review note.

---

## 14. Delivery plan

### 14.1 Phases and estimates

| Phase | Work | Effort | Exit criterion |
|---|---|---:|---|
| 0. Decisions | Name check, scope freeze, ADR-0001 stack, repo/licences, threat model draft | 1–2 d | Owner signs decisions in §18 |
| 1. Core & spec | Workspace, records, schemas, JCS, Ed25519, test vectors | 4–5 d | `cargo test` green; vectors pass; spec v0.1 written |
| 2. CLI & citations | `keygen`, `cite add/check`, extraction, snapshots, `pack build/verify/diff`, exit codes | 5–6 d | US-01, 02, 04, 05 pass on `eu-gdpr` |
| 3. Reviews & Evidex | `review sign`, key records, `pack export`, bundle embed, verify/doctor integration | 3–4 d | `evidex verify` prints Lexproof verdict |
| 4. Registry & Action | registry build, static site, CI, GitHub Action, deploy | 3–4 d | `eu-gdpr` entry live and verified by CI |
| 5. Hardening & launch | docs, threat model, CI matrix, release artefacts, Khmer/English scaffold, launch note | 4–5 d | v0.1.0 release; success criteria met |
| **Total** | | **~25 d** | |

### 14.2 Six-week schedule

| Week | Deliverables |
|---|---|
| 0 (days 1–2) | Decisions; repo created; ADR-0001; spec skeleton; CI skeleton |
| 1 | `lexproof-core`: records, JSON Schemas, JCS, digests, Ed25519; test vectors; CLI skeleton |
| 2 | Citation commands + extraction + snapshots; `pack build/verify/diff`; exit codes; JSON output |
| 3 | `review sign`, key records; `evidex pack export`; bundle embed; `evidex verify`/`doctor`; temp Python shell-out |
| 4 | Registry builder, index, static pages; registry repo + CI; GitHub Action; Cloudflare Pages deploy |
| 5 | Threat model + security tests; docs; release pipeline (dist, SBOM, cosign); Khmer/English pack scaffold |
| 6 | v0.1.0 release; research note + launch post; outreach; first external review signature |

### 14.3 Roles

- **Owner (Koemchheng):** decisions, legal framing, reviewer recruitment, first non-EU pack text.
- **Pi:** implementation, tests, docs drafts, registry, CI.
- **Reviewing lawyers:** independent review records; no code.
- **Maintainer (shared):** PR review for the registry; mechanical only.

### 14.4 Checkpoints

- End of day 2: decisions signed, spec outline approved.
- End of week 2: verifier works on hand-made records; demo to owner.
- End of week 4: `eu-gdpr` pack verifies in registry CI.
- End of week 6: release + research note ready.

---

## 15. Risks and mitigations

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Scope creep into scanner/engine | Medium | Schedule | Non-goals in §3; any new check goes to a backlog with owner approval |
| Low adoption of a new format | Medium | Impact | Export to in-toto/DSSE later; talk to law-as-code projects; make one-author value immediate; publish real records |
| Reviewer UX too technical | Medium | Review coverage | v0.1 guided CLI + sample key; v0.2 browser signer (WASM); test with a real lawyer |
| Source extraction brittle (PDFs, OCR, gazettes) | High | Quality | Manual snapshot path always works; mark `ocr`/`manual`; page anchors; ship no adapter without tests |
| Key loss / impersonation | Medium | Trust | Passphrase-encrypted keys; published key records; revocation flag; fingerprint display |
| Evidex migration coupling | Medium | Schedule | Lexproof core independent; Python shell-out fallback; no changes to `canon-rs` |
| Name/trademark conflict | Medium | Legal | Check earlier; alternatives listed; rename before public release |
| Supply-chain incident | Low | High | Small dep tree, locked, denied, audited, signed releases, SBOM |
| Bus factor | Medium | Sustainability | Docs, ADRs, vectors; second maintainer/advisor; simple stack |
| Legal liability for "reviewed" badge | Medium | Legal | Non-claims, self-attested label, no endorsement, name only the signer, terms of registry |
| Official text copyright / reuse | Medium | Legal | Quotes + hashes only by default; snapshots opt-in outside repo; respect source terms |

---

## 16. Legal, licensing and privacy

- **Licences:** code Apache-2.0 (patent grant, familiar to companies); spec, docs and packs CC-BY-4.0; registry metadata CC-BY-4.0; `NOTICE` file explains.
- **No legal advice:** every README, CLI `--help`, report and site footer says: evidence for a human to check; not legal advice; not a certification.
- **Reviewer claims:** credentials are expressly self-attested; the schema reserves a future field for verified credentials; no bar-registry checks in v0.1.
- **Personal data:** reviewer name, role, jurisdiction, optional organisation/contact, public key, timestamps. Consent taken when signing; a reviewer can ask for a key's display record to be updated/removed; signatures remain (immutable evidence). No analytics, no cookies on the static site. A short privacy notice covers registry data (controller: Law to Code; purpose: hosting the public record; legal basis: legitimate interest/consent; retention: public record).
- **Copyright:** citation records store quote text (short excerpts needed for verification) and hashes; full official texts are not redistributed; snapshots are optional and stored outside the repo unless the licence allows; source URLs and retrieval dates recorded.
- **Export/ cryptography:** Ed25519 signing is not encryption; standard open-source cryptography; check any local export rules before shipping releases.
- **Terms for registry contributors:** warrant they have the right to contribute the text; licence CC-BY-4.0; no confidential material; maintainers may remove entries.

---

## 17. Success metrics

| Horizon | Metric | Target |
|---|---|---|
| v0.1 (week 6) | Registry entries | 1 (`eu-gdpr`) + 1 draft non-EU scaffold |
| | Signed review records | 1 real (or documented dry run) |
| | Evidex integration | `evidex verify` shows Lexproof verdict |
| | Cross-implementation | independent Python verifier passes test vectors |
| | Release quality | all platform builds, SBOM, signed release, CI green |
| 3 months | Packs in registry | 5+ |
| | Packs with signed review | 3+ |
| | External contributors | 2+ |
| | Tool consumers | 2+ (Evidex + one) |
| | GitHub stars / mentions | baseline, monitored |
| 12 months | Packs / jurisdictions | 15+ packs across 6+ jurisdictions |
| | Reviewers with published keys | 5+ |
| | Spec | v1.0 or 0.4 with DSSE export |
| | Independent implementations | 2+ (e.g. Python verifier, JS browser verifier) |

---

## 18. Open questions and decisions needed

| # | Question | Recommendation |
|---|---|---|
| 1 | Name and trademark | **Lexproof**; alternatives Citechain, Ruleproof, Packproof, OpenLawPacks; check before public release |
| 2 | Repo names/home | `Law-To-Code/lexproof` + `Law-To-Code/lexproof-registry`; move to an org later if governance grows |
| 3 | Signed wire format | JSON only in v0.1; no YAML in the trust path; authoring helpers later |
| 4 | Reviewer identity | Named human key, self-attested credentials, public display; no anonymous "reviewed" |
| 5 | Evidex dependency | `lexproof-core` crate in Evidex Rust app; Python shell-out only during transition |
| 6 | First non-EU pack | Cambodia draft PDPL (Evidex supports draft status; research already points there) |
| 7 | Release manifest signed by | Both publisher key and reviewer keys (v0.1); one publisher key per pack |
| 8 | Registry hosting | Cloudflare Pages under `lawtocode.org/lexproof` (or a domain if purchased) |
| 9 | Browser signer | Not in v0.1; v0.2 WASM if lawyers find the CLI hard (test with one first) |
| 10 | Evidex integration priority | `pack export` + `verify` in week 3; do not block Evidex release |

**Questions about Blood:** not used in Lexproof v0.1. Revisit only for an experimental WASM verifier once it has a stable spec, cryptographic crates and audits (see deep-dive §).

---

## Appendix A — v0.1 record examples

**Citation record**

```json
{
  "lexproof_version": "0.1",
  "kind": "citation",
  "id": "eu-gdpr/art-13/para-1",
  "instrument": {
    "jurisdiction": "EU",
    "title": "Regulation (EU) 2016/679 (General Data Protection Regulation)",
    "official_id": "CELEX:32016R0679",
    "language": "en"
  },
  "provision": { "article": "13", "paragraph": "1", "language": "en" },
  "quote": {
    "text": "Where personal data relating to a data subject are collected from the data subject, the controller shall, at the time when personal data are obtained, provide the data subject with all of the following information:",
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "language": "en"
  },
  "source": {
    "url": "https://eur-lex.europa.eu/eli/reg/2016/679/oj",
    "retrieved_at": "2026-12-25T10:00:00Z",
    "http_status": 200,
    "content_type": "text/html",
    "content_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
    "extraction": { "method": "html_text", "tool": "lexproof-extract 0.1.0" }
  },
  "match": {
    "type": "exact",
    "normalisation": "lp-norm-v1",
    "offset": 12345,
    "occurrences": 1
  },
  "checked": { "by": "tool", "at": "2026-12-25T10:00:05Z", "tool": "lexproof 0.1.0" },
  "notes": ""
}
```

**Review record**

```json
{
  "lexproof_version": "0.1",
  "kind": "review",
  "id": "eu-gdpr@0.2.0/review/1",
  "pack": "eu-gdpr",
  "pack_version": "0.2.0",
  "pack_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "scope": ["eu-gdpr-5-1-e", "eu-gdpr-13", "eu-gdpr-22", "eu-gdpr-32", "eu-gdpr-44-46"],
  "decision": "approved_with_notes",
  "notes": "Art 13 quote is the chapeau only; the list items are referenced by the rule.",
  "reviewer": {
    "name": "—",
    "role": "Data protection lawyer",
    "jurisdiction": "EU",
    "organisation": "—",
    "key": "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "credentials": "self-attested"
  },
  "reviewed_at": "2026-12-25T12:00:00Z",
  "signature": {
    "alg": "Ed25519",
    "domain": "lexproof.review.v1",
    "value": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
  }
}
```

**Release record (id is computed, not stored)**

```json
{
  "lexproof_version": "0.1",
  "kind": "release",
  "pack": "eu-gdpr",
  "version": "0.2.0",
  "created_at": "2026-12-25T12:05:00Z",
  "law": {
    "id": "eu-gdpr",
    "jurisdiction": "EU",
    "title": "Regulation (EU) 2016/679 (GDPR)",
    "status": "in_force",
    "adopted_on": "2016-04-27",
    "applies_from": "2018-05-25",
    "repealed_on": null,
    "checked_on": "2026-12-18",
    "checked_by": "computer"
  },
  "digests": {
    "citations_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
    "tests_sha256": "0000000000000000000000000000000000000000000000000000000000000000"
  },
  "tests": { "suite": "benchmark/hireflow", "cases": 29, "digest": "0000000000000000000000000000000000000000000000000000000000000000" },
  "changelog": "Initial Lexproof release of the GDPR pack.",
  "licences": { "code": "Apache-2.0", "pack": "CC-BY-4.0" },
  "compatibility": { "lexproof": "0.1", "evidex_pack_schema": "1" },
  "signature": { "alg": "Ed25519", "domain": "lexproof.release.v1", "value": "…" }
}
```

**Currency record**

```json
{
  "lexproof_version": "0.1",
  "kind": "currency",
  "pack": "eu-gdpr",
  "pack_version": "0.2.0",
  "checked_at": "2027-01-15T09:00:00Z",
  "result": "current",
  "sources": [
    { "url": "https://eur-lex.europa.eu/eli/reg/2016/679/oj", "prior_sha256": "…", "current_sha256": "…", "status": "unchanged" }
  ],
  "tool": "lexproof 0.1.0"
}
```

**Key record**

```json
{
  "lexproof_version": "0.1",
  "kind": "key",
  "key": "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  "name": "A. Reviewer",
  "role": "Data protection lawyer",
  "jurisdiction": "EU",
  "organisation": "—",
  "contact": "—",
  "created_at": "2026-12-25T11:00:00Z",
  "revoked_at": null,
  "credentials": "self-attested"
}
```

---

## Appendix B — CLI tree

```
lexproof
├── keygen
├── key id
├── cite add | check | list
├── review sign
├── pack build | verify | diff
├── currency check
└── registry build | search
lexproof-verify <path>
```

## Appendix C — Rust dependencies (v0.1)

| Purpose | Crate | Notes |
|---|---|---|
| Serialisation | `serde`, `serde_json` | Strict, unknown fields rejected |
| Canonical JSON | `serde_jcs` | RFC 8785; pin and test against RFC vectors |
| Hashing | `sha2`, `hex`/`base64` | SHA-256 |
| Signatures | `ed25519-dalek` v2 (+ `rand_core`) | Pure Rust; verify strict |
| Secret hygiene | `zeroize` | Keys zeroized on drop |
| Schema validation | `jsonschema` | Draft 2020-12 |
| CLI | `clap` 4 (derive) | Subcommands, `--json` |
| Errors | `thiserror`, `anyhow` | Library vs binary |
| Time | `time` (or `jiff`) | RFC 3339 UTC |
| URLs | `url` | Source URL validation |
| Online fetch (feature) | `ureq`, `rustls` | Blocking, small, no OpenSSL |
| HTML extraction (feature) | a maintained HTML-to-text crate | Cap size/depth |
| PDF extraction (feature) | a maintained PDF text crate | Mark `ocr`/best-effort |
| Templates | small HTML escape crate or hand-written | Static pages |
| Dev/test | `proptest`, `assert_cmd`, `predicates`, `tempfile` | Property, CLI, fixtures |

## Appendix D — Glossary

- **Law pack** — a set of rules, citations, tests and metadata for one law (Evidex pack model).
- **Citation record** — a verifiable record of one quote from an official source.
- **Review record** — a reviewer's signed statement about a pack version and scope.
- **Release record** — the signed manifest and hashes of a pack version.
- **Currency record** — the last known check that the law source has or has not changed.
- **JCS** — RFC 8785 JSON Canonicalization Scheme.
- **Key id** — derived fingerprint of an Ed25519 public key.
- **Registry** — git-backed static index of packs, releases and keys.

## Appendix E — References

- Evidex repository (private): `https://github.com/Law-To-Code/Evidex` — README, `docs/roadmap.md`, `docs/crosswalks.md`, `docs/law-status.md`, `rust/README.md`, `rust/DECISIONS.md` (ADR-028).
- Law to Code: https://lawtocode.org · https://lawtocode.org/llms.txt
- RFC 8785 (JCS): https://www.rfc-editor.org/rfc/rfc8785
- Ed25519 (RFC 8032): https://www.rfc-editor.org/rfc/rfc8032
- JSON Schema 2020-12: https://json-schema.org/draft/2020-12/release-notes
- Evidence Ledger Schema: https://github.com/matthiaskloft/evidence-ledger-schema
- legalise: https://github.com/b1rdmania/legalise
- IETF draft `draft-sato-soos-cap-rrs-04`: https://ietf.org/archive/id/draft-sato-soos-cap-rrs-04.txt
- Secruna counsel audit trail: https://docs.secruna.com/engineering/counsel-audit-trail
- Legalize: https://legalize.dev/about · LawVM: https://github.com/eliask/lawvm · emendrix: https://github.com/emendrix/emendrix
- OpenComplAI: https://github.com/Opencomplai/opencomplai · airblackbox: https://github.com/airblackbox/gateway · GOPAL: https://github.com/Principled-Evolution/gopal
- Microsoft agent-governance-toolkit: https://github.com/microsoft/agent-governance-toolkit · OWASP MCP Governance: https://github.com/owasp/owasp-mcp-governance-and-risk-project
- Cambodia draft PDPL status: https://utamapartners.com/data-protection-law-cambodia.html
- Blood language: https://blood-lang.org (repo created 12 Dec 2026; compiler/docs still landing)
