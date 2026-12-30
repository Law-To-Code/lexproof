# Lexproof registry

A Lexproof registry is a directory of releases plus a generated static site and `index.json`.
It has no server, no database, no JavaScript and no telemetry.

## Build

```sh
lexproof registry build --packs registry-src --out public
lexproof registry build --packs registry-src --out public --json
```

### Input layout

```
registry-src/
  packs/
    <pack>/<version>/
      release.json
      citations.json
      reviews.json
      keys.json
      currency.json       # optional
  keys/
    <key-id>.json         # optional top-level key records (accepted and merged for verification)
```

- Every directory under `packs/<pack>/<version>/` is treated as a release directory.
- Releases are processed in ascending order of pack, then version.
- Top-level `keys/*.json` records are merged into each release's key set for verification
  (a reviewer or publisher key may live there instead of in the release's `keys.json`).
- If a release cannot be loaded, the build does not crash: it emits an `invalid` entry with
  the load error in `checks` (`name: "load"`, `status: "fail"`).

### Outputs

- `index.json` — machine-readable index; stable `lexproof_version: "0.1"`.
- `index.html` — static table with status badges and links to each release page.
- `packs/<pack>/<version>/index.html` — release detail page.

### `index.json`

| Field | Meaning |
|---|---|
| `lexproof_version` | Record format version (`0.1`) |
| `generated_at` | RFC 3339 UTC build time |
| `entries[]` | One entry per release directory, sorted by pack then version |
| `entries[].pack`, `version` | Directory names |
| `entries[].path` | `packs/<pack>/<version>` |
| `entries[].release_id` | SHA-256 release id, or `null` when unavailable |
| `entries[].law` | `{id, jurisdiction, title, status, adopted_on?, applies_from?}` or `null` |
| `entries[].created_at` | Release `created_at`, or `null` |
| `entries[].citations` | Number of citation records |
| `entries[].reviews` | `{count, approvals, signers[]}` |
| `entries[].reviews.signers[]` | `{name, role, jurisdiction, key, decision, scope, reviewed_at}` for valid approvals only |
| `entries[].currency` | `{result, checked_at}` when a currency record is present, else `null` |
| `entries[].verdict` | `verified`, `verified_with_warnings` or `invalid` |
| `entries[].warnings` | Number of warning messages across checks |
| `entries[].failures` | Number of failure messages across checks |
| `entries[].checks[]` | `{name, status, messages[]}` summaries |

A "valid approval" is a review with decision `approved` or `approved_with_notes` whose schema
validates, whose pack/version/release id match, whose Ed25519 signature verifies, and whose
reviewer key record exists and was not revoked before `reviewed_at`.

`--json` prints a summary of the build:

```json
{
  "entries": 3,
  "verified": 1,
  "verified_with_warnings": 1,
  "invalid": 1,
  "out": "public"
}
```

### HTML pages

All dynamic text (including attributes) is HTML-escaped. Pages contain no JavaScript.

- **Index page:** table with verdict and draft badges, approval counts, currency and links.
- **Release page:**
  - pack@version, law title/jurisdiction/status, with a prominent warning when the law status is
    `draft`;
  - release id, verdict and every check with its messages;
  - citations table: id, provision, quote excerpt, source link, match type, truncated quote and
    source SHA-256;
  - reviews table: reviewer name, role, jurisdiction, credentials label (`self-attested`),
    decision, scope, reviewed at, public key;
  - footer: `Evidence for a human to check. Not legal advice, not a certification.`

## Search

```sh
lexproof registry search gdpr
lexproof registry search "data protection" --index public/index.json
lexproof registry search EU --json
```

- Case-insensitive substring match over `pack`, `version`, law `title`, `jurisdiction`, `status`
  and reviewer names.
- Default index path is `index.json` in the current directory.
- `--json` prints the matching entries as a JSON array.
- A missing or unreadable index is an error (exit code 2).

## GitHub Action

The repository root contains a composite action (`action.yml`).

| Input | Required | Default | Meaning |
|---|---|---|---|
| `path` | yes | — | Release directory or `release.json` to verify |
| `strict` | no | `true` | Treat warnings as failures (`--strict`) |

| Output | Meaning |
|---|---|
| `verdict` | `verified`, `verified_with_warnings` or `invalid` |
| `release-id` | Release id, or empty when it cannot be computed |

The action:

1. uses `lexproof` from `PATH` if present, otherwise runs
   `cargo install --locked --path "$GITHUB_ACTION_PATH/crates/lexproof-cli"`;
2. runs `lexproof pack verify "$INPUT_PATH" --strict --json` (or without `--strict` when
   `strict: false`);
3. parses the JSON with `python3` and writes `verdict` and `release-id` to `$GITHUB_OUTPUT`;
4. preserves the verify exit code (0 verified, 3 warnings without strict, 1 invalid, 2 error).

Requirements on the runner: Rust toolchain when `lexproof` is not already installed (for the
install step), and `python3` (available on GitHub-hosted runners). Verification itself is offline.

Example workflow (add this to `.github/workflows/verify.yml` in your repository):

```yaml
name: Verify law pack

on:
  push:
  pull_request:

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - uses: Law-To-Code/lexproof@main
        id: lexproof
        with:
          path: packs/eu-gdpr/0.1.0
          strict: true
      - name: Show result
        run: |
          echo "verdict: ${{ steps.lexproof.outputs.verdict }}"
          echo "release id: ${{ steps.lexproof.outputs.release-id }}"
```
