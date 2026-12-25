# kh-pdpl — Draft Law on Personal Data Protection (Cambodia)

**សេចក្តីព្រាងច្បាប់ស្ដីពីកិច្ចការពារទិន្នន័យបុគ្គលនៃព្រះរាជាណាចក្រកម្ពុជា**

> **Status: scaffold only.** This pack is not law, not legal advice, and contains no executable
> rules, no review and no signature. The instrument it points at is a **draft** and is **not
> enacted**. Do not rely on it for compliance or advice.

## What this is

A Lexproof pack scaffold for Cambodia's draft Law on Personal Data Protection (draft dated
**31 July 2026**, presented at the MPTC validation workshop on **5 August 2026**, not enacted).
It records:

- the five obligation areas the pack will cover (placeholder rule ids only);
- five short English quotes from the draft, each with a quote hash, source URL and verification
  metadata;
- the draft status and the official-sources trail.

It does **not** contain rule logic (Rego or otherwise), tests, a benchmark, a named lawyer's
review record, or a signed release.

## Draft status and sources (retrieved 25 December 2026)

Cambodia has no comprehensive personal data protection law in force. The Ministry of Post and
Telecommunications (MPTC) held a validation workshop on the draft on 5 August 2026; no
enactment date has been announced. The source links:

- MPTC release (5 August 2026):
  <https://mptc.gov.kh/en/2026/08/ministry-of-post-and-telecommunications-holds-validation-workshop-on-the-draft-law-on-personal-data-protection>
- English text — OD Mekong Datahub / Open Development Cambodia,
  *Draft law on personal data protection [English]* (unofficial translation, "Version dated
  31 July 2026"; PDF, 529,644 bytes per CKAN metadata):
  <https://data.opendevelopmentcambodia.net/en/dataset/07874915-c3ca-49fb-8c82-330007244f70/resource/86615fc7-8c2d-448b-a150-24d076875f1a/download/draft_law_on_personal_data_protection_eng__00.00.2026.pdf.pdf>
- Khmer text — OD Mekong Datahub / Open Development Cambodia,
  *Draft law on personal data protection [Khmer]* (PDF, 619,411 bytes per CKAN metadata):
  <https://data.opendevelopmentcambodia.net/en/dataset/07874915-c3ca-49fb-8c82-330007244f70/resource/2a33e91d-48f6-44ed-9a51-bd539da11c4b/download/draft_law_on_personal_data_protection_kh__00.00.2026.pdf.pdf>
- Dataset page: <https://data.opendevelopmentcambodia.net/en/laws_record/draft-personal-data-protection-law>

The Khmer title line above is from the dataset title (OD Mekong Datahub). Quotes in
`citations.json` are **English only** (see below).

## Files

| File | What it contains |
|---|---|
| `pack.json` | Release metadata for `lexproof pack build`: pack id `kh-pdpl`, version `0.1.0-draft`, law status `draft`, five placeholder rule ids, licences and compatibility. No `adopted_on` (a draft has none). |
| `citations.json` | Five citation records (Lexproof v0.1): Art. 11 (consent), Art. 22 (data subject rights), Art. 25 (DPO), Art. 28 (breach notification to MPTC), Art. 31 (transfer outside Cambodia). |
| `reviews.json` | Empty (`[]`): no review has been made. |
| `keys.json` | Empty (`[]`): no publisher or reviewer keys. |
| `README.md` | This file. |
| `sources/` | Short extracts of the five English quotes, plus `extraction-note.md` with URLs, CKAN sizes, Keenable metadata and the text hash. |

## Placeholder rules (not executable)

| Rule id | Intended obligation | Seed citation |
|---|---|---|
| `kh-pdpl-consent` | Consent of the data subject (Art. 11) | `kh-pdpl/art-11/para-1` |
| `kh-pdpl-data-subject-rights` | Data subject rights (Art. 22) | `kh-pdpl/art-22/para-1-b` |
| `kh-pdpl-dpo` | Requirement to have a personal data protection officer (Art. 25) | `kh-pdpl/art-25/para-1` |
| `kh-pdpl-breach-notification` | Notification of a personal data breach to MPTC (Art. 28) | `kh-pdpl/art-28/para-1` |
| `kh-pdpl-cross-border-transfer` | Personal data transfer outside Cambodia (Art. 31) | `kh-pdpl/art-31/para-2` |

These are **scaffold ids only**. They have no predicates, no Rego logic, no tests, and nothing in
`citations.json` maps to an executable check yet.

## Quotes: language, provenance and caveats

- All five quotes are **English**, copied from the *unofficial translation* dated 31 July 2026
  hosted by OD Mekong Datahub. The translation is unofficial.
- **No Khmer quotes are included.** The Khmer PDF is linked above, but the text extraction
  available here produced garbled Khmer font encoding; a reviewer must read the official Khmer
  PDF directly.
- **Retrieval caveat (important):** this build environment could not download the raw PDF bytes
  from `data.opendevelopmentcambodia.net` (TCP timeouts; Wayback had no snapshot). The English
  text was retrieved through Keenable's PDF text extraction. Therefore:
  - each `quote.text` is a short excerpt verified (under `lp-norm-v1`) against that extracted
    English text, with `match.type: "normalised"` because of PDF line breaks;
  - `source.content_sha256` is the SHA-256 of the **extracted English UTF-8 text** (56,713
    bytes), **not** of the PDF file bytes;
  - before relying on `lexproof currency check --online` or treating the source hash as a PDF
    digest, re-download the PDF and re-anchor the source hash.
- The extracted text contains running page headers ("Unofficial translation Version dated
  31 July 2026") and PDF line wrapping; quotes were chosen to avoid page-header breaks. Article
  headings in the translation sometimes wrap across lines (e.g. Art. 28).
- `pack.json.law.checked_by` is `"computer"`: the draft status and dates were checked against
  public sources by a tool, not by a lawyer. `law.checked_on` is `2026-12-25`.

## What a reviewer must do next

1. Obtain the official Khmer text (and, if available, the official English text) from MPTC and
   check every quote above word for word; add Khmer citation records when reliable Khmer text
   is available.
2. Confirm the article and paragraph numbering (the English extraction wraps headings; paragraph
   counts in Art. 11, 22, 24 and 31 need a human check).
3. Replace the placeholder rule ids with real rule logic (e.g. Evidex/OPA packs or equivalent),
   add a benchmark with planted failures, and add executable tests.
4. Re-download the PDF, compute its raw SHA-256, and update `source.content_sha256` (and any
   snapshot) before online currency checks.
5. Obtain a named lawyer's signed review record (`lexproof review sign --scope ...`) covering
   every rule at the release id, then sign the release (`lexproof pack sign`).
6. Run a currency check (`lexproof currency check --online`) and record the result; re-check
   after any new draft is published.

## Licensing

- Code/format: Apache-2.0; this pack's metadata and citation records: CC-BY-4.0 (matching the
  Lexproof pack licence). The quoted text is a short excerpt of a public draft law as posted by
  OD Mekong Datahub; no licence was specified by the host. Only short excerpts are kept in
  `sources/`.
