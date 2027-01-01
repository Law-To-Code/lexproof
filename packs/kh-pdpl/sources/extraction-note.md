# Extraction note

- English resource URL: https://data.opendevelopmentcambodia.net/en/dataset/07874915-c3ca-49fb-8c82-330007244f70/resource/86615fc7-8c2d-448b-a150-24d076875f1a/download/draft_law_on_personal_data_protection_eng__00.00.2026.pdf.pdf
- English resource id: `86615fc7-8c2d-448b-a150-24d076875f1a` (OD Mekong Datahub, PDF, **529,644 bytes**, `Last-Modified: Thu, 06 Aug 2026 04:40:14 GMT`, HTTP 200 on 2027-01-01)
- English raw PDF SHA-256: `3aa6697ce867dff9f4978662da822520069349297373336646ccb85c219eb50a`
- English text extraction: `poppler pdftotext 24.02.0` (56,672 UTF-8 bytes, 26 form-feed segments). All five quotes in `citations.json` were verified uniquely (`occurrences: 1`, `match.type: "normalised"`) under `lp-norm-v1` with PDF page numbers recorded in `source.extraction.page` (`5`, `10`, `11`, `12`, `14`).
- Khmer resource URL: https://data.opendevelopmentcambodia.net/en/dataset/07874915-c3ca-49fb-8c82-330007244f70/resource/2a33e91d-48f6-44ed-9a51-bd539da11c4b/download/draft_law_on_personal_data_protection_kh__00.00.2026.pdf.pdf
- Khmer resource id: `2a33e91d-48f6-44ed-9a51-bd539da11c4b` (PDF, **619,411 bytes**, HTTP 200 on 2027-01-01)
- Khmer raw PDF SHA-256: `7703bf90aa7b87c9e812351472945eab0ec79cabd32f047807419753bb7d37ba`
- Khmer text extraction caveat: both Keenable PDF extraction (2026-12-25) and `poppler pdftotext 24.02.0` (2027-01-01, 174,703 UTF-8 bytes) produced garbled/misordered Khmer font glyphs (e.g. `ចាប់` instead of `ច្បាប់`, `េតីពី` instead of `ស្ដីពី`, `ក្ិចចការារ` instead of `កិច្ចការពារ`), so **no Khmer quotes are included** in `citations.json`. A human reviewer must read the Khmer PDF directly before adding Khmer citation records.
- `source.content_sha256` in `citations.json` is now the SHA-256 of the raw English PDF bytes (`3aa6697ce867dff9f4978662da822520069349297373336646ccb85c219eb50a`).
- Prior 2026-12-25 scaffold hash (Keenable extracted UTF-8 text, 56,713 bytes): `6a48455d6e5ab6214225e541036d1b014374b790cbd8a789fa43e7f099a3ecd0`.
