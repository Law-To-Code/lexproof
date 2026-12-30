use std::collections::HashMap;

use serde::Serialize;
use serde_json::Value;

use crate::canon::{
    canonical_bytes, canonical_without_signature, is_sha256_hex, sha256_hex, sha256_of_canonical,
};
use crate::crypto::{decode_public_key, verify_record};
use crate::domains;
use crate::error::{LexproofError, Result};
use crate::records::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub name: String,
    pub status: CheckStatus,
    pub messages: Vec<String>,
}

impl Check {
    fn new(name: &str) -> Self {
        Self {
            name: name.into(),
            status: CheckStatus::Pass,
            messages: Vec::new(),
        }
    }

    fn fail(&mut self, message: impl Into<String>) {
        self.status = CheckStatus::Fail;
        self.messages.push(message.into());
    }

    fn warn(&mut self, message: impl Into<String>) {
        if self.status != CheckStatus::Fail {
            self.status = CheckStatus::Warn;
        }
        self.messages.push(message.into());
    }

    fn note(&mut self, message: impl Into<String>) {
        self.messages.push(message.into());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictStatus {
    Verified,
    VerifiedWithWarnings,
    Invalid,
}

#[derive(Debug, Clone, Serialize)]
pub struct Verdict {
    pub status: VerdictStatus,
    pub release_id: Option<String>,
    pub checks: Vec<Check>,
}

impl Verdict {
    /// Exit code convention: 0 verified, 3 verified with warnings, 1 invalid.
    pub fn exit_code(&self) -> i32 {
        match self.status {
            VerdictStatus::Verified => 0,
            VerdictStatus::VerifiedWithWarnings => 3,
            VerdictStatus::Invalid => 1,
        }
    }

    pub fn is_valid(&self) -> bool {
        self.status != VerdictStatus::Invalid
    }
}

/// The release id: SHA-256 of the JCS bytes of the release with `signature` removed.
pub fn release_id(release: &ReleaseRecord) -> Result<String> {
    let value = serde_json::to_value(release)?;
    let bytes = canonical_without_signature(&value)?;
    Ok(sha256_hex(&bytes))
}

/// SHA-256 of the JCS bytes of a record array sorted by id ascending.
pub fn record_set_digest<T: Serialize>(
    records: &[T],
    id_of: impl Fn(&T) -> &str,
) -> Result<String> {
    let mut refs: Vec<&T> = records.iter().collect();
    refs.sort_by(|a, b| id_of(a).cmp(id_of(b)));
    let value = serde_json::to_value(&refs)?;
    Ok(sha256_hex(&canonical_bytes(&value)?))
}

pub fn citations_digest(records: &[CitationRecord]) -> Result<String> {
    record_set_digest(records, |r| r.id.as_str())
}

pub fn reviews_digest(records: &[ReviewRecord]) -> Result<String> {
    record_set_digest(records, |r| r.id.as_str())
}

fn has_duplicates<T>(records: &[T], id_of: impl Fn(&T) -> &str) -> Option<String> {
    let mut seen = std::collections::HashSet::new();
    for record in records {
        let id = id_of(record);
        if !seen.insert(id) {
            return Some(id.to_string());
        }
    }
    None
}

/// Verify a self-contained release. Never panics, never touches the network.
pub fn verify_release(
    release: &ReleaseRecord,
    citations: &[CitationRecord],
    reviews: &[ReviewRecord],
    keys: &[KeyRecord],
    currency: Option<&CurrencyRecord>,
) -> Verdict {
    verify_release_at(release, citations, reviews, keys, currency, None, None)
}

/// Like `verify_release`, with an optional age check on a currency record.
///
/// When `now` (RFC 3339 UTC) and `max_currency_days` are given, a currency record older than
/// that many days adds a warning to the `currency` check. `max_currency_days <= 0` disables it.
/// Like `verify_release_at`, returning both the verdict and unique names of reviewers whose
/// approving reviews passed schema, binding, signature, key-metadata, and timestamp checks.
/// Returns an empty signer list whenever the overall verdict is `Invalid`.
#[allow(clippy::too_many_arguments)]
pub fn verify_release_with_signers_at(
    release: &ReleaseRecord,
    citations: &[CitationRecord],
    reviews: &[ReviewRecord],
    keys: &[KeyRecord],
    currency: Option<&CurrencyRecord>,
    now: Option<&str>,
    max_currency_days: Option<i64>,
) -> (Verdict, Vec<String>) {
    let mut checks: Vec<Check> = Vec::new();

    // 1. Schema.
    let mut schema = Check::new("schema");
    if let Err(e) = release.validate() {
        schema.fail(format!("release: {e}"));
    }
    for c in citations {
        if let Err(e) = c.validate() {
            schema.fail(format!("citation {}: {e}", c.id));
        }
    }
    if let Some(id) = has_duplicates(citations, |c| c.id.as_str()) {
        schema.fail(format!("duplicate citation id: {id}"));
    }
    for r in reviews {
        if let Err(e) = r.validate() {
            schema.fail(format!("review {}: {e}", r.id));
        }
    }
    if let Some(id) = has_duplicates(reviews, |r| r.id.as_str()) {
        schema.fail(format!("duplicate review id: {id}"));
    }
    for k in keys {
        if let Err(e) = k.validate() {
            schema.fail(format!("key {}: {e}", k.name));
        }
    }
    if let Some(key) = has_duplicates(keys, |k| k.key.as_str()) {
        schema.fail(format!("duplicate key record: {key}"));
    }
    checks.push(schema);

    // Release id (None only if serialization fails, which schema will also report).
    let rid = match release_id(release) {
        Ok(id) => Some(id),
        Err(e) => {
            schema_fail_note(&mut checks, "release id", e.to_string());
            None
        }
    };

    // 2. Digests.
    let mut digests = Check::new("digests");
    match citations_digest(citations) {
        Ok(d) if d == release.digests.citations_sha256 => {}
        Ok(d) => digests.fail(format!(
            "citations digest mismatch: release says {}, records hash to {d}",
            release.digests.citations_sha256
        )),
        Err(e) => digests.fail(format!("citations digest: {e}")),
    }
    // Reviews are individually signed and bound to the release id; they are not digested
    // inside the release record (that would be circular: the review signs the release id).
    match (&release.tests, &release.digests.tests_sha256) {
        (Some(tests), Some(expected)) => match sha256_of_canonical(tests) {
            Ok(d) if &d == expected => {}
            Ok(d) => digests.fail(format!(
                "tests digest mismatch: release says {expected}, tests hash to {d}"
            )),
            Err(e) => digests.fail(format!("tests digest: {e}")),
        },
        (None, None) => {}
        (Some(_), None) => digests.fail("tests present but digests.tests_sha256 is missing"),
        (None, Some(_)) => digests.fail("digests.tests_sha256 present but tests are missing"),
    }
    checks.push(digests);

    // 3. Citations.
    let mut cit = Check::new("citations");
    if citations.is_empty() {
        cit.warn("no citations in release");
    }
    for c in citations {
        for w in c.warnings() {
            cit.warn(w);
        }
    }
    if cit.status == CheckStatus::Pass {
        cit.note(format!("{} citation(s) valid", citations.len()));
    }
    checks.push(cit);

    // Keys by public key string (keep all entries so duplicates cannot hide revocation).
    let mut keymap: HashMap<&str, Vec<&KeyRecord>> = HashMap::new();
    for k in keys {
        keymap.entry(k.key.as_str()).or_default().push(k);
    }

    let release_ts = parse_utc_seconds(&release.created_at);

    // 4. Release signature.
    let mut sigchk = Check::new("release_signature");
    match &release.signature {
        None => sigchk.fail("release is not signed"),
        Some(sig) => {
            if sig.alg != "Ed25519" || sig.domain != domains::RELEASE {
                sigchk.fail("release signature must be Ed25519 with domain lexproof.release.v1");
            }
            match decode_public_key(&sig.key) {
                Err(e) => sigchk.fail(format!("publisher key: {e}")),
                Ok(key) => {
                    match keymap.get(sig.key.as_str()) {
                        None => sigchk.fail("publisher key record is missing from keys.json"),
                        Some(records) => {
                            if records.len() > 1 {
                                sigchk.fail("publisher key has duplicate records in keys.json");
                            }
                            for k in records {
                                if let (Some(created_ts), Some(rel_ts)) =
                                    (parse_utc_seconds(&k.created_at), release_ts)
                                {
                                    if created_ts > rel_ts {
                                        sigchk.fail(format!(
                                            "publisher key was created after the release ({})",
                                            k.created_at
                                        ));
                                    }
                                }
                                if let Some(revoked_at) = &k.revoked_at {
                                    if let (Some(rev_ts), Some(rel_ts)) =
                                        (parse_utc_seconds(revoked_at), release_ts)
                                    {
                                        if rev_ts <= rel_ts {
                                            sigchk.fail(format!(
                                                "publisher key was revoked before the release ({revoked_at})"
                                            ));
                                        } else {
                                            sigchk.warn(format!(
                                                "publisher key was revoked after the release ({revoked_at})"
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    match serde_json::to_value(release) {
                        Ok(value) => {
                            match verify_record(&key, domains::RELEASE, &value, &sig.value) {
                                Ok(()) => sigchk.note("release signature verifies"),
                                Err(e) => sigchk.fail(format!("release signature: {e}")),
                            }
                        }
                        Err(e) => sigchk.fail(format!("release serialisation: {e}")),
                    }
                }
            }
        }
    }
    checks.push(sigchk);

    // 5. Reviews.
    let mut revchk = Check::new("reviews");
    let mut valid_approvals: Vec<(&ReviewRecord, &str)> = Vec::new();
    let mut valid_non_approvals: Vec<&ReviewRecord> = Vec::new();
    if reviews.is_empty() {
        revchk.fail("no review records");
    }
    for r in reviews {
        let mut ok = r.validate().is_ok();
        if r.pack != release.pack {
            revchk.fail(format!(
                "review {}: pack {} != {}",
                r.id, r.pack, release.pack
            ));
            ok = false;
        }
        if r.pack_version != release.version {
            revchk.fail(format!(
                "review {}: pack_version {} != {}",
                r.id, r.pack_version, release.version
            ));
            ok = false;
        }
        if let Some(id) = &rid {
            if &r.pack_sha256 != id {
                revchk.fail(format!(
                    "review {}: pack_sha256 does not match release id",
                    r.id
                ));
                ok = false;
            }
        }
        match decode_public_key(&r.reviewer.key) {
            Err(e) => {
                revchk.fail(format!("review {}: reviewer key: {e}", r.id));
                ok = false;
            }
            Ok(pk) => match serde_json::to_value(r) {
                Ok(value) => {
                    match verify_record(&pk, domains::REVIEW, &value, &r.signature.value) {
                        Ok(()) => {}
                        Err(e) => {
                            revchk.fail(format!("review {}: signature: {e}", r.id));
                            ok = false;
                        }
                    }
                }
                Err(e) => {
                    revchk.fail(format!("review {}: serialisation: {e}", r.id));
                    ok = false;
                }
            },
        }
        let mut trusted_name: Option<&str> = None;
        let review_ts = parse_utc_seconds(&r.reviewed_at);
        match keymap.get(r.reviewer.key.as_str()) {
            None => {
                revchk.fail(format!(
                    "review {}: reviewer key record is missing from keys.json",
                    r.id
                ));
                ok = false;
            }
            Some(records) => {
                if records.len() > 1 {
                    revchk.fail(format!(
                        "review {}: reviewer key has duplicate records in keys.json",
                        r.id
                    ));
                    ok = false;
                }
                for k in records {
                    if let (Some(created_ts), Some(r_ts)) =
                        (parse_utc_seconds(&k.created_at), review_ts)
                    {
                        if created_ts > r_ts {
                            revchk.fail(format!(
                                "review {}: reviewer key was created after the review ({})",
                                r.id, k.created_at
                            ));
                            ok = false;
                        }
                    }
                    if let Some(revoked_at) = &k.revoked_at {
                        if let (Some(rev_ts), Some(r_ts)) =
                            (parse_utc_seconds(revoked_at), review_ts)
                        {
                            if rev_ts <= r_ts {
                                revchk.fail(format!(
                                    "review {}: reviewer key was revoked before the review ({revoked_at})",
                                    r.id
                                ));
                                ok = false;
                            } else {
                                revchk.warn(format!(
                                    "review {}: reviewer key was revoked after the review ({revoked_at})",
                                    r.id
                                ));
                            }
                        }
                    }
                }
                if records.len() == 1 {
                    let k = records[0];
                    if r.reviewer.name.trim() != k.name.trim() {
                        revchk.fail(format!(
                            "review {}: reviewer name {:?} does not match key record name {:?}",
                            r.id, r.reviewer.name, k.name
                        ));
                        ok = false;
                    } else if r.reviewer.role.trim() != k.role.trim() {
                        revchk.fail(format!(
                            "review {}: reviewer role {:?} does not match key record role {:?}",
                            r.id, r.reviewer.role, k.role
                        ));
                        ok = false;
                    } else if r.reviewer.jurisdiction.trim() != k.jurisdiction.trim() {
                        revchk.fail(format!(
                            "review {}: reviewer jurisdiction {:?} does not match key record jurisdiction {:?}",
                            r.id, r.reviewer.jurisdiction, k.jurisdiction
                        ));
                        ok = false;
                    } else {
                        trusted_name = Some(k.name.trim());
                    }
                }
            }
        }
        if ok {
            if r.decision.is_approval() {
                if let Some(name) = trusted_name {
                    valid_approvals.push((r, name));
                }
            } else {
                valid_non_approvals.push(r);
            }
        }
    }
    for rule in &release.rules {
        if valid_non_approvals.iter().any(|r| r.covers(rule)) {
            revchk.fail(format!(
                "rule {rule} has a non-approving review at this release"
            ));
        }
        if !valid_approvals.iter().any(|(r, _)| r.covers(rule)) {
            revchk.fail(format!("rule {rule} has no valid approval at this release"));
        }
    }
    if revchk.status == CheckStatus::Pass {
        revchk.note(format!(
            "{} rule(s) covered by {} valid approval(s)",
            release.rules.len(),
            valid_approvals.len()
        ));
    }
    let mut approved_signers: Vec<String> = Vec::new();
    for (_, name) in &valid_approvals {
        if !name.is_empty() && !approved_signers.iter().any(|s| s == name) {
            approved_signers.push((*name).to_string());
        }
    }
    checks.push(revchk);

    // 6. Tests.
    let mut testchk = Check::new("tests");
    match &release.tests {
        Some(t) => testchk.note(format!("declared suite {} ({} cases)", t.suite, t.cases)),
        None => testchk.warn("no tests declared"),
    }
    checks.push(testchk);

    // 7. Currency (only when supplied).
    if let Some(cur) = currency {
        let mut c = Check::new("currency");
        if let Err(e) = cur.validate() {
            c.fail(format!("currency record: {e}"));
        }
        if cur.pack != release.pack || cur.pack_version != release.version {
            c.fail("currency record is for a different pack or version");
        }
        match cur.result {
            CurrencyResult::Current => c.note("currency record: current"),
            CurrencyResult::SourceChanged => {
                c.warn("currency record: source changed since last check")
            }
            CurrencyResult::Unreachable => c.warn("currency record: source unreachable"),
            CurrencyResult::Partial => c.warn("currency record: partial check"),
        }
        if let Some(now) = now {
            match parse_utc_seconds(now) {
                None => {
                    c.warn(format!(
                        "could not parse reference timestamp ({now}) for currency age check"
                    ));
                }
                Some(cur_now) => {
                    if let Some(checked) = parse_utc_seconds(&cur.checked_at) {
                        if checked > cur_now {
                            c.warn(format!(
                                "currency record timestamp is in the future (checked {})",
                                cur.checked_at
                            ));
                        }
                        if let Some(max_days) = max_currency_days {
                            if max_days > 0 && currency_is_stale(cur, now, max_days) {
                                c.warn(format!(
                                    "currency record is older than {max_days} days (checked {})",
                                    cur.checked_at
                                ));
                            }
                        }
                    }
                }
            }
        }
        checks.push(c);
    }

    let status = if checks.iter().any(|c| c.status == CheckStatus::Fail) {
        VerdictStatus::Invalid
    } else if checks.iter().any(|c| c.status == CheckStatus::Warn) {
        VerdictStatus::VerifiedWithWarnings
    } else {
        VerdictStatus::Verified
    };

    if status == VerdictStatus::Invalid {
        approved_signers.clear();
    }

    (
        Verdict {
            status,
            release_id: rid,
            checks,
        },
        approved_signers,
    )
}

/// Like `verify_release`, with an optional age check on a currency record.
///
/// When `now` (RFC 3339 UTC) and `max_currency_days` are given, a currency record older than
/// that many days adds a warning to the `currency` check. `max_currency_days <= 0` disables it.
#[allow(clippy::too_many_arguments)]
pub fn verify_release_at(
    release: &ReleaseRecord,
    citations: &[CitationRecord],
    reviews: &[ReviewRecord],
    keys: &[KeyRecord],
    currency: Option<&CurrencyRecord>,
    now: Option<&str>,
    max_currency_days: Option<i64>,
) -> Verdict {
    verify_release_with_signers_at(
        release,
        citations,
        reviews,
        keys,
        currency,
        now,
        max_currency_days,
    )
    .0
}

fn schema_fail_note(checks: &mut [Check], context: &str, message: String) {
    if let Some(first) = checks.first_mut() {
        first.fail(format!("{context}: {message}"));
    }
}

/// True when a currency record's `checked_at` is older than `max_days` relative to `now`.
/// Both values are RFC 3339 UTC strings in the fixed 20-character format.
pub fn currency_is_stale(currency: &CurrencyRecord, now: &str, max_days: i64) -> bool {
    let (Some(a), Some(b)) = (
        parse_utc_seconds(&currency.checked_at),
        parse_utc_seconds(now),
    ) else {
        return true;
    };
    (b - a) > max_days.saturating_mul(86_400)
}

/// Minimal days-from-civil conversion (RFC 3339 UTC, no leap seconds).
fn parse_utc_seconds(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let num = |start: usize, end: usize| -> Option<i64> {
        let part = s.get(start..end)?;
        if !part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    };
    let (y, m, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (hh, mm, ss) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    let leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
    let max_d = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if !(1..=max_d).contains(&d) || hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    // Howard Hinnant's days_from_civil.
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = if y2 >= 0 { y2 } else { y2 - 399 } / 400;
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hh * 3_600 + mm * 60 + ss)
}

/// Convenience helper used by the tests and by tools that only need a boolean.
pub fn is_sha256(value: &str) -> bool {
    is_sha256_hex(value)
}

/// Ensure a value is never accidentally treated as a digest.
pub fn ensure_valid_digest(field: &str, value: &str) -> Result<()> {
    if is_sha256_hex(value) {
        Ok(())
    } else {
        Err(LexproofError::Validation(format!(
            "{field} must be 64 lowercase hex characters"
        )))
    }
}

/// A small helper for callers that want a plain summary line.
pub fn verdict_summary(verdict: &Verdict) -> String {
    let status = match verdict.status {
        VerdictStatus::Verified => "VERIFIED",
        VerdictStatus::VerifiedWithWarnings => "VERIFIED WITH WARNINGS",
        VerdictStatus::Invalid => "INVALID",
    };
    let fails = verdict
        .checks
        .iter()
        .filter(|c| c.status == CheckStatus::Fail)
        .count();
    let warns = verdict
        .checks
        .iter()
        .filter(|c| c.status == CheckStatus::Warn)
        .count();
    format!("{status} ({fails} failed, {warns} warning check(s))")
}

/// Parse a JSON value for callers that need to inspect signatures directly.
pub fn json_value<T: Serialize>(value: &T) -> Result<Value> {
    Ok(serde_json::to_value(value)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SPEC_VERSION;
    use crate::crypto::{encode_public_key, generate_signing_key, key_id_hex, sign_record};
    use ed25519_dalek::SigningKey;

    fn key_record(sk: &SigningKey, name: &str, role: &str, revoked_at: Option<&str>) -> KeyRecord {
        KeyRecord {
            lexproof_version: SPEC_VERSION.into(),
            kind: "key".into(),
            key: encode_public_key(&sk.verifying_key()),
            name: name.into(),
            role: role.into(),
            jurisdiction: "EU".into(),
            organisation: None,
            contact: None,
            created_at: "2026-12-25T09:00:00Z".into(),
            revoked_at: revoked_at.map(|s| s.to_string()),
            credentials: "self-attested".into(),
        }
    }

    fn sample_citation(id: &str, text: &str) -> CitationRecord {
        CitationRecord {
            lexproof_version: SPEC_VERSION.into(),
            kind: "citation".into(),
            id: id.into(),
            instrument: Instrument {
                jurisdiction: "EU".into(),
                title: "Regulation (EU) 2016/679 (GDPR)".into(),
                official_id: Some("CELEX:32016R0679".into()),
                language: Some("en".into()),
            },
            provision: Provision {
                article: "13".into(),
                paragraph: Some("1".into()),
                point: None,
                annex: None,
                language: Some("en".into()),
            },
            quote: Quote {
                text: text.into(),
                sha256: sha256_hex(text.as_bytes()),
                language: Some("en".into()),
                context_before: None,
                context_after: None,
            },
            source: Source {
                url: "https://eur-lex.europa.eu/eli/reg/2016/679/oj".into(),
                retrieved_at: "2026-12-25T10:00:00Z".into(),
                http_status: Some(200),
                content_type: Some("text/html".into()),
                content_sha256: "1".repeat(64),
                extraction: Extraction {
                    method: "html_text".into(),
                    tool: "lexproof-extract 0.1.0".into(),
                    page: None,
                    anchor: None,
                },
                snapshot: None,
            },
            match_info: MatchInfo {
                match_type: "exact".into(),
                normalisation: "lp-norm-v1".into(),
                offset: Some(10),
                occurrences: Some(1),
            },
            checked: Checked {
                by: "tool".into(),
                at: "2026-12-25T10:00:05Z".into(),
                tool: "lexproof 0.1.0".into(),
            },
            notes: String::new(),
        }
    }

    fn sign_release(mut release: ReleaseRecord, sk: &SigningKey) -> ReleaseRecord {
        let value = serde_json::to_value(&release).unwrap();
        let value = crate::canon::remove_signature(&value).unwrap();
        let sig = sign_record(sk, domains::RELEASE, &value).unwrap();
        release.signature = Some(Signature {
            alg: "Ed25519".into(),
            key: encode_public_key(&sk.verifying_key()),
            domain: domains::RELEASE.into(),
            value: sig,
        });
        release
    }

    fn sign_review(mut review: ReviewRecord, sk: &SigningKey) -> ReviewRecord {
        let value = serde_json::to_value(&review).unwrap();
        let value = crate::canon::remove_signature(&value).unwrap();
        let sig = sign_record(sk, domains::REVIEW, &value).unwrap();
        review.signature.value = sig;
        review
    }

    fn fixture() -> (
        ReleaseRecord,
        Vec<CitationRecord>,
        Vec<ReviewRecord>,
        Vec<KeyRecord>,
    ) {
        let publisher = generate_signing_key().unwrap();
        let reviewer = generate_signing_key().unwrap();
        let text = "Where personal data relating to a data subject are collected from the data subject, the controller shall, at the time when personal data are obtained, provide the data subject with all of the following information:";
        let citations = vec![sample_citation("eu-gdpr/art-13/para-1", text)];

        let mut release = ReleaseRecord {
            lexproof_version: SPEC_VERSION.into(),
            kind: "release".into(),
            pack: "eu-gdpr".into(),
            version: "0.1.0".into(),
            created_at: "2026-12-25T12:00:00Z".into(),
            rules: vec!["eu-gdpr-13".into()],
            law: Law {
                id: "eu-gdpr".into(),
                jurisdiction: "EU".into(),
                title: "Regulation (EU) 2016/679 (GDPR)".into(),
                status: LawStatus::InForce,
                adopted_on: Some("2016-04-27".into()),
                applies_from: Some("2018-05-25".into()),
                repealed_on: None,
                checked_on: Some("2026-12-18".into()),
                checked_by: "computer".into(),
            },
            digests: Digests {
                citations_sha256: citations_digest(&citations).unwrap(),
                tests_sha256: None,
            },
            tests: None,
            changelog: "first".into(),
            licences: Licences {
                code: "Apache-2.0".into(),
                pack: "CC-BY-4.0".into(),
            },
            compatibility: Compatibility {
                lexproof: SPEC_VERSION.into(),
                evidex_pack_schema: Some("1".into()),
            },
            signature: None,
        };

        let mut review = ReviewRecord {
            lexproof_version: SPEC_VERSION.into(),
            kind: "review".into(),
            id: "eu-gdpr@0.1.0/review/1".into(),
            pack: "eu-gdpr".into(),
            pack_version: "0.1.0".into(),
            pack_sha256: release_id(&release).unwrap(),
            scope: vec!["eu-gdpr-13".into()],
            decision: Decision::Approved,
            notes: None,
            reviewer: Reviewer {
                name: "A. Reviewer".into(),
                role: "Lawyer".into(),
                jurisdiction: "EU".into(),
                organisation: None,
                key: encode_public_key(&reviewer.verifying_key()),
                credentials: "self-attested".into(),
            },
            reviewed_at: "2026-12-25T12:00:00Z".into(),
            signature: Signature {
                alg: "Ed25519".into(),
                key: encode_public_key(&reviewer.verifying_key()),
                domain: domains::REVIEW.into(),
                value: String::new(),
            },
        };
        review = sign_review(review, &reviewer);

        let reviews = vec![review];
        release = sign_release(release, &publisher);

        let keys = vec![
            key_record(&publisher, "Publisher", "Publisher", None),
            key_record(&reviewer, "A. Reviewer", "Lawyer", None),
        ];
        (release, citations, reviews, keys)
    }

    #[test]
    fn valid_release_verifies_with_one_warning_for_missing_tests() {
        let (release, citations, reviews, keys) = fixture();
        let verdict = verify_release(&release, &citations, &reviews, &keys, None);
        assert_eq!(
            verdict.status,
            VerdictStatus::VerifiedWithWarnings,
            "{verdict:?}"
        );
        assert!(verdict.release_id.is_some());
        assert_eq!(verdict.exit_code(), 3);
        assert!(
            verdict
                .checks
                .iter()
                .any(|c| c.name == "reviews" && c.status == CheckStatus::Pass)
        );
        assert!(
            verdict
                .checks
                .iter()
                .any(|c| c.name == "release_signature" && c.status == CheckStatus::Pass)
        );
    }

    #[test]
    fn tampered_quote_breaks_digest_and_schema() {
        let (release, mut citations, reviews, keys) = fixture();
        citations[0].quote.text.push_str(" extra");
        let verdict = verify_release(&release, &citations, &reviews, &keys, None);
        assert_eq!(verdict.status, VerdictStatus::Invalid);
        assert!(
            verdict
                .checks
                .iter()
                .any(|c| c.name == "digests" && c.status == CheckStatus::Fail)
        );
    }

    #[test]
    fn wrong_review_scope_is_invalid_even_if_signed() {
        let (release, citations, mut reviews, keys) = fixture();
        let reviewer = generate_signing_key().unwrap();
        // Re-sign the review with a reviewer whose scope does not cover the rule.
        let mut r = reviews[0].clone();
        r.reviewer.key = encode_public_key(&reviewer.verifying_key());
        r.signature.key = r.reviewer.key.clone();
        r.scope = vec!["other-rule".into()];
        r = sign_review(r, &reviewer);
        reviews = vec![r];
        let mut keys = keys;
        keys.push(key_record(&reviewer, "New reviewer", "Lawyer", None));
        let verdict = verify_release(&release, &citations, &reviews, &keys, None);
        assert_eq!(verdict.status, VerdictStatus::Invalid);
        assert!(
            verdict
                .checks
                .iter()
                .any(|c| c.name == "reviews" && c.status == CheckStatus::Fail)
        );
    }

    #[test]
    fn unsigned_release_is_invalid() {
        let (mut release, citations, reviews, keys) = fixture();
        release.signature = None;
        let verdict = verify_release(&release, &citations, &reviews, &keys, None);
        assert_eq!(verdict.status, VerdictStatus::Invalid);
    }

    #[test]
    fn revoked_reviewer_before_review_is_invalid() {
        let (release, citations, reviews, mut keys) = fixture();
        keys[1].revoked_at = Some("2026-12-01T00:00:00Z".into());
        let verdict = verify_release(&release, &citations, &reviews, &keys, None);
        assert_eq!(verdict.status, VerdictStatus::Invalid);
    }

    #[test]
    fn revoked_publisher_before_release_is_invalid() {
        let (release, citations, reviews, mut keys) = fixture();
        keys[0].revoked_at = Some("2026-12-01T00:00:00Z".into());
        let verdict = verify_release(&release, &citations, &reviews, &keys, None);
        assert_eq!(verdict.status, VerdictStatus::Invalid);
        assert!(
            verdict
                .checks
                .iter()
                .any(|c| c.name == "release_signature" && c.status == CheckStatus::Fail)
        );
    }

    #[test]
    fn duplicate_key_record_is_invalid() {
        let (release, citations, reviews, mut keys) = fixture();
        let dup = keys[1].clone();
        keys[1].revoked_at = Some("2026-12-01T00:00:00Z".into());
        keys.push(dup);
        let verdict = verify_release(&release, &citations, &reviews, &keys, None);
        assert_eq!(verdict.status, VerdictStatus::Invalid);
        assert!(
            verdict
                .checks
                .iter()
                .any(|c| c.name == "schema" && c.status == CheckStatus::Fail)
        );
    }

    #[test]
    fn non_approving_review_covering_rule_is_invalid() {
        let (release, citations, mut reviews, mut keys) = fixture();
        let rejector = generate_signing_key().unwrap();
        let mut rejected = ReviewRecord {
            lexproof_version: SPEC_VERSION.into(),
            kind: "review".into(),
            id: "eu-gdpr@0.1.0/review/2".into(),
            pack: release.pack.clone(),
            pack_version: release.version.clone(),
            pack_sha256: release_id(&release).unwrap(),
            scope: vec!["eu-gdpr-13".into()],
            decision: Decision::Rejected,
            notes: Some("Quote omits an exception.".into()),
            reviewer: Reviewer {
                name: "B. Reviewer".into(),
                role: "Lawyer".into(),
                jurisdiction: "EU".into(),
                organisation: None,
                key: encode_public_key(&rejector.verifying_key()),
                credentials: "self-attested".into(),
            },
            reviewed_at: "2026-12-25T13:00:00Z".into(),
            signature: Signature {
                alg: "Ed25519".into(),
                key: encode_public_key(&rejector.verifying_key()),
                domain: domains::REVIEW.into(),
                value: String::new(),
            },
        };
        rejected = sign_review(rejected, &rejector);
        reviews.push(rejected);
        keys.push(key_record(&rejector, "B. Reviewer", "Lawyer", None));
        let verdict = verify_release(&release, &citations, &reviews, &keys, None);
        assert_eq!(verdict.status, VerdictStatus::Invalid);
        assert!(verdict.checks.iter().any(|c| {
            c.name == "reviews"
                && c.status == CheckStatus::Fail
                && c.messages
                    .iter()
                    .any(|m| m.contains("non-approving review"))
        }));
    }

    #[test]
    fn currency_staleness_helper() {
        let c = CurrencyRecord {
            lexproof_version: SPEC_VERSION.into(),
            kind: "currency".into(),
            pack: "eu-gdpr".into(),
            pack_version: "0.1.0".into(),
            checked_at: "2026-12-01T00:00:00Z".into(),
            result: CurrencyResult::Current,
            sources: vec![CurrencySource {
                url: "https://example.org".into(),
                prior_sha256: None,
                current_sha256: None,
                status: SourceStatus::Unchanged,
                note: None,
            }],
            tool: "lexproof 0.1.0".into(),
        };
        assert!(!currency_is_stale(&c, "2026-12-25T00:00:00Z", 60));
        assert!(currency_is_stale(&c, "2026-12-25T00:00:00Z", 10));
    }

    #[test]
    fn key_id_is_stable_shape() {
        let sk = generate_signing_key().unwrap();
        let id = key_id_hex(&sk.verifying_key());
        assert_eq!(id.len(), 32);
    }

    #[test]
    fn revoked_publisher_after_release_warns() {
        let (release, citations, reviews, mut keys) = fixture();
        keys[0].revoked_at = Some("2026-12-30T00:00:00Z".into());
        let verdict = verify_release(&release, &citations, &reviews, &keys, None);
        assert_eq!(verdict.status, VerdictStatus::VerifiedWithWarnings);
        assert!(verdict.checks.iter().any(|c| {
            c.name == "release_signature"
                && c.status == CheckStatus::Warn
                && c.messages
                    .iter()
                    .any(|m| m.contains("revoked after the release"))
        }));
    }

    #[test]
    fn revoked_reviewer_after_review_warns() {
        let (release, citations, reviews, mut keys) = fixture();
        keys[1].revoked_at = Some("2026-12-30T00:00:00Z".into());
        let verdict = verify_release(&release, &citations, &reviews, &keys, None);
        assert_eq!(verdict.status, VerdictStatus::VerifiedWithWarnings);
        assert!(verdict.checks.iter().any(|c| {
            c.name == "reviews"
                && c.status == CheckStatus::Warn
                && c.messages
                    .iter()
                    .any(|m| m.contains("revoked after the review"))
        }));
    }

    #[test]
    fn forged_and_revoked_reviews_excluded_from_verified_signers() {
        let (release, citations, mut reviews, mut keys) = fixture();
        // Add a forged approval claiming a trusted name.
        let attacker = generate_signing_key().unwrap();
        let forged = ReviewRecord {
            lexproof_version: SPEC_VERSION.into(),
            kind: "review".into(),
            id: "eu-gdpr@0.1.0/review/forged".into(),
            pack: release.pack.clone(),
            pack_version: release.version.clone(),
            pack_sha256: release_id(&release).unwrap(),
            scope: vec!["all".into()],
            decision: Decision::Approved,
            notes: None,
            reviewer: Reviewer {
                name: "Spoofed Lawyer".into(),
                role: "Lawyer".into(),
                jurisdiction: "EU".into(),
                organisation: None,
                key: encode_public_key(&attacker.verifying_key()),
                credentials: "self-attested".into(),
            },
            reviewed_at: "2026-12-25T13:00:00Z".into(),
            signature: Signature {
                alg: "Ed25519".into(),
                key: encode_public_key(&attacker.verifying_key()),
                domain: domains::REVIEW.into(),
                value: "AAAA".into(),
            },
        };
        reviews.push(forged);
        // Revoke the legitimate reviewer before the review too.
        keys[1].revoked_at = Some("2026-12-01T00:00:00Z".into());
        let (verdict, signers) =
            verify_release_with_signers_at(&release, &citations, &reviews, &keys, None, None, None);
        assert_eq!(verdict.status, VerdictStatus::Invalid);
        assert!(
            signers.is_empty(),
            "expected no verified signers, got {signers:?}"
        );
    }

    #[test]
    fn future_currency_timestamp_warns() {
        let (release, citations, reviews, keys) = fixture();
        let cur = CurrencyRecord {
            lexproof_version: SPEC_VERSION.into(),
            kind: "currency".into(),
            pack: "eu-gdpr".into(),
            pack_version: "0.1.0".into(),
            checked_at: "2027-01-15T00:00:00Z".into(),
            result: CurrencyResult::Current,
            sources: vec![CurrencySource {
                url: "https://example.org".into(),
                prior_sha256: None,
                current_sha256: None,
                status: SourceStatus::Unchanged,
                note: None,
            }],
            tool: "lexproof 0.1.0".into(),
        };
        let verdict = verify_release_at(
            &release,
            &citations,
            &reviews,
            &keys,
            Some(&cur),
            Some("2026-12-30T00:00:00Z"),
            Some(180),
        );
        assert!(verdict.checks.iter().any(|c| {
            c.name == "currency"
                && c.status == CheckStatus::Warn
                && c.messages.iter().any(|m| m.contains("in the future"))
        }));
    }

    #[test]
    fn parse_utc_seconds_rejects_bad_separators_and_dates() {
        assert!(parse_utc_seconds("2024-02-29T12:00:00Z").is_some());
        assert!(parse_utc_seconds("2026-02-29T12:00:00Z").is_none());
        assert!(parse_utc_seconds("2026-12-01 12:00:00Z").is_none());
        assert!(parse_utc_seconds("2026-12-01T12:00:60Z").is_none());
    }

    #[test]
    fn duplicate_key_hides_no_revocation_and_clears_signers() {
        let (release, citations, reviews, mut keys) = fixture();
        let unrevoked = keys[1].clone();
        keys[1].revoked_at = Some("2026-12-01T00:00:00Z".into());
        keys.push(unrevoked);
        let (verdict, signers) =
            verify_release_with_signers_at(&release, &citations, &reviews, &keys, None, None, None);
        assert_eq!(verdict.status, VerdictStatus::Invalid);
        assert!(
            verdict
                .checks
                .iter()
                .any(|c| c.name == "reviews" && c.status == CheckStatus::Fail)
        );
        assert!(signers.is_empty(), "expected no signers, got {signers:?}");
    }

    #[test]
    fn mismatched_reviewer_name_fails_and_excludes_signer() {
        let (release, citations, reviews, mut keys) = fixture();
        keys[1].name = "Different Registered Name".into();
        let (verdict, signers) =
            verify_release_with_signers_at(&release, &citations, &reviews, &keys, None, None, None);
        assert_eq!(verdict.status, VerdictStatus::Invalid);
        assert!(verdict.checks.iter().any(|c| {
            c.name == "reviews"
                && c.status == CheckStatus::Fail
                && c.messages
                    .iter()
                    .any(|m| m.contains("does not match key record name"))
        }));
        assert!(signers.is_empty(), "expected no signers, got {signers:?}");
    }

    #[test]
    fn malformed_now_warns_parse_error_instead_of_stale() {
        let (release, citations, reviews, keys) = fixture();
        let cur = CurrencyRecord {
            lexproof_version: SPEC_VERSION.into(),
            kind: "currency".into(),
            pack: "eu-gdpr".into(),
            pack_version: "0.1.0".into(),
            checked_at: "2026-12-30T00:00:00Z".into(),
            result: CurrencyResult::Current,
            sources: vec![CurrencySource {
                url: "https://example.org".into(),
                prior_sha256: None,
                current_sha256: None,
                status: SourceStatus::Unchanged,
                note: None,
            }],
            tool: "lexproof 0.1.0".into(),
        };
        let verdict = verify_release_at(
            &release,
            &citations,
            &reviews,
            &keys,
            Some(&cur),
            Some("2026-12-30T00:00:00.123Z"),
            Some(180),
        );
        let cur_check = verdict
            .checks
            .iter()
            .find(|c| c.name == "currency")
            .unwrap();
        assert_eq!(cur_check.status, CheckStatus::Warn);
        assert!(
            cur_check
                .messages
                .iter()
                .any(|m| m.contains("could not parse reference timestamp"))
        );
        assert!(!cur_check.messages.iter().any(|m| m.contains("older than")));
    }

    #[test]
    fn malformed_review_timestamp_skips_revoked_after_warning() {
        let (release, citations, mut reviews, mut keys) = fixture();
        reviews[0].reviewed_at = "bad-timestamp".into();
        keys[1].revoked_at = Some("2026-12-30T00:00:00Z".into());
        let (verdict, signers) =
            verify_release_with_signers_at(&release, &citations, &reviews, &keys, None, None, None);
        assert_eq!(verdict.status, VerdictStatus::Invalid);
        assert!(!verdict.checks.iter().any(|c| {
            c.name == "reviews"
                && c.messages
                    .iter()
                    .any(|m| m.contains("revoked after the review"))
        }));
        assert!(signers.is_empty());
    }

    #[test]
    fn approved_signers_empty_when_verdict_invalid() {
        let (mut release, citations, reviews, keys) = fixture();
        release.signature = None;
        let (verdict, signers) =
            verify_release_with_signers_at(&release, &citations, &reviews, &keys, None, None, None);
        assert_eq!(verdict.status, VerdictStatus::Invalid);
        assert!(signers.is_empty(), "expected no signers, got {signers:?}");
    }

    #[test]
    fn malformed_currency_checked_at_skips_stale_warning() {
        let (release, citations, reviews, keys) = fixture();
        let cur = CurrencyRecord {
            lexproof_version: SPEC_VERSION.into(),
            kind: "currency".into(),
            pack: "eu-gdpr".into(),
            pack_version: "0.1.0".into(),
            checked_at: "bad".into(),
            result: CurrencyResult::Current,
            sources: vec![CurrencySource {
                url: "https://example.org".into(),
                prior_sha256: None,
                current_sha256: None,
                status: SourceStatus::Unchanged,
                note: None,
            }],
            tool: "lexproof 0.1.0".into(),
        };
        let (verdict, signers) = verify_release_with_signers_at(
            &release,
            &citations,
            &reviews,
            &keys,
            Some(&cur),
            Some("2026-12-30T00:00:00Z"),
            Some(180),
        );
        assert_eq!(verdict.status, VerdictStatus::Invalid);
        assert!(signers.is_empty());
        let cur_check = verdict
            .checks
            .iter()
            .find(|c| c.name == "currency")
            .unwrap();
        assert!(!cur_check.messages.iter().any(|m| m.contains("older than")));
    }

    #[test]
    fn mismatched_reviewer_role_or_jurisdiction_fails_and_excludes_signer() {
        let (release, citations, reviews, mut keys) = fixture();
        keys[1].role = "Other Role".into();
        let (verdict, signers) =
            verify_release_with_signers_at(&release, &citations, &reviews, &keys, None, None, None);
        assert_eq!(verdict.status, VerdictStatus::Invalid);
        assert!(signers.is_empty());
        assert!(verdict.checks.iter().any(|c| {
            c.name == "reviews"
                && c.status == CheckStatus::Fail
                && c.messages
                    .iter()
                    .any(|m| m.contains("does not match key record role"))
        }));

        let (release, citations, reviews, mut keys) = fixture();
        keys[1].jurisdiction = "US".into();
        let (verdict, signers) =
            verify_release_with_signers_at(&release, &citations, &reviews, &keys, None, None, None);
        assert_eq!(verdict.status, VerdictStatus::Invalid);
        assert!(signers.is_empty());
        assert!(verdict.checks.iter().any(|c| {
            c.name == "reviews"
                && c.status == CheckStatus::Fail
                && c.messages
                    .iter()
                    .any(|m| m.contains("does not match key record jurisdiction"))
        }));
    }

    #[test]
    fn key_created_after_review_or_release_fails() {
        let (release, citations, reviews, mut keys) = fixture();
        keys[0].created_at = "2026-12-30T00:00:00Z".into();
        let (verdict, signers) =
            verify_release_with_signers_at(&release, &citations, &reviews, &keys, None, None, None);
        assert_eq!(verdict.status, VerdictStatus::Invalid);
        assert!(signers.is_empty());
        assert!(verdict.checks.iter().any(|c| {
            c.name == "release_signature"
                && c.status == CheckStatus::Fail
                && c.messages
                    .iter()
                    .any(|m| m.contains("created after the release"))
        }));

        let (release, citations, reviews, mut keys) = fixture();
        keys[1].created_at = "2026-12-30T00:00:00Z".into();
        let (verdict, signers) =
            verify_release_with_signers_at(&release, &citations, &reviews, &keys, None, None, None);
        assert_eq!(verdict.status, VerdictStatus::Invalid);
        assert!(signers.is_empty());
        assert!(verdict.checks.iter().any(|c| {
            c.name == "reviews"
                && c.status == CheckStatus::Fail
                && c.messages
                    .iter()
                    .any(|m| m.contains("created after the review"))
        }));
    }
}
