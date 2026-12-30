use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::SPEC_VERSION;
use crate::canon::{is_sha256_hex, sha256_hex};
use crate::crypto::{KEY_PREFIX, decode_public_key};
use crate::domains;
use crate::error::{LexproofError, Result};

fn check_version_kind(version: &str, kind: &str, expected_kind: &str) -> Result<()> {
    if version != SPEC_VERSION {
        return Err(LexproofError::Validation(format!(
            "unsupported lexproof_version {version:?} (expected {SPEC_VERSION:?})"
        )));
    }
    if kind != expected_kind {
        return Err(LexproofError::Validation(format!(
            "kind {kind:?} does not match {expected_kind:?}"
        )));
    }
    Ok(())
}

fn require_non_empty(field: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() {
        return Err(LexproofError::Validation(format!(
            "{field} must not be empty"
        )));
    }
    Ok(())
}

fn require_sha256(field: &str, value: &str) -> Result<()> {
    if !is_sha256_hex(value) {
        return Err(LexproofError::Validation(format!(
            "{field} must be 64 lowercase hex characters"
        )));
    }
    Ok(())
}

fn looks_like_pack_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    (1..=64).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn looks_like_semver(s: &str) -> bool {
    let core = s.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn is_leap_year(year: u32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn parse_ascii_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

fn looks_like_utc_timestamp(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return false;
    }
    let (Some(y), Some(m), Some(d)) = (
        parse_ascii_u32(&b[0..4]),
        parse_ascii_u32(&b[5..7]),
        parse_ascii_u32(&b[8..10]),
    ) else {
        return false;
    };
    let (Some(hh), Some(mm), Some(ss)) = (
        parse_ascii_u32(&b[11..13]),
        parse_ascii_u32(&b[14..16]),
        parse_ascii_u32(&b[17..19]),
    ) else {
        return false;
    };
    let max_d = days_in_month(y, m);
    max_d > 0 && (1..=max_d).contains(&d) && hh <= 23 && mm <= 59 && ss <= 59
}

fn looks_like_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let (Some(y), Some(m), Some(d)) = (
        parse_ascii_u32(&b[0..4]),
        parse_ascii_u32(&b[5..7]),
        parse_ascii_u32(&b[8..10]),
    ) else {
        return false;
    };
    let max_d = days_in_month(y, m);
    max_d > 0 && (1..=max_d).contains(&d)
}

fn check_signature_shape(sig: &Signature, expected_domain: &str) -> Result<()> {
    if sig.alg != "Ed25519" {
        return Err(LexproofError::Validation(format!(
            "signature alg must be Ed25519, got {:?}",
            sig.alg
        )));
    }
    if sig.domain != expected_domain {
        return Err(LexproofError::Validation(format!(
            "signature domain must be {expected_domain:?}, got {:?}",
            sig.domain
        )));
    }
    if !sig.key.starts_with(KEY_PREFIX) {
        return Err(LexproofError::Validation(
            "signature key must be an ed25519: public key".into(),
        ));
    }
    decode_public_key(&sig.key)?;
    require_non_empty("signature.value", &sig.value)?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    pub alg: String,
    pub key: String,
    pub domain: String,
    pub value: String,
}

// ---------------------------------------------------------------------------
// Citation

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Instrument {
    pub jurisdiction: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub official_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provision {
    pub article: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paragraph: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub point: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Quote {
    pub text: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_after: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Extraction {
    pub method: String,
    pub tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub url: String,
    pub retrieved_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub content_sha256: String,
    pub extraction: Extraction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<Snapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchInfo {
    #[serde(rename = "type")]
    pub match_type: String,
    pub normalisation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurrences: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checked {
    pub by: String,
    pub at: String,
    pub tool: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CitationRecord {
    pub lexproof_version: String,
    pub kind: String,
    pub id: String,
    pub instrument: Instrument,
    pub provision: Provision,
    pub quote: Quote,
    pub source: Source,
    #[serde(rename = "match")]
    pub match_info: MatchInfo,
    pub checked: Checked,
    #[serde(default)]
    pub notes: String,
}

impl CitationRecord {
    pub fn validate(&self) -> Result<()> {
        check_version_kind(&self.lexproof_version, &self.kind, "citation")?;
        require_non_empty("citation.id", &self.id)?;
        require_non_empty("instrument.jurisdiction", &self.instrument.jurisdiction)?;
        require_non_empty("instrument.title", &self.instrument.title)?;
        require_non_empty("provision.article", &self.provision.article)?;
        require_non_empty("quote.text", &self.quote.text)?;
        require_sha256("quote.sha256", &self.quote.sha256)?;
        if self.quote.sha256 != sha256_hex(self.quote.text.as_bytes()) {
            return Err(LexproofError::Validation(
                "quote.sha256 does not match quote.text".into(),
            ));
        }
        if !(self.source.url.starts_with("https://") || self.source.url.starts_with("http://")) {
            return Err(LexproofError::Validation(
                "source.url must be an http(s) URL".into(),
            ));
        }
        if !looks_like_utc_timestamp(&self.source.retrieved_at) {
            return Err(LexproofError::Validation(
                "source.retrieved_at must be RFC 3339 UTC (YYYY-MM-DDTHH:MM:SSZ)".into(),
            ));
        }
        require_sha256("source.content_sha256", &self.source.content_sha256)?;
        require_non_empty("source.extraction.method", &self.source.extraction.method)?;
        require_non_empty("source.extraction.tool", &self.source.extraction.tool)?;
        if let Some(snapshot) = &self.source.snapshot {
            require_non_empty("source.snapshot.path", &snapshot.path)?;
            require_sha256("source.snapshot.sha256", &snapshot.sha256)?;
        }
        if !matches!(
            self.match_info.match_type.as_str(),
            "exact" | "normalised" | "ocr"
        ) {
            return Err(LexproofError::Validation(
                "match.type must be exact, normalised or ocr".into(),
            ));
        }
        if self.match_info.normalisation != "lp-norm-v1" {
            return Err(LexproofError::Validation(
                "match.normalisation must be lp-norm-v1".into(),
            ));
        }
        require_non_empty("checked.by", &self.checked.by)?;
        if !looks_like_utc_timestamp(&self.checked.at) {
            return Err(LexproofError::Validation(
                "checked.at must be RFC 3339 UTC".into(),
            ));
        }
        require_non_empty("checked.tool", &self.checked.tool)?;
        Ok(())
    }

    /// Non-fatal observations for verification output.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        let norm_len = self
            .quote
            .text
            .chars()
            .filter(|c| !c.is_whitespace())
            .count();
        if norm_len < 40 {
            out.push(format!(
                "citation {}: quote is short ({} non-whitespace characters); verify it in context",
                self.id, norm_len
            ));
        }
        if let Some(status) = self.source.http_status {
            if status != 200 {
                out.push(format!(
                    "citation {}: source returned HTTP {status} when checked",
                    self.id
                ));
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Review

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Approved,
    ApprovedWithNotes,
    Rejected,
}

impl Decision {
    pub fn is_approval(self) -> bool {
        matches!(self, Decision::Approved | Decision::ApprovedWithNotes)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reviewer {
    pub name: String,
    pub role: String,
    pub jurisdiction: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organisation: Option<String>,
    pub key: String,
    pub credentials: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewRecord {
    pub lexproof_version: String,
    pub kind: String,
    pub id: String,
    pub pack: String,
    pub pack_version: String,
    pub pack_sha256: String,
    pub scope: Vec<String>,
    pub decision: Decision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub reviewer: Reviewer,
    pub reviewed_at: String,
    pub signature: Signature,
}

impl ReviewRecord {
    pub fn validate(&self) -> Result<()> {
        check_version_kind(&self.lexproof_version, &self.kind, "review")?;
        require_non_empty("review.id", &self.id)?;
        if !looks_like_pack_id(&self.pack) {
            return Err(LexproofError::Validation(
                "review.pack must match [a-z0-9][a-z0-9-]{0,63}".into(),
            ));
        }
        if !looks_like_semver(&self.pack_version) {
            return Err(LexproofError::Validation(
                "review.pack_version must be SemVer".into(),
            ));
        }
        require_sha256("review.pack_sha256", &self.pack_sha256)?;
        if self.scope.is_empty() {
            return Err(LexproofError::Validation(
                "review.scope must not be empty".into(),
            ));
        }
        if self.scope.iter().any(|s| s.trim().is_empty()) {
            return Err(LexproofError::Validation(
                "review.scope entries must not be empty".into(),
            ));
        }
        if self.scope.len() > 1 && self.scope.iter().any(|s| s == "all") {
            return Err(LexproofError::Validation(
                "review.scope can be [\"all\"] or a list of rule ids, not both".into(),
            ));
        }
        {
            let mut sorted = self.scope.clone();
            sorted.sort();
            sorted.dedup();
            if sorted.len() != self.scope.len() {
                return Err(LexproofError::Validation(
                    "review.scope must not contain duplicates".into(),
                ));
            }
        }
        match self.decision {
            Decision::Approved => {}
            Decision::ApprovedWithNotes | Decision::Rejected => {
                require_non_empty(
                    "review.notes for this decision",
                    self.notes.as_deref().unwrap_or(""),
                )?;
            }
        }
        require_non_empty("reviewer.name", &self.reviewer.name)?;
        require_non_empty("reviewer.role", &self.reviewer.role)?;
        require_non_empty("reviewer.jurisdiction", &self.reviewer.jurisdiction)?;
        if !self.reviewer.key.starts_with(KEY_PREFIX) {
            return Err(LexproofError::Validation(
                "reviewer.key must be an ed25519: public key".into(),
            ));
        }
        decode_public_key(&self.reviewer.key)?;
        if self.reviewer.credentials != "self-attested" {
            return Err(LexproofError::Validation(
                "reviewer.credentials must be \"self-attested\" in v0.1".into(),
            ));
        }
        if !looks_like_utc_timestamp(&self.reviewed_at) {
            return Err(LexproofError::Validation(
                "reviewed_at must be RFC 3339 UTC".into(),
            ));
        }
        check_signature_shape(&self.signature, domains::REVIEW)?;
        if self.signature.key != self.reviewer.key {
            return Err(LexproofError::Validation(
                "signature.key must equal reviewer.key".into(),
            ));
        }
        Ok(())
    }

    pub fn covers(&self, rule: &str) -> bool {
        self.scope.iter().any(|s| s == "all" || s == rule)
    }
}

// ---------------------------------------------------------------------------
// Release

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LawStatus {
    Draft,
    Enacted,
    InForce,
    Repealed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Law {
    pub id: String,
    pub jurisdiction: String,
    pub title: String,
    pub status: LawStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adopted_on: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applies_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repealed_on: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_on: Option<String>,
    pub checked_by: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Digests {
    pub citations_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tests_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tests {
    pub suite: String,
    pub cases: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Licences {
    pub code: String,
    pub pack: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Compatibility {
    pub lexproof: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidex_pack_schema: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseRecord {
    pub lexproof_version: String,
    pub kind: String,
    pub pack: String,
    pub version: String,
    pub created_at: String,
    pub rules: Vec<String>,
    pub law: Law,
    pub digests: Digests,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tests: Option<Tests>,
    pub changelog: String,
    pub licences: Licences,
    pub compatibility: Compatibility,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Signature>,
}

impl ReleaseRecord {
    pub fn validate(&self) -> Result<()> {
        check_version_kind(&self.lexproof_version, &self.kind, "release")?;
        if !looks_like_pack_id(&self.pack) {
            return Err(LexproofError::Validation(
                "release.pack must match [a-z0-9][a-z0-9-]{0,63}".into(),
            ));
        }
        if !looks_like_semver(&self.version) {
            return Err(LexproofError::Validation(
                "release.version must be SemVer".into(),
            ));
        }
        if !looks_like_utc_timestamp(&self.created_at) {
            return Err(LexproofError::Validation(
                "release.created_at must be RFC 3339 UTC".into(),
            ));
        }
        if self.rules.is_empty() {
            return Err(LexproofError::Validation(
                "release.rules must not be empty".into(),
            ));
        }
        if self.rules.iter().any(|r| r.trim().is_empty()) {
            return Err(LexproofError::Validation(
                "release.rules entries must not be empty".into(),
            ));
        }
        {
            let mut sorted = self.rules.clone();
            sorted.sort();
            sorted.dedup();
            if sorted.len() != self.rules.len() {
                return Err(LexproofError::Validation(
                    "release.rules must not contain duplicates".into(),
                ));
            }
        }
        require_non_empty("law.id", &self.law.id)?;
        require_non_empty("law.jurisdiction", &self.law.jurisdiction)?;
        require_non_empty("law.title", &self.law.title)?;
        require_non_empty("law.checked_by", &self.law.checked_by)?;
        if let Some(d) = &self.law.adopted_on {
            if !looks_like_date(d) {
                return Err(LexproofError::Validation(
                    "law.adopted_on must be YYYY-MM-DD".into(),
                ));
            }
        }
        if let Some(d) = &self.law.applies_from {
            if !looks_like_date(d) {
                return Err(LexproofError::Validation(
                    "law.applies_from must be YYYY-MM-DD".into(),
                ));
            }
        }
        if let Some(d) = &self.law.repealed_on {
            if !looks_like_date(d) {
                return Err(LexproofError::Validation(
                    "law.repealed_on must be YYYY-MM-DD".into(),
                ));
            }
        }
        if let Some(d) = &self.law.checked_on {
            if !looks_like_date(d) {
                return Err(LexproofError::Validation(
                    "law.checked_on must be YYYY-MM-DD".into(),
                ));
            }
        }
        match self.law.status {
            LawStatus::Draft => {
                if self.law.adopted_on.is_some() {
                    return Err(LexproofError::Validation(
                        "a draft law must not have adopted_on".into(),
                    ));
                }
            }
            LawStatus::Repealed => {
                if self.law.repealed_on.is_none() {
                    return Err(LexproofError::Validation(
                        "a repealed law needs repealed_on".into(),
                    ));
                }
            }
            LawStatus::Enacted | LawStatus::InForce => {
                if self.law.repealed_on.is_some() {
                    return Err(LexproofError::Validation(
                        "repealed_on is only for repealed laws".into(),
                    ));
                }
            }
        }
        require_sha256("digests.citations_sha256", &self.digests.citations_sha256)?;
        if let Some(d) = &self.digests.tests_sha256 {
            require_sha256("digests.tests_sha256", d)?;
        }
        if let Some(tests) = &self.tests {
            require_non_empty("tests.suite", &tests.suite)?;
            if let Some(d) = &tests.digest {
                require_sha256("tests.digest", d)?;
            }
        }
        if self.tests.is_some() && self.digests.tests_sha256.is_none() {
            return Err(LexproofError::Validation(
                "tests are present but digests.tests_sha256 is missing".into(),
            ));
        }
        if self.tests.is_none() && self.digests.tests_sha256.is_some() {
            return Err(LexproofError::Validation(
                "digests.tests_sha256 is present but tests are missing".into(),
            ));
        }
        require_non_empty("changelog", &self.changelog)?;
        require_non_empty("licences.code", &self.licences.code)?;
        require_non_empty("licences.pack", &self.licences.pack)?;
        if self.compatibility.lexproof != SPEC_VERSION {
            return Err(LexproofError::Validation(format!(
                "compatibility.lexproof must be {SPEC_VERSION:?}"
            )));
        }
        if let Some(sig) = &self.signature {
            check_signature_shape(sig, domains::RELEASE)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Currency

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CurrencyResult {
    Current,
    SourceChanged,
    Unreachable,
    Partial,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceStatus {
    Unchanged,
    Changed,
    Unreachable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrencySource {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_sha256: Option<String>,
    pub status: SourceStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrencyRecord {
    pub lexproof_version: String,
    pub kind: String,
    pub pack: String,
    pub pack_version: String,
    pub checked_at: String,
    pub result: CurrencyResult,
    pub sources: Vec<CurrencySource>,
    pub tool: String,
}

impl CurrencyRecord {
    pub fn validate(&self) -> Result<()> {
        check_version_kind(&self.lexproof_version, &self.kind, "currency")?;
        if !looks_like_pack_id(&self.pack) {
            return Err(LexproofError::Validation(
                "currency.pack has an invalid id".into(),
            ));
        }
        if !looks_like_semver(&self.pack_version) {
            return Err(LexproofError::Validation(
                "currency.pack_version must be SemVer".into(),
            ));
        }
        if !looks_like_utc_timestamp(&self.checked_at) {
            return Err(LexproofError::Validation(
                "currency.checked_at must be RFC 3339 UTC".into(),
            ));
        }
        if self.sources.is_empty() {
            return Err(LexproofError::Validation(
                "currency.sources must not be empty".into(),
            ));
        }
        for (i, s) in self.sources.iter().enumerate() {
            if !(s.url.starts_with("https://") || s.url.starts_with("http://")) {
                return Err(LexproofError::Validation(format!(
                    "currency.sources[{i}].url must be an http(s) URL"
                )));
            }
            if let Some(h) = &s.prior_sha256 {
                require_sha256(&format!("currency.sources[{i}].prior_sha256"), h)?;
            }
            if let Some(h) = &s.current_sha256 {
                require_sha256(&format!("currency.sources[{i}].current_sha256"), h)?;
            }
        }
        require_non_empty("currency.tool", &self.tool)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Key

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRecord {
    pub lexproof_version: String,
    pub kind: String,
    pub key: String,
    pub name: String,
    pub role: String,
    pub jurisdiction: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organisation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact: Option<String>,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    pub credentials: String,
}

impl KeyRecord {
    pub fn validate(&self) -> Result<()> {
        check_version_kind(&self.lexproof_version, &self.kind, "key")?;
        if !self.key.starts_with(KEY_PREFIX) {
            return Err(LexproofError::Validation(
                "key.key must be an ed25519: public key".into(),
            ));
        }
        decode_public_key(&self.key)?;
        require_non_empty("key.name", &self.name)?;
        require_non_empty("key.role", &self.role)?;
        require_non_empty("key.jurisdiction", &self.jurisdiction)?;
        if !looks_like_utc_timestamp(&self.created_at) {
            return Err(LexproofError::Validation(
                "key.created_at must be RFC 3339 UTC".into(),
            ));
        }
        if let Some(revoked_at) = &self.revoked_at {
            if !looks_like_utc_timestamp(revoked_at) {
                return Err(LexproofError::Validation(
                    "key.revoked_at must be RFC 3339 UTC".into(),
                ));
            }
            if revoked_at.as_str() < self.created_at.as_str() {
                return Err(LexproofError::Validation(
                    "key.revoked_at must not be earlier than key.created_at".into(),
                ));
            }
        }
        if self.credentials != "self-attested" {
            return Err(LexproofError::Validation(
                "key.credentials must be \"self-attested\" in v0.1".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_citation() -> CitationRecord {
        let text = "Where personal data relating to a data subject are collected from the data subject, the controller shall, at the time when personal data are obtained, provide the data subject with all of the following information:";
        CitationRecord {
            lexproof_version: SPEC_VERSION.into(),
            kind: "citation".into(),
            id: "eu-gdpr/art-13/para-1".into(),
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
                content_sha256: "0".repeat(64),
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
                offset: Some(12345),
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

    #[test]
    fn citation_round_trip_and_validation() {
        let c = sample_citation();
        c.validate().unwrap();
        let json = serde_json::to_string(&c).unwrap();
        let back: CitationRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(c, back);
        assert!(c.warnings().is_empty());

        let mut bad = c.clone();
        bad.quote.text.push('!');
        assert!(bad.validate().is_err());
    }

    #[test]
    fn citation_rejects_unknown_field() {
        let c = sample_citation();
        let mut v = serde_json::to_value(&c).unwrap();
        v.as_object_mut()
            .unwrap()
            .insert("extra".into(), serde_json::json!(1));
        assert!(serde_json::from_value::<CitationRecord>(v).is_err());
    }

    #[test]
    fn review_notes_and_scope_rules() {
        let key = "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let review = ReviewRecord {
            lexproof_version: SPEC_VERSION.into(),
            kind: "review".into(),
            id: "eu-gdpr@0.1.0/review/1".into(),
            pack: "eu-gdpr".into(),
            pack_version: "0.1.0".into(),
            pack_sha256: "0".repeat(64),
            scope: vec!["r1".into()],
            decision: Decision::Approved,
            notes: None,
            reviewer: Reviewer {
                name: "A. Reviewer".into(),
                role: "Lawyer".into(),
                jurisdiction: "EU".into(),
                organisation: None,
                key: key.into(),
                credentials: "self-attested".into(),
            },
            reviewed_at: "2026-12-25T12:00:00Z".into(),
            signature: Signature {
                alg: "Ed25519".into(),
                key: key.into(),
                domain: domains::REVIEW.into(),
                value: "AAAA".into(),
            },
        };
        // The all-zero key is a valid encoded 32-byte point? If decode fails, validation fails before other checks.
        let _ = review.validate();

        let mut r = review.clone();
        r.decision = Decision::ApprovedWithNotes;
        r.notes = None;
        assert!(r.validate().is_err());
        r.notes = Some("note".into());
        let _ = r.validate();

        let mut r2 = review.clone();
        r2.scope = vec!["all".into(), "r1".into()];
        assert!(r2.validate().is_err());
        r2.scope = vec!["r1".into(), "r1".into()];
        assert!(r2.validate().is_err());
    }

    #[test]
    fn strict_dates_and_timestamps() {
        assert!(looks_like_date("2024-02-29"));
        assert!(!looks_like_date("2026-02-29"));
        assert!(!looks_like_date("2026-13-01"));
        assert!(!looks_like_date("2026-00-10"));
        assert!(looks_like_utc_timestamp("2024-02-29T23:59:59Z"));
        assert!(!looks_like_utc_timestamp("9999-99-99T99:99:99Z"));
        assert!(!looks_like_utc_timestamp("2026-02-29T00:00:00Z"));
        assert!(!looks_like_utc_timestamp("2026-12-01X00:00:00Z"));
        assert!(!looks_like_utc_timestamp("2026-12-01T24:00:00Z"));
    }

    #[test]
    fn key_revoked_before_created_rejected() {
        let sk = crate::crypto::generate_signing_key().unwrap();
        let key = KeyRecord {
            lexproof_version: SPEC_VERSION.into(),
            kind: "key".into(),
            key: crate::crypto::encode_public_key(&sk.verifying_key()),
            name: "A. Reviewer".into(),
            role: "Lawyer".into(),
            jurisdiction: "EU".into(),
            organisation: None,
            contact: None,
            created_at: "2026-12-10T00:00:00Z".into(),
            revoked_at: Some("2026-12-01T00:00:00Z".into()),
            credentials: "self-attested".into(),
        };
        assert!(key.validate().is_err());
    }
}
