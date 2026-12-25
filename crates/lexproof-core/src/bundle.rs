use std::path::Path;

use crate::error::Result;
use crate::records::{CitationRecord, CurrencyRecord, KeyRecord, ReleaseRecord, ReviewRecord};
use crate::verify::{Verdict, verify_release, verify_release_at};

/// A self-contained release directory:
/// `release.json`, `citations.json`, `reviews.json`, `keys.json`, optional `currency.json`.
#[derive(Debug, Clone)]
pub struct ReleaseBundle {
    pub release: ReleaseRecord,
    pub citations: Vec<CitationRecord>,
    pub reviews: Vec<ReviewRecord>,
    pub keys: Vec<KeyRecord>,
    pub currency: Option<CurrencyRecord>,
}

pub fn load_release_dir(dir: &Path) -> Result<ReleaseBundle> {
    let read = |name: &str| -> Result<String> { Ok(std::fs::read_to_string(dir.join(name))?) };
    let release: ReleaseRecord = serde_json::from_str(&read("release.json")?)?;
    let citations: Vec<CitationRecord> = serde_json::from_str(&read("citations.json")?)?;
    let reviews: Vec<ReviewRecord> = serde_json::from_str(&read("reviews.json")?)?;
    let keys: Vec<KeyRecord> = serde_json::from_str(&read("keys.json")?)?;
    let currency_path = dir.join("currency.json");
    let currency = if currency_path.exists() {
        Some(serde_json::from_str(&std::fs::read_to_string(
            currency_path,
        )?)?)
    } else {
        None
    };
    Ok(ReleaseBundle {
        release,
        citations,
        reviews,
        keys,
        currency,
    })
}

/// Load and verify a release directory.
pub fn verify_dir(dir: &Path) -> Result<Verdict> {
    let bundle = load_release_dir(dir)?;
    Ok(verify_release(
        &bundle.release,
        &bundle.citations,
        &bundle.reviews,
        &bundle.keys,
        bundle.currency.as_ref(),
    ))
}

/// Load and verify a release directory, with an optional currency age check.
pub fn verify_dir_at(
    dir: &Path,
    now: Option<&str>,
    max_currency_days: Option<i64>,
) -> Result<Verdict> {
    let bundle = load_release_dir(dir)?;
    Ok(verify_release_at(
        &bundle.release,
        &bundle.citations,
        &bundle.reviews,
        &bundle.keys,
        bundle.currency.as_ref(),
        now,
        max_currency_days,
    ))
}
