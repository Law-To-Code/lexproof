use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use crate::error::{LexproofError, Result};
use crate::records::{CitationRecord, CurrencyRecord, KeyRecord, ReleaseRecord, ReviewRecord};
use crate::verify::{Verdict, verify_release, verify_release_at, verify_release_with_signers_at};

/// Maximum size of any single JSON record file read by `load_release_dir` (20 MiB).
pub const MAX_RECORD_FILE_BYTES: u64 = 20 * 1024 * 1024;

/// Read a regular (non-symlink) UTF-8 file up to `limit` bytes.
fn read_bounded_utf8(path: &Path, label: &str, limit: u64) -> Result<String> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(LexproofError::Validation(format!(
            "{label}: refusing to read symlink"
        )));
    }
    if !meta.is_file() {
        return Err(LexproofError::Validation(format!(
            "{label}: not a regular file"
        )));
    }
    if meta.len() > limit {
        return Err(LexproofError::Validation(format!(
            "{label}: file exceeds {limit} byte limit"
        )));
    }
    let file = File::open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let opened = file.metadata()?;
        if !opened.is_file() || opened.dev() != meta.dev() || opened.ino() != meta.ino() {
            return Err(LexproofError::Validation(format!(
                "{label}: file changed while opening"
            )));
        }
    }
    let mut buf = Vec::new();
    file.take(limit + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(LexproofError::Validation(format!(
            "{label}: file exceeds {limit} byte limit"
        )));
    }
    String::from_utf8(buf)
        .map_err(|e| LexproofError::Validation(format!("{label}: invalid UTF-8: {e}")))
}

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
    let dir_meta = fs::symlink_metadata(dir)?;
    if dir_meta.file_type().is_symlink() {
        return Err(LexproofError::Validation(
            "release directory: refusing to read symlink".into(),
        ));
    }
    if !dir_meta.is_dir() {
        return Err(LexproofError::Validation(
            "release directory: not a directory".into(),
        ));
    }
    let read = |name: &str| -> Result<String> {
        read_bounded_utf8(&dir.join(name), name, MAX_RECORD_FILE_BYTES)
    };
    let release: ReleaseRecord = serde_json::from_str(&read("release.json")?)?;
    let citations: Vec<CitationRecord> = serde_json::from_str(&read("citations.json")?)?;
    let reviews: Vec<ReviewRecord> = serde_json::from_str(&read("reviews.json")?)?;
    let keys: Vec<KeyRecord> = serde_json::from_str(&read("keys.json")?)?;
    let currency_path = dir.join("currency.json");
    let currency = match fs::symlink_metadata(&currency_path) {
        Ok(_) => Some(serde_json::from_str(&read_bounded_utf8(
            &currency_path,
            "currency.json",
            MAX_RECORD_FILE_BYTES,
        )?)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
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

/// Load and verify a release directory once, returning both the verdict and the names of
/// reviewers whose approving reviews passed every verification check.
pub fn verify_dir_with_signers_at(
    dir: &Path,
    now: Option<&str>,
    max_currency_days: Option<i64>,
) -> Result<(Verdict, Vec<String>)> {
    let bundle = load_release_dir(dir)?;
    Ok(verify_release_with_signers_at(
        &bundle.release,
        &bundle.citations,
        &bundle.reviews,
        &bundle.keys,
        bundle.currency.as_ref(),
        now,
        max_currency_days,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!(
            "lexproof-core-bundle-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn read_bounded_utf8_rejects_oversized_file() {
        let dir = temp_dir("oversized");
        let path = dir.join("big.json");
        fs::write(&path, "1234567890").unwrap();
        let err = read_bounded_utf8(&path, "big.json", 5).unwrap_err();
        assert!(err.to_string().contains("exceeds 5 byte limit"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn load_release_dir_rejects_symlink() {
        let dir = temp_dir("symlink");
        let real = dir.join("real.json");
        fs::write(&real, "{}").unwrap();
        std::os::unix::fs::symlink(&real, dir.join("release.json")).unwrap();
        let err = load_release_dir(&dir).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn load_release_dir_rejects_symlink_dir() {
        let dir = temp_dir("symlink-dir");
        let real_dir = dir.join("real");
        let link_dir = dir.join("link");
        fs::create_dir_all(&real_dir).unwrap();
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
        let err = load_release_dir(&link_dir).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }
}
