use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use lexproof_core::SPEC_VERSION;
use lexproof_core::crypto::{decode_public_key, verify_record};
use lexproof_core::domains;
use lexproof_core::records::{CurrencyResult, Decision, KeyRecord, LawStatus};
use lexproof_core::verify::{CheckStatus, VerdictStatus, release_id, verify_release};
use lexproof_core::{ReleaseBundle, load_release_dir};
use serde::{Deserialize, Serialize};

use crate::util::{now_rfc3339, write_json};

#[derive(Subcommand, Debug)]
pub enum RegistryCommand {
    /// Build a static registry (index.json and HTML) from a packs directory
    Build {
        #[arg(long)]
        packs: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Search a built registry index
    Search {
        query: String,
        #[arg(long, default_value = "index.json")]
        index: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Index {
    lexproof_version: String,
    generated_at: String,
    entries: Vec<IndexEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IndexEntry {
    pack: String,
    version: String,
    path: String,
    release_id: Option<String>,
    law: Option<IndexLaw>,
    created_at: Option<String>,
    citations: usize,
    reviews: IndexReviews,
    currency: Option<IndexCurrency>,
    verdict: String,
    warnings: usize,
    failures: usize,
    checks: Vec<IndexCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IndexLaw {
    id: String,
    jurisdiction: String,
    title: String,
    status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    adopted_on: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    applies_from: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct IndexReviews {
    count: usize,
    approvals: usize,
    signers: Vec<IndexSigner>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IndexSigner {
    name: String,
    role: String,
    jurisdiction: String,
    key: String,
    decision: String,
    scope: Vec<String>,
    reviewed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IndexCurrency {
    result: String,
    checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IndexCheck {
    name: String,
    status: String,
    messages: Vec<String>,
}

#[derive(Debug, Serialize)]
struct BuildSummary {
    entries: usize,
    verified: usize,
    verified_with_warnings: usize,
    invalid: usize,
    out: String,
}

fn law_status_str(status: LawStatus) -> &'static str {
    match status {
        LawStatus::Draft => "draft",
        LawStatus::Enacted => "enacted",
        LawStatus::InForce => "in_force",
        LawStatus::Repealed => "repealed",
    }
}

fn decision_str(decision: Decision) -> &'static str {
    match decision {
        Decision::Approved => "approved",
        Decision::ApprovedWithNotes => "approved_with_notes",
        Decision::Rejected => "rejected",
    }
}

fn currency_result_str(result: CurrencyResult) -> &'static str {
    match result {
        CurrencyResult::Current => "current",
        CurrencyResult::SourceChanged => "source_changed",
        CurrencyResult::Unreachable => "unreachable",
        CurrencyResult::Partial => "partial",
    }
}

fn verdict_str(status: VerdictStatus) -> &'static str {
    match status {
        VerdictStatus::Verified => "verified",
        VerdictStatus::VerifiedWithWarnings => "verified_with_warnings",
        VerdictStatus::Invalid => "invalid",
    }
}

fn check_status_str(status: CheckStatus) -> &'static str {
    match status {
        CheckStatus::Pass => "pass",
        CheckStatus::Warn => "warn",
        CheckStatus::Fail => "fail",
    }
}

fn load_top_keys(packs_root: &Path) -> Vec<KeyRecord> {
    let keys_dir = packs_root.join("keys");
    let Ok(entries) = fs::read_dir(&keys_dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(std::result::Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    paths.sort();
    let mut keys = Vec::new();
    for path in paths {
        let parsed = fs::read_to_string(&path)
            .with_context(|| format!("read {}", path.display()))
            .and_then(|text| {
                serde_json::from_str::<KeyRecord>(&text)
                    .with_context(|| format!("parse {}", path.display()))
            });
        match parsed {
            Ok(key) => match key.validate() {
                Ok(()) => keys.push(key),
                Err(e) => eprintln!("warning: ignoring key record {}: {e}", path.display()),
            },
            Err(e) => eprintln!("warning: ignoring key file {}: {e:#}", path.display()),
        }
    }
    keys
}

fn find_release_dirs(packs_root: &Path) -> Result<Vec<(String, String, PathBuf)>> {
    let packs_dir = packs_root.join("packs");
    if !packs_dir.is_dir() {
        bail!("packs directory not found: {}", packs_dir.display());
    }
    let mut dirs = Vec::new();
    for pack_entry in
        fs::read_dir(&packs_dir).with_context(|| format!("read {}", packs_dir.display()))?
    {
        let pack_entry = pack_entry?;
        if !pack_entry.file_type()?.is_dir() {
            continue;
        }
        let pack_name = pack_entry.file_name().to_string_lossy().into_owned();
        for version_entry in fs::read_dir(pack_entry.path())
            .with_context(|| format!("read {}", pack_entry.path().display()))?
        {
            let version_entry = version_entry?;
            if !version_entry.file_type()?.is_dir() {
                continue;
            }
            let version_name = version_entry.file_name().to_string_lossy().into_owned();
            dirs.push((pack_name.clone(), version_name, version_entry.path()));
        }
    }
    dirs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(dirs)
}

fn valid_approval_signers(bundle: &ReleaseBundle, release_id: &str) -> Vec<IndexSigner> {
    let keymap: HashMap<&str, &KeyRecord> = bundle
        .keys
        .iter()
        .map(|key| (key.key.as_str(), key))
        .collect();
    let mut signers = Vec::new();
    for review in &bundle.reviews {
        if !review.decision.is_approval() {
            continue;
        }
        if review.validate().is_err() {
            continue;
        }
        if review.pack != bundle.release.pack
            || review.pack_version != bundle.release.version
            || review.pack_sha256 != release_id
        {
            continue;
        }
        let Ok(public_key) = decode_public_key(&review.reviewer.key) else {
            continue;
        };
        let Ok(value) = serde_json::to_value(review) else {
            continue;
        };
        if verify_record(
            &public_key,
            domains::REVIEW,
            &value,
            &review.signature.value,
        )
        .is_err()
        {
            continue;
        }
        let Some(key_record) = keymap.get(review.reviewer.key.as_str()) else {
            continue;
        };
        if let Some(revoked_at) = &key_record.revoked_at {
            if revoked_at.as_str() <= review.reviewed_at.as_str() {
                continue;
            }
        }
        signers.push(IndexSigner {
            name: review.reviewer.name.clone(),
            role: review.reviewer.role.clone(),
            jurisdiction: review.reviewer.jurisdiction.clone(),
            key: review.reviewer.key.clone(),
            decision: decision_str(review.decision).to_string(),
            scope: review.scope.clone(),
            reviewed_at: review.reviewed_at.clone(),
        });
    }
    signers
}

fn invalid_load_entry(pack: &str, version: &str, message: String) -> IndexEntry {
    IndexEntry {
        pack: pack.to_string(),
        version: version.to_string(),
        path: format!("packs/{pack}/{version}"),
        release_id: None,
        law: None,
        created_at: None,
        citations: 0,
        reviews: IndexReviews::default(),
        currency: None,
        verdict: "invalid".to_string(),
        warnings: 0,
        failures: 1,
        checks: vec![IndexCheck {
            name: "load".to_string(),
            status: "fail".to_string(),
            messages: vec![message],
        }],
    }
}

fn build_entry(
    pack: &str,
    version: &str,
    dir: &Path,
    top_keys: &[KeyRecord],
) -> (IndexEntry, Option<ReleaseBundle>) {
    let mut bundle = match load_release_dir(dir) {
        Ok(bundle) => bundle,
        Err(e) => {
            let entry = invalid_load_entry(pack, version, format!("{e}"));
            return (entry, None);
        }
    };
    for key in top_keys {
        if !bundle.keys.iter().any(|existing| existing.key == key.key) {
            bundle.keys.push(key.clone());
        }
    }
    let verdict = verify_release(
        &bundle.release,
        &bundle.citations,
        &bundle.reviews,
        &bundle.keys,
        bundle.currency.as_ref(),
    );
    let rid = verdict
        .release_id
        .clone()
        .or_else(|| release_id(&bundle.release).ok());
    let signers = rid
        .as_deref()
        .map(|id| valid_approval_signers(&bundle, id))
        .unwrap_or_default();

    let checks: Vec<IndexCheck> = verdict
        .checks
        .iter()
        .map(|check| IndexCheck {
            name: check.name.clone(),
            status: check_status_str(check.status).to_string(),
            messages: check.messages.clone(),
        })
        .collect();
    let warnings = verdict
        .checks
        .iter()
        .filter(|c| c.status == CheckStatus::Warn)
        .map(|c| c.messages.len())
        .sum();
    let failures = verdict
        .checks
        .iter()
        .filter(|c| c.status == CheckStatus::Fail)
        .map(|c| c.messages.len())
        .sum();
    let law = IndexLaw {
        id: bundle.release.law.id.clone(),
        jurisdiction: bundle.release.law.jurisdiction.clone(),
        title: bundle.release.law.title.clone(),
        status: law_status_str(bundle.release.law.status).to_string(),
        adopted_on: bundle.release.law.adopted_on.clone(),
        applies_from: bundle.release.law.applies_from.clone(),
    };
    let currency = bundle.currency.as_ref().map(|c| IndexCurrency {
        result: currency_result_str(c.result).to_string(),
        checked_at: c.checked_at.clone(),
    });
    let entry = IndexEntry {
        pack: pack.to_string(),
        version: version.to_string(),
        path: format!("packs/{pack}/{version}"),
        release_id: rid,
        law: Some(law),
        created_at: Some(bundle.release.created_at.clone()),
        citations: bundle.citations.len(),
        reviews: IndexReviews {
            count: bundle.reviews.len(),
            approvals: signers.len(),
            signers,
        },
        currency,
        verdict: verdict_str(verdict.status).to_string(),
        warnings,
        failures,
        checks,
    };
    (entry, Some(bundle))
}

fn build_registry(packs_root: &Path, out: &Path) -> Result<BuildSummary> {
    let top_keys = load_top_keys(packs_root);
    let release_dirs = find_release_dirs(packs_root)?;
    let mut entries = Vec::with_capacity(release_dirs.len());
    let mut bundles: Vec<Option<ReleaseBundle>> = Vec::with_capacity(release_dirs.len());
    for (pack, version, dir) in &release_dirs {
        let (entry, bundle) = build_entry(pack, version, dir, &top_keys);
        entries.push(entry);
        bundles.push(bundle);
    }
    let index = Index {
        lexproof_version: SPEC_VERSION.to_string(),
        generated_at: now_rfc3339(),
        entries,
    };
    fs::create_dir_all(out).with_context(|| format!("create {}", out.display()))?;
    write_json(&out.join("index.json"), &index)?;
    fs::write(out.join("index.html"), render_index_html(&index))
        .with_context(|| format!("write {}", out.join("index.html").display()))?;
    for (entry, bundle) in index.entries.iter().zip(bundles.iter()) {
        let page_dir = out.join("packs").join(&entry.pack).join(&entry.version);
        fs::create_dir_all(&page_dir).with_context(|| format!("create {}", page_dir.display()))?;
        fs::write(
            page_dir.join("index.html"),
            render_detail_page(entry, bundle.as_ref()),
        )
        .with_context(|| format!("write {}", page_dir.join("index.html").display()))?;
    }
    let verified = index
        .entries
        .iter()
        .filter(|e| e.verdict == "verified")
        .count();
    let verified_with_warnings = index
        .entries
        .iter()
        .filter(|e| e.verdict == "verified_with_warnings")
        .count();
    let invalid = index.entries.len() - verified - verified_with_warnings;
    Ok(BuildSummary {
        entries: index.entries.len(),
        verified,
        verified_with_warnings,
        invalid,
        out: out.display().to_string(),
    })
}

fn load_index(path: &Path) -> Result<Index> {
    let text =
        fs::read_to_string(path).with_context(|| format!("read index {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("parse index {}", path.display()))
}

fn search_entries<'a>(index: &'a Index, query: &str) -> Vec<&'a IndexEntry> {
    let needle = query.to_lowercase();
    index
        .entries
        .iter()
        .filter(|entry| {
            let mut fields: Vec<&str> = vec![entry.pack.as_str(), entry.version.as_str()];
            if let Some(law) = &entry.law {
                fields.push(law.title.as_str());
                fields.push(law.jurisdiction.as_str());
                fields.push(law.status.as_str());
            }
            for signer in &entry.reviews.signers {
                fields.push(signer.name.as_str());
            }
            fields
                .iter()
                .any(|field| field.to_lowercase().contains(&needle))
        })
        .collect()
}

pub fn run(command: RegistryCommand) -> Result<i32> {
    match command {
        RegistryCommand::Build { packs, out, json } => {
            let summary = build_registry(&packs, &out)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "registry built: {} entries ({} verified, {} with warnings, {} invalid) -> {}",
                    summary.entries,
                    summary.verified,
                    summary.verified_with_warnings,
                    summary.invalid,
                    summary.out
                );
            }
            Ok(0)
        }
        RegistryCommand::Search { query, index, json } => {
            let index = load_index(&index)?;
            let matches = search_entries(&index, &query);
            if json {
                println!("{}", serde_json::to_string_pretty(&matches)?);
            } else if matches.is_empty() {
                println!("no matches for {query:?}");
            } else {
                for entry in &matches {
                    let law = entry
                        .law
                        .as_ref()
                        .map(|l| format!("{} ({})", l.title, l.jurisdiction))
                        .unwrap_or_else(|| "-".to_string());
                    println!(
                        "{}@{}  [{}]  {}",
                        entry.pack, entry.version, entry.verdict, law
                    );
                }
            }
            Ok(0)
        }
    }
}

// ---------------------------------------------------------------------------
// HTML

const FOOTER: &str = "Evidence for a human to check. Not legal advice, not a certification.";

const CSS: &str = r#"
:root { color-scheme: light dark; }
body { font-family: system-ui, -apple-system, "Segoe UI", sans-serif; line-height: 1.45; margin: 2rem auto; max-width: 1120px; padding: 0 1rem; color: #171717; background: #ffffff; }
a { color: #1d4ed8; }
h1 { font-size: 1.6rem; margin-bottom: 0.25rem; }
h2 { font-size: 1.2rem; margin-top: 2rem; border-bottom: 1px solid #d4d4d4; padding-bottom: 0.2rem; }
table { border-collapse: collapse; width: 100%; margin: 0.75rem 0 1.5rem; font-size: 0.92rem; }
th, td { border: 1px solid #d4d4d4; padding: 0.4rem 0.55rem; text-align: left; vertical-align: top; }
th { background: #f5f5f5; }
code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.86em; overflow-wrap: anywhere; }
.badge { display: inline-block; border-radius: 999px; padding: 0.1rem 0.55rem; font-size: 0.8rem; font-weight: 600; border: 1px solid transparent; white-space: nowrap; }
.badge.ok { background: #dcfce7; color: #166534; border-color: #86efac; }
.badge.warn { background: #fef3c7; color: #92400e; border-color: #fcd34d; }
.badge.bad { background: #fee2e2; color: #991b1b; border-color: #fca5a5; }
.badge.draft { background: #ffedd5; color: #9a3412; border-color: #fdba74; }
.draft-warning { border: 2px solid #f97316; background: #fff7ed; color: #7c2d12; padding: 0.75rem 1rem; border-radius: 0.4rem; font-size: 1.02rem; }
.checks > li { margin-bottom: 0.7rem; }
.checks ul { margin-top: 0.25rem; }
.quote { max-width: 34rem; }
.footer { margin-top: 3rem; padding-top: 1rem; border-top: 1px solid #d4d4d4; font-size: 0.9rem; color: #525252; }
.muted { color: #525252; }
"#;

/// Escape text for HTML text and double/single-quoted attribute contexts.
fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn excerpt(input: &str, max_chars: usize) -> String {
    let mut chars = input.chars();
    let mut out: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        out.push('…');
    }
    out
}

fn short_hash(hash: &str) -> String {
    if hash.chars().count() > 16 {
        let mut out: String = hash.chars().take(16).collect();
        out.push('…');
        out
    } else {
        hash.to_string()
    }
}

fn encode_path_segment(segment: &str) -> String {
    let mut out = String::new();
    for byte in segment.as_bytes() {
        let ch = *byte as char;
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '~') {
            out.push(ch);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn badge_class(verdict: &str) -> &'static str {
    match verdict {
        "verified" => "ok",
        "verified_with_warnings" => "warn",
        _ => "bad",
    }
}

fn provision_text(provision: &lexproof_core::records::Provision) -> String {
    let mut out = format!("art {}", provision.article);
    if let Some(paragraph) = &provision.paragraph {
        out.push_str(&format!("({paragraph})"));
    }
    if let Some(point) = &provision.point {
        out.push_str(&format!(" pt {point}"));
    }
    if let Some(annex) = &provision.annex {
        out.push_str(&format!(" annex {annex}"));
    }
    out
}

fn page_start(title: &str) -> String {
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>{}</title>\n<style>{}</style>\n</head>\n<body>\n",
        escape_html(title),
        CSS
    )
}

fn page_end() -> String {
    format!(
        "<footer class=\"footer\"><p>{}</p></footer>\n</body>\n</html>\n",
        FOOTER
    )
}

fn render_index_html(index: &Index) -> String {
    let mut html = page_start("Lexproof registry");
    html.push_str("<h1>Lexproof registry</h1>\n");
    html.push_str(&format!(
        "<p class=\"muted\">Generated <time datetime=\"{}\">{}</time> · {} entries</p>\n",
        escape_html(&index.generated_at),
        escape_html(&index.generated_at),
        index.entries.len()
    ));
    html.push_str("<table>\n<thead><tr><th>Pack</th><th>Version</th><th>Law</th><th>Jurisdiction</th><th>Verdict</th><th>Approvals</th><th>Currency</th><th></th></tr></thead>\n<tbody>\n");
    for entry in &index.entries {
        let href = format!(
            "packs/{}/{}/index.html",
            encode_path_segment(&entry.pack),
            encode_path_segment(&entry.version)
        );
        let (law_text, jurisdiction_text) = match &entry.law {
            Some(law) => {
                let mut text = escape_html(&law.title);
                if law.status == "draft" {
                    text.push_str(" <span class=\"badge draft\">draft</span>");
                }
                (text, escape_html(&law.jurisdiction))
            }
            None => ("—".to_string(), "—".to_string()),
        };
        let currency = entry
            .currency
            .as_ref()
            .map(|c| escape_html(&c.result))
            .unwrap_or_else(|| "—".to_string());
        html.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td><span class=\"badge {}\">{}</span></td><td>{}/{} approval(s)</td><td>{}</td><td><a href=\"{}\">details</a></td></tr>\n",
            escape_html(&entry.pack),
            escape_html(&entry.version),
            law_text,
            jurisdiction_text,
            badge_class(&entry.verdict),
            escape_html(&entry.verdict),
            entry.reviews.approvals,
            entry.reviews.count,
            currency,
            escape_html(&href),
        ));
    }
    html.push_str("</tbody>\n</table>\n");
    html.push_str(&page_end());
    html
}

fn render_detail_page(entry: &IndexEntry, bundle: Option<&ReleaseBundle>) -> String {
    let title = format!("{}@{}", entry.pack, entry.version);
    let mut html = page_start(&title);
    html.push_str("<p><a href=\"../../../index.html\">← registry index</a></p>\n");
    html.push_str(&format!("<h1>{}</h1>\n", escape_html(&title)));

    match &entry.law {
        Some(law) => {
            if law.status == "draft" {
                html.push_str("<p class=\"draft-warning\"><strong>Draft law.</strong> This pack is built on a draft text. Nothing passes, and the text can change before adoption.</p>\n");
            }
            html.push_str(&format!(
                "<p><strong>Law:</strong> {} ({}) · status: <span class=\"badge {}\">{}</span></p>\n",
                escape_html(&law.title),
                escape_html(&law.jurisdiction),
                if law.status == "draft" { "draft" } else { "ok" },
                escape_html(&law.status)
            ));
            if law.adopted_on.is_some() || law.applies_from.is_some() {
                html.push_str("<p class=\"muted\">");
                if let Some(adopted) = &law.adopted_on {
                    html.push_str(&format!("Adopted {}. ", escape_html(adopted)));
                }
                if let Some(applies) = &law.applies_from {
                    html.push_str(&format!("Applies from {}.", escape_html(applies)));
                }
                html.push_str("</p>\n");
            }
        }
        None => {
            html.push_str(
                "<p><strong>Law:</strong> not available (release could not be loaded).</p>\n",
            );
        }
    }

    html.push_str(&format!(
        "<p><strong>Release id:</strong> <code>{}</code></p>\n",
        entry
            .release_id
            .as_deref()
            .map(escape_html)
            .unwrap_or_else(|| "unavailable".to_string())
    ));
    html.push_str(&format!(
        "<p><strong>Verdict:</strong> <span class=\"badge {}\">{}</span></p>\n",
        badge_class(&entry.verdict),
        escape_html(&entry.verdict)
    ));

    html.push_str("<h2>Verification checks</h2>\n<ul class=\"checks\">\n");
    for check in &entry.checks {
        let class = match check.status.as_str() {
            "pass" => "ok",
            "warn" => "warn",
            _ => "bad",
        };
        html.push_str(&format!(
            "<li><strong>{}</strong> <span class=\"badge {}\">{}</span>",
            escape_html(&check.name),
            class,
            escape_html(&check.status)
        ));
        if !check.messages.is_empty() {
            html.push_str("<ul>");
            for message in &check.messages {
                html.push_str(&format!("<li>{}</li>", escape_html(message)));
            }
            html.push_str("</ul>");
        }
        html.push_str("</li>\n");
    }
    html.push_str("</ul>\n");

    match bundle {
        Some(bundle) => {
            html.push_str(&format!(
                "<h2>Citations ({})</h2>\n",
                bundle.citations.len()
            ));
            if bundle.citations.is_empty() {
                html.push_str("<p>No citations.</p>\n");
            } else {
                html.push_str("<table>\n<thead><tr><th>ID</th><th>Provision</th><th>Quote excerpt</th><th>Source</th><th>Match</th><th>Quote SHA-256</th><th>Source SHA-256</th></tr></thead>\n<tbody>\n");
                for citation in &bundle.citations {
                    let provision = provision_text(&citation.provision);
                    let source_url = &citation.source.url;
                    let source_cell = if source_url.starts_with("https://")
                        || source_url.starts_with("http://")
                    {
                        format!(
                            "<a href=\"{}\">{}</a>",
                            escape_html(source_url),
                            escape_html(&excerpt(source_url, 80))
                        )
                    } else {
                        escape_html(&excerpt(source_url, 80))
                    };
                    html.push_str(&format!(
                        "<tr><td><code>{}</code></td><td>{}</td><td class=\"quote\">{}</td><td>{}</td><td>{}</td><td><code>{}</code></td><td><code>{}</code></td></tr>\n",
                        escape_html(&citation.id),
                        escape_html(&provision),
                        escape_html(&excerpt(&citation.quote.text, 160)),
                        source_cell,
                        escape_html(&citation.match_info.match_type),
                        escape_html(&short_hash(&citation.quote.sha256)),
                        escape_html(&short_hash(&citation.source.content_sha256)),
                    ));
                }
                html.push_str("</tbody>\n</table>\n");
            }

            html.push_str(&format!("<h2>Reviews ({})</h2>\n", bundle.reviews.len()));
            if bundle.reviews.is_empty() {
                html.push_str("<p>No reviews.</p>\n");
            } else {
                html.push_str("<table>\n<thead><tr><th>Reviewer</th><th>Role</th><th>Jurisdiction</th><th>Credentials</th><th>Decision</th><th>Scope</th><th>Reviewed at</th><th>Key</th></tr></thead>\n<tbody>\n");
                for review in &bundle.reviews {
                    html.push_str(&format!(
                        "<tr><td>{}</td><td>{}</td><td>{}</td><td><span class=\"badge draft\">{}</span></td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>\n",
                        escape_html(&review.reviewer.name),
                        escape_html(&review.reviewer.role),
                        escape_html(&review.reviewer.jurisdiction),
                        escape_html(&review.reviewer.credentials),
                        escape_html(decision_str(review.decision)),
                        escape_html(&review.scope.join(", ")),
                        escape_html(&review.reviewed_at),
                        escape_html(&review.reviewer.key),
                    ));
                }
                html.push_str("</tbody>\n</table>\n");
            }
        }
        None => {
            html.push_str("<h2>Release</h2>\n<p>This release could not be loaded; see the load message above.</p>\n");
        }
    }

    html.push_str(&page_end());
    html
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use lexproof_core::canon::{sha256_hex, sha256_of_canonical};
    use lexproof_core::crypto::{encode_public_key, generate_signing_key, sign_record};
    use lexproof_core::records::{
        Checked, CitationRecord, Compatibility, Digests, Extraction, Instrument, Law, Licences,
        MatchInfo, Provision, Quote, ReleaseRecord, ReviewRecord, Reviewer, Signature, Source,
        Tests,
    };
    use lexproof_core::verify::citations_digest;
    use tempfile::tempdir;

    fn key_record(sk: &SigningKey, name: &str, role: &str) -> KeyRecord {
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
            revoked_at: None,
            credentials: "self-attested".into(),
        }
    }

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
        let sig = sign_record(sk, domains::REVIEW, &value).unwrap();
        review.signature.value = sig;
        review
    }

    fn write_valid_release(packs_root: &Path, reviewer_name: &str) {
        let publisher = generate_signing_key().unwrap();
        let reviewer = generate_signing_key().unwrap();
        let citations = vec![sample_citation()];
        let tests = Tests {
            suite: "scratch".into(),
            cases: 1,
            metrics: None,
            digest: None,
        };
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
                tests_sha256: Some(sha256_of_canonical(&tests).unwrap()),
            },
            tests: Some(tests),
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
                name: reviewer_name.into(),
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

        let dir = packs_root.join("packs").join("eu-gdpr").join("0.1.0");
        fs::create_dir_all(&dir).unwrap();
        // The reviewer key lives in the top-level keys/ directory (accepted and merged by build).
        let keys_dir = packs_root.join("keys");
        fs::create_dir_all(&keys_dir).unwrap();
        fs::write(
            keys_dir.join("reviewer.json"),
            serde_json::to_string_pretty(&key_record(&reviewer, reviewer_name, "Lawyer")).unwrap(),
        )
        .unwrap();
        // Publisher key is self-contained in the release directory.
        fs::write(
            dir.join("keys.json"),
            serde_json::to_string_pretty(&vec![key_record(&publisher, "Publisher", "Publisher")])
                .unwrap(),
        )
        .unwrap();
        fs::write(
            dir.join("release.json"),
            serde_json::to_string_pretty(&release).unwrap(),
        )
        .unwrap();
        fs::write(
            dir.join("citations.json"),
            serde_json::to_string_pretty(&citations).unwrap(),
        )
        .unwrap();
        fs::write(
            dir.join("reviews.json"),
            serde_json::to_string_pretty(&reviews).unwrap(),
        )
        .unwrap();
    }

    fn write_broken_release(packs_root: &Path) {
        let dir = packs_root.join("packs").join("broken-pack").join("0.1.0");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("release.json"), "{ this is not json").unwrap();
    }

    #[test]
    fn escape_html_escapes_text_and_attributes() {
        assert_eq!(
            escape_html("<script>alert(\"x\") & 'y'</script>"),
            "&lt;script&gt;alert(&quot;x&quot;) &amp; &#39;y&#39;&lt;/script&gt;"
        );
    }

    #[test]
    fn build_registry_indexes_verifies_and_escapes() {
        let tmp = tempdir().unwrap();
        let packs_root = tmp.path().join("registry-src");
        let out = tmp.path().join("site");
        fs::create_dir_all(&packs_root).unwrap();
        write_valid_release(&packs_root, "<script>alert(1)</script>");
        write_broken_release(&packs_root);

        let summary = build_registry(&packs_root, &out).unwrap();
        assert_eq!(summary.entries, 2);
        assert_eq!(summary.verified, 1);
        assert_eq!(summary.verified_with_warnings, 0);
        assert_eq!(summary.invalid, 1);

        let index: Index =
            serde_json::from_str(&fs::read_to_string(out.join("index.json")).unwrap()).unwrap();
        assert_eq!(index.lexproof_version, "0.1");
        assert_eq!(index.entries.len(), 2);
        assert_eq!(index.entries[0].pack, "broken-pack");
        assert_eq!(index.entries[0].verdict, "invalid");
        assert_eq!(index.entries[0].failures, 1);
        assert!(index.entries[0].law.is_none());
        assert!(index.entries[0].release_id.is_none());

        let valid = &index.entries[1];
        assert_eq!(valid.pack, "eu-gdpr");
        assert_eq!(valid.version, "0.1.0");
        assert_eq!(valid.path, "packs/eu-gdpr/0.1.0");
        assert_eq!(valid.verdict, "verified");
        assert_eq!(valid.warnings, 0);
        assert_eq!(valid.failures, 0);
        assert_eq!(valid.citations, 1);
        assert_eq!(valid.reviews.count, 1);
        assert_eq!(valid.reviews.approvals, 1);
        assert_eq!(valid.reviews.signers.len(), 1);
        let signer = &valid.reviews.signers[0];
        assert_eq!(signer.name, "<script>alert(1)</script>");
        assert_eq!(signer.role, "Lawyer");
        assert_eq!(signer.jurisdiction, "EU");
        assert_eq!(signer.decision, "approved");
        assert_eq!(signer.scope, vec!["eu-gdpr-13".to_string()]);
        assert!(signer.key.starts_with("ed25519:"));
        let law = valid.law.as_ref().unwrap();
        assert_eq!(law.title, "Regulation (EU) 2016/679 (GDPR)");
        assert_eq!(law.jurisdiction, "EU");
        assert_eq!(law.status, "in_force");
        assert!(valid.release_id.as_ref().unwrap().len() == 64);
        assert!(valid.created_at.is_some());

        // Files exist and contain no executable JavaScript.
        let index_html = fs::read_to_string(out.join("index.html")).unwrap();
        let detail_html = fs::read_to_string(
            out.join("packs")
                .join("eu-gdpr")
                .join("0.1.0")
                .join("index.html"),
        )
        .unwrap();
        assert!(index_html.contains("Lexproof registry"));
        assert!(index_html.contains("details"));
        assert!(
            out.join("packs")
                .join("broken-pack")
                .join("0.1.0")
                .join("index.html")
                .exists()
        );
        assert!(!index_html.to_lowercase().contains("<script"));
        assert!(!detail_html.to_lowercase().contains("<script"));
        assert!(detail_html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!detail_html.contains("<script>alert(1)</script>"));
        assert!(detail_html.contains(FOOTER));
        assert!(detail_html.contains("self-attested"));
        assert!(detail_html.contains("https://eur-lex.europa.eu/eli/reg/2016/679/oj"));
        assert!(detail_html.contains("../../../index.html"));
    }

    #[test]
    fn detail_page_shows_prominent_draft_warning() {
        let tmp = tempdir().unwrap();
        let packs_root = tmp.path().join("registry-src");
        let out = tmp.path().join("site");
        fs::create_dir_all(&packs_root).unwrap();
        write_valid_release(&packs_root, "A. Reviewer");
        build_registry(&packs_root, &out).unwrap();
        let index: Index =
            serde_json::from_str(&fs::read_to_string(out.join("index.json")).unwrap()).unwrap();
        let mut draft_entry = index.entries[0].clone();
        if let Some(law) = &mut draft_entry.law {
            law.status = "draft".into();
            law.adopted_on = None;
        }
        let html = render_detail_page(&draft_entry, None);
        assert!(html.contains("draft-warning"));
        assert!(html.contains("Draft law."));
    }

    #[test]
    fn search_matches_fields_case_insensitively() {
        let tmp = tempdir().unwrap();
        let packs_root = tmp.path().join("registry-src");
        let out = tmp.path().join("site");
        fs::create_dir_all(&packs_root).unwrap();
        write_valid_release(&packs_root, "<script>alert(1)</script>");
        write_broken_release(&packs_root);
        build_registry(&packs_root, &out).unwrap();
        let index = load_index(&out.join("index.json")).unwrap();

        assert_eq!(search_entries(&index, "gdpr").len(), 1);
        assert_eq!(search_entries(&index, "GDPR").len(), 1);
        assert_eq!(search_entries(&index, "eu-gdpr").len(), 1);
        assert_eq!(search_entries(&index, "eu").len(), 1);
        assert_eq!(search_entries(&index, "in_force").len(), 1);
        assert_eq!(search_entries(&index, "0.1.0").len(), 2);
        assert_eq!(search_entries(&index, "SCRIPT").len(), 1);
        assert_eq!(search_entries(&index, "nobody-here").len(), 0);
    }

    #[test]
    fn missing_index_is_an_error() {
        let tmp = tempdir().unwrap();
        let err = load_index(&tmp.path().join("missing-index.json")).unwrap_err();
        assert!(format!("{err:#}").contains("read index"));
    }
}
