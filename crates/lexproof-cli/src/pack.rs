use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use lexproof_core::SPEC_VERSION;
use lexproof_core::canon::{sha256_hex, sha256_of_canonical};
use lexproof_core::crypto::{key_id_hex, sign_record};
use lexproof_core::domains;
use lexproof_core::records::{
    CitationRecord, Compatibility, CurrencyRecord, CurrencyResult, CurrencySource, Digests,
    KeyRecord, Law, LawStatus, Licences, ReleaseRecord, ReviewRecord, Signature, SourceStatus,
    Tests,
};
use lexproof_core::verify::{
    CheckStatus, Verdict, VerdictStatus, citations_digest, release_id, verdict_summary,
};
use lexproof_core::{ReleaseBundle, load_release_dir, verify_dir_at};
use serde::{Deserialize, Serialize};

use crate::fetch::fetch_url;
use crate::keys::load_signer;
use crate::util::{now_rfc3339, read_json, read_optional_json, tool_version, write_json};

#[derive(Subcommand, Debug)]
pub enum PackCommand {
    /// Verify a release directory offline
    Verify {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        strict: bool,
        /// Warn when a currency record is older than this many days (0 disables the check)
        #[arg(long, default_value_t = 180)]
        max_currency_days: i64,
    },
    /// Print the release id of release.json
    Id {
        #[arg(default_value = "release.json")]
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Build release.json from pack.json and citations.json in a pack directory
    Build {
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// Overwrite an existing release.json
        #[arg(long)]
        force: bool,
        /// Override created_at (RFC 3339 UTC) for reproducible builds
        #[arg(long)]
        created_at: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Sign release.json with a publisher key
    Sign {
        #[arg(long, default_value = "release.json")]
        release: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        key_record: PathBuf,
        /// Confirm signing after printing the summary
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        json: bool,
    },
    /// Compare two releases
    Diff {
        old: PathBuf,
        new: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum CurrencyCommand {
    /// Re-fetch the source URLs of a release (network) and write currency.json
    Check {
        #[arg(long, default_value = ".")]
        pack: PathBuf,
        /// Confirm the online re-fetch (required; opens the network)
        #[arg(long)]
        online: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackMeta {
    pack: String,
    version: String,
    rules: Vec<String>,
    law: Law,
    #[serde(default)]
    tests: Option<Tests>,
    changelog: String,
    licences: Licences,
    compatibility: Compatibility,
}

fn release_file(path: &Path) -> PathBuf {
    if path.is_dir() {
        path.join("release.json")
    } else {
        path.to_path_buf()
    }
}

fn load_bundle(path: &Path) -> Result<ReleaseBundle> {
    let dir = if path.is_dir() {
        path.to_path_buf()
    } else {
        path.parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    };
    load_release_dir(&dir).with_context(|| format!("load release directory {}", dir.display()))
}

fn print_verdict_human(verdict: &Verdict) {
    if let Some(id) = &verdict.release_id {
        println!("release id: {id}");
    }
    for check in &verdict.checks {
        let label = match check.status {
            CheckStatus::Pass => "PASS",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
        };
        println!("{label}  {}", check.name);
        for message in &check.messages {
            println!("      {message}");
        }
    }
    println!("{}", verdict_summary(verdict));
    println!("Evidence for a human to check. Not legal advice, not a certification.");
}

fn cmd_verify(path: &Path, json: bool, strict: bool, max_currency_days: i64) -> Result<i32> {
    let dir = if path.is_dir() {
        path.to_path_buf()
    } else {
        path.parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    };
    let now = now_rfc3339();
    let verdict = verify_dir_at(&dir, Some(&now), Some(max_currency_days))
        .with_context(|| format!("verify {}", path.display()))?;
    if json {
        println!("{}", serde_json::to_string_pretty(&verdict)?);
    } else {
        print_verdict_human(&verdict);
    }
    if strict && verdict.status == VerdictStatus::VerifiedWithWarnings {
        return Ok(1);
    }
    Ok(verdict.exit_code())
}

fn cmd_id(path: &Path, json: bool) -> Result<i32> {
    let file = release_file(path);
    let release: ReleaseRecord = read_json(&file)?;
    release.validate()?;
    let id = release_id(&release)?;
    if json {
        println!("{}", serde_json::json!({"release_id": id}));
    } else {
        println!("{id}");
    }
    Ok(0)
}

fn cmd_build(dir: &Path, force: bool, created_at: Option<String>, json: bool) -> Result<i32> {
    let meta: PackMeta = read_json(&dir.join("pack.json"))?;
    let citations_file = dir.join("citations.json");
    let citations: Vec<CitationRecord> = read_optional_json(&citations_file)?
        .ok_or_else(|| anyhow::anyhow!("{} is missing", citations_file.display()))?;
    for c in &citations {
        c.validate().with_context(|| format!("citation {}", c.id))?;
    }
    {
        let mut ids = citations.iter().map(|c| c.id.as_str()).collect::<Vec<_>>();
        ids.sort();
        ids.dedup();
        if ids.len() != citations.len() {
            bail!("citations.json contains duplicate ids");
        }
    }
    let citations_sha256 = citations_digest(&citations)?;
    let tests_sha256 = match &meta.tests {
        Some(t) => Some(sha256_of_canonical(t)?),
        None => None,
    };
    let release = ReleaseRecord {
        lexproof_version: SPEC_VERSION.into(),
        kind: "release".into(),
        pack: meta.pack,
        version: meta.version,
        created_at: created_at.unwrap_or_else(now_rfc3339),
        rules: meta.rules,
        law: meta.law,
        digests: Digests {
            citations_sha256,
            tests_sha256,
        },
        tests: meta.tests,
        changelog: meta.changelog,
        licences: meta.licences,
        compatibility: meta.compatibility,
        signature: None,
    };
    release.validate()?;
    let id = release_id(&release)?;
    let out = dir.join("release.json");
    if out.exists() && !force {
        bail!(
            "{} already exists; pass --force to overwrite",
            out.display()
        );
    }
    write_json(&out, &release)?;
    if json {
        println!(
            "{}",
            serde_json::json!({"release_id": id, "path": out.display().to_string(), "signed": false})
        );
    } else {
        println!("built {}@{} (unsigned)", release.pack, release.version);
        println!("release id: {id}");
        println!("written to: {}", out.display());
        println!(
            "next: lexproof pack sign --release {} --key ... --key-record ... --yes",
            out.display()
        );
    }
    Ok(0)
}

fn cmd_sign(
    release_path: &Path,
    key_path: &Path,
    key_record_path: &Path,
    yes: bool,
    json: bool,
) -> Result<i32> {
    let file = release_file(release_path);
    let mut release: ReleaseRecord = read_json(&file)?;
    release.validate()?;
    let id = release_id(&release)?;
    let (signing_key, record): (_, KeyRecord) = load_signer(key_path, key_record_path)?;
    let key_id = key_id_hex(&signing_key.verifying_key());

    println!("signing summary:");
    println!("  release:   {}@{}", release.pack, release.version);
    println!("  release id:{id}");
    println!(
        "  key:       {} ({}, {}) [{}]",
        record.name, record.role, record.jurisdiction, key_id
    );
    if !yes {
        bail!("not signed: pass --yes to confirm");
    }

    let value = serde_json::to_value(&release)?;
    let signature_value = sign_record(&signing_key, domains::RELEASE, &value)?;
    release.signature = Some(Signature {
        alg: "Ed25519".into(),
        key: record.key,
        domain: domains::RELEASE.into(),
        value: signature_value,
    });
    release.validate()?;
    let confirmed_id = release_id(&release)?;
    if confirmed_id != id {
        bail!("internal error: release id changed while signing");
    }
    write_json(&file, &release)?;
    if json {
        println!(
            "{}",
            serde_json::json!({"release_id": id, "signed": true, "key_id": key_id, "path": file.display().to_string()})
        );
    } else {
        println!("signed and written to: {}", file.display());
    }
    Ok(0)
}

#[derive(Serialize)]
struct ChangedItem {
    id: String,
    changed: Vec<String>,
}

#[derive(Serialize)]
struct DiffReport {
    old_release_id: Option<String>,
    new_release_id: Option<String>,
    rules_added: Vec<String>,
    rules_removed: Vec<String>,
    citations_added: Vec<String>,
    citations_removed: Vec<String>,
    citations_changed: Vec<ChangedItem>,
    reviews_added: Vec<String>,
    reviews_removed: Vec<String>,
    reviews_changed: Vec<ChangedItem>,
    law_changed: Vec<String>,
    changed: bool,
}

fn law_status_str(status: LawStatus) -> &'static str {
    match status {
        LawStatus::Draft => "draft",
        LawStatus::Enacted => "enacted",
        LawStatus::InForce => "in_force",
        LawStatus::Repealed => "repealed",
    }
}

fn diff_releases(old: &ReleaseBundle, new: &ReleaseBundle) -> Result<DiffReport> {
    let old_id = release_id(&old.release).ok();
    let new_id = release_id(&new.release).ok();

    let old_rules: std::collections::BTreeSet<&str> =
        old.release.rules.iter().map(String::as_str).collect();
    let new_rules: std::collections::BTreeSet<&str> =
        new.release.rules.iter().map(String::as_str).collect();
    let rules_added: Vec<String> = new_rules
        .difference(&old_rules)
        .map(|s| s.to_string())
        .collect();
    let rules_removed: Vec<String> = old_rules
        .difference(&new_rules)
        .map(|s| s.to_string())
        .collect();

    let old_cites: BTreeMap<&str, &CitationRecord> =
        old.citations.iter().map(|c| (c.id.as_str(), c)).collect();
    let new_cites: BTreeMap<&str, &CitationRecord> =
        new.citations.iter().map(|c| (c.id.as_str(), c)).collect();
    let mut citations_added = Vec::new();
    let mut citations_removed = Vec::new();
    let mut citations_changed = Vec::new();
    for (id, nc) in &new_cites {
        match old_cites.get(id) {
            None => citations_added.push(id.to_string()),
            Some(oc) => {
                let mut fields = Vec::new();
                if oc.quote.sha256 != nc.quote.sha256 {
                    fields.push("quote".to_string());
                }
                if oc.source.url != nc.source.url {
                    fields.push("source.url".to_string());
                }
                if oc.source.content_sha256 != nc.source.content_sha256 {
                    fields.push("source.content_sha256".to_string());
                }
                if oc.match_info.match_type != nc.match_info.match_type {
                    fields.push("match.type".to_string());
                }
                if !fields.is_empty() {
                    citations_changed.push(ChangedItem {
                        id: id.to_string(),
                        changed: fields,
                    });
                }
            }
        }
    }
    for id in old_cites.keys() {
        if !new_cites.contains_key(id) {
            citations_removed.push(id.to_string());
        }
    }

    let old_revs: BTreeMap<&str, &ReviewRecord> =
        old.reviews.iter().map(|r| (r.id.as_str(), r)).collect();
    let new_revs: BTreeMap<&str, &ReviewRecord> =
        new.reviews.iter().map(|r| (r.id.as_str(), r)).collect();
    let mut reviews_added = Vec::new();
    let mut reviews_removed = Vec::new();
    let mut reviews_changed = Vec::new();
    for (id, nr) in &new_revs {
        match old_revs.get(id) {
            None => reviews_added.push(id.to_string()),
            Some(or) => {
                let mut fields = Vec::new();
                if or.decision != nr.decision {
                    fields.push("decision".to_string());
                }
                if or.scope != nr.scope {
                    fields.push("scope".to_string());
                }
                if or.reviewer.key != nr.reviewer.key {
                    fields.push("reviewer.key".to_string());
                }
                if or.notes != nr.notes {
                    fields.push("notes".to_string());
                }
                if !fields.is_empty() {
                    reviews_changed.push(ChangedItem {
                        id: id.to_string(),
                        changed: fields,
                    });
                }
            }
        }
    }
    for id in old_revs.keys() {
        if !new_revs.contains_key(id) {
            reviews_removed.push(id.to_string());
        }
    }

    let mut law_changed = Vec::new();
    let ol = &old.release.law;
    let nl = &new.release.law;
    if ol.status != nl.status {
        law_changed.push(format!(
            "status: {} -> {}",
            law_status_str(ol.status),
            law_status_str(nl.status)
        ));
    }
    if ol.adopted_on != nl.adopted_on {
        law_changed.push(format!(
            "adopted_on: {:?} -> {:?}",
            ol.adopted_on, nl.adopted_on
        ));
    }
    if ol.applies_from != nl.applies_from {
        law_changed.push(format!(
            "applies_from: {:?} -> {:?}",
            ol.applies_from, nl.applies_from
        ));
    }
    if ol.repealed_on != nl.repealed_on {
        law_changed.push(format!(
            "repealed_on: {:?} -> {:?}",
            ol.repealed_on, nl.repealed_on
        ));
    }
    if ol.checked_on != nl.checked_on {
        law_changed.push(format!(
            "checked_on: {:?} -> {:?}",
            ol.checked_on, nl.checked_on
        ));
    }

    let changed = old_id != new_id
        || !rules_added.is_empty()
        || !rules_removed.is_empty()
        || !citations_added.is_empty()
        || !citations_removed.is_empty()
        || !citations_changed.is_empty()
        || !reviews_added.is_empty()
        || !reviews_removed.is_empty()
        || !reviews_changed.is_empty()
        || !law_changed.is_empty();

    Ok(DiffReport {
        old_release_id: old_id,
        new_release_id: new_id,
        rules_added,
        rules_removed,
        citations_added,
        citations_removed,
        citations_changed,
        reviews_added,
        reviews_removed,
        reviews_changed,
        law_changed,
        changed,
    })
}

fn cmd_diff(old_path: &Path, new_path: &Path, json: bool) -> Result<i32> {
    let old = load_bundle(old_path)?;
    let new = load_bundle(new_path)?;
    let report = diff_releases(&old, &new)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "old release: {}@{} {}",
            old.release.pack,
            old.release.version,
            report.old_release_id.as_deref().unwrap_or("?")
        );
        println!(
            "new release: {}@{} {}",
            new.release.pack,
            new.release.version,
            report.new_release_id.as_deref().unwrap_or("?")
        );
        if !report.rules_added.is_empty() {
            println!("rules added:   {}", report.rules_added.join(", "));
        }
        if !report.rules_removed.is_empty() {
            println!("rules removed: {}", report.rules_removed.join(", "));
        }
        for c in &report.citations_added {
            println!("citation added:   {c}");
        }
        for c in &report.citations_removed {
            println!("citation removed: {c}");
        }
        for c in &report.citations_changed {
            println!("citation changed: {} ({})", c.id, c.changed.join(", "));
        }
        for r in &report.reviews_added {
            println!("review added:   {r}");
        }
        for r in &report.reviews_removed {
            println!("review removed: {r}");
        }
        for r in &report.reviews_changed {
            println!("review changed: {} ({})", r.id, r.changed.join(", "));
        }
        for l in &report.law_changed {
            println!("law changed: {l}");
        }
        println!("changed: {}", report.changed);
    }
    Ok(0)
}

pub fn run(command: PackCommand) -> Result<i32> {
    match command {
        PackCommand::Verify {
            path,
            json,
            strict,
            max_currency_days,
        } => cmd_verify(&path, json, strict, max_currency_days),
        PackCommand::Id { path, json } => cmd_id(&path, json),
        PackCommand::Build {
            dir,
            force,
            created_at,
            json,
        } => cmd_build(&dir, force, created_at, json),
        PackCommand::Sign {
            release,
            key,
            key_record,
            yes,
            json,
        } => cmd_sign(&release, &key, &key_record, yes, json),
        PackCommand::Diff { old, new, json } => cmd_diff(&old, &new, json),
    }
}

pub fn run_currency(command: CurrencyCommand) -> Result<i32> {
    match command {
        CurrencyCommand::Check { pack, online, json } => {
            if !online {
                bail!(
                    "currency check needs --online: it re-fetches the source URLs recorded in citations.json"
                );
            }
            let dir = if pack.is_dir() {
                pack
            } else {
                pack.parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from("."))
            };
            let release: ReleaseRecord = read_json(&dir.join("release.json"))?;
            release.validate()?;
            let citations: Vec<CitationRecord> = read_optional_json(&dir.join("citations.json"))?
                .ok_or_else(|| {
                anyhow::anyhow!("{} is missing", dir.join("citations.json").display())
            })?;
            for c in &citations {
                c.validate().with_context(|| format!("citation {}", c.id))?;
            }

            let mut by_url: BTreeMap<String, Vec<&CitationRecord>> = BTreeMap::new();
            for c in &citations {
                by_url.entry(c.source.url.clone()).or_default().push(c);
            }
            let mut sources: Vec<CurrencySource> = Vec::new();
            let (mut any_changed, mut any_unreachable, mut any_unchanged) = (false, false, false);
            for (url, list) in &by_url {
                let prior = list[0].source.content_sha256.clone();
                let mixed_note = list
                    .iter()
                    .any(|c| c.source.content_sha256 != prior)
                    .then(|| "citations for this URL record different source hashes".to_string());
                match fetch_url(url) {
                    Err(e) => {
                        any_unreachable = true;
                        sources.push(CurrencySource {
                            url: url.clone(),
                            prior_sha256: Some(prior),
                            current_sha256: None,
                            status: SourceStatus::Unreachable,
                            note: Some(e.to_string()),
                        });
                    }
                    Ok(fetched) => {
                        if let Some(code) = fetched.status {
                            if !(200..300).contains(&code) {
                                any_unreachable = true;
                                sources.push(CurrencySource {
                                    url: url.clone(),
                                    prior_sha256: Some(prior),
                                    current_sha256: None,
                                    status: SourceStatus::Unreachable,
                                    note: Some(format!("HTTP {code}")),
                                });
                                continue;
                            }
                        }
                        let current = sha256_hex(&fetched.body);
                        if current == prior {
                            any_unchanged = true;
                            sources.push(CurrencySource {
                                url: url.clone(),
                                prior_sha256: Some(prior),
                                current_sha256: Some(current),
                                status: SourceStatus::Unchanged,
                                note: mixed_note,
                            });
                        } else {
                            any_changed = true;
                            sources.push(CurrencySource {
                                url: url.clone(),
                                prior_sha256: Some(prior),
                                current_sha256: Some(current),
                                status: SourceStatus::Changed,
                                note: mixed_note,
                            });
                        }
                    }
                }
            }
            let result = if any_changed {
                CurrencyResult::SourceChanged
            } else if any_unreachable && any_unchanged {
                CurrencyResult::Partial
            } else if any_unreachable {
                CurrencyResult::Unreachable
            } else {
                CurrencyResult::Current
            };
            let record = CurrencyRecord {
                lexproof_version: SPEC_VERSION.into(),
                kind: "currency".into(),
                pack: release.pack.clone(),
                pack_version: release.version.clone(),
                checked_at: now_rfc3339(),
                result,
                sources,
                tool: tool_version(),
            };
            record.validate()?;
            let out = dir.join("currency.json");
            write_json(&out, &record)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&record)?);
            } else {
                let result_str = match record.result {
                    CurrencyResult::Current => "current",
                    CurrencyResult::SourceChanged => "source_changed",
                    CurrencyResult::Unreachable => "unreachable",
                    CurrencyResult::Partial => "partial",
                };
                println!(
                    "currency: {result_str} ({} source(s))",
                    record.sources.len()
                );
                for s in &record.sources {
                    println!("  {:?}: {}", s.status, s.url);
                }
                println!("written to: {}", out.display());
            }
            Ok(0)
        }
    }
}
