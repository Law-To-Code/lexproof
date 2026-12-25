use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use lexproof_core::SPEC_VERSION;
use lexproof_core::canon::sha256_hex;
use lexproof_core::norm::{find_quote, non_whitespace_len};
use lexproof_core::records::{
    Checked, CitationRecord, Extraction, Instrument, MatchInfo, Provision, Quote, Source,
};
use serde::Serialize;

use crate::fetch::{Extract, extract_text, fetch_url};
use crate::util::{now_rfc3339, read_optional_json, tool_version, write_json};

#[derive(Subcommand, Debug)]
pub enum CiteCommand {
    /// Add a verified citation record from an official source
    Add(Box<AddArgs>),
    /// Check citation records offline, optionally re-fetching sources
    Check(Box<CheckArgs>),
    /// List citation ids
    List {
        #[arg(long, default_value = "citations.json")]
        file: PathBuf,
    },
}

#[derive(Args, Debug)]
pub struct AddArgs {
    /// Source URL (recorded; fetched unless --source-file is given)
    url: String,
    #[arg(long)]
    id: String,
    #[arg(long)]
    jurisdiction: String,
    #[arg(long)]
    title: String,
    #[arg(long)]
    official_id: Option<String>,
    #[arg(long)]
    language: Option<String>,
    #[arg(long)]
    article: String,
    #[arg(long)]
    paragraph: Option<String>,
    #[arg(long)]
    point: Option<String>,
    #[arg(long)]
    annex: Option<String>,
    #[arg(long, conflicts_with = "quote_file")]
    quote: Option<String>,
    #[arg(long, conflicts_with = "quote")]
    quote_file: Option<PathBuf>,
    /// Read source bytes from a local file instead of fetching the URL
    #[arg(long)]
    source_file: Option<PathBuf>,
    /// Extraction: auto, html or text
    #[arg(long, default_value = "auto")]
    extract: String,
    /// Citations file to append to
    #[arg(long, default_value = "citations.json")]
    out: PathBuf,
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
pub struct CheckArgs {
    #[arg(long, default_value = "citations.json")]
    file: PathBuf,
    /// Re-fetch each source and compare its content hash
    #[arg(long)]
    online: bool,
    #[arg(long)]
    json: bool,
}

fn content_type_from_path(path: &Path) -> Option<String> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "html" | "htm" => Some("text/html".into()),
        "txt" | "md" => Some("text/plain".into()),
        "json" => Some("application/json".into()),
        _ => None,
    }
}

fn cmd_add(args: AddArgs) -> Result<()> {
    let quote_raw = match (&args.quote, &args.quote_file) {
        (Some(q), None) => q.clone(),
        (None, Some(path)) => {
            fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?
        }
        (None, None) => bail!("pass --quote or --quote-file"),
        (Some(_), Some(_)) => bail!("pass only one of --quote or --quote-file"),
    };
    let quote_text = quote_raw.trim().to_string();
    if quote_text.is_empty() {
        bail!("the quote is empty");
    }
    let extract = Extract::parse(&args.extract)?;

    let (status, content_type, body) = match &args.source_file {
        Some(path) => {
            let body = fs::read(path).with_context(|| format!("read {}", path.display()))?;
            (None, content_type_from_path(path), body)
        }
        None => {
            let fetched = fetch_url(&args.url)?;
            (fetched.status, fetched.content_type, fetched.body)
        }
    };
    if let Some(code) = status {
        if !(200..300).contains(&code) {
            bail!("source returned HTTP {code}; nothing written");
        }
    }

    let (source_text, method, extraction_tool) =
        extract_text(&body, content_type.as_deref(), extract)?;
    let Some(found) = find_quote(&source_text, &quote_text) else {
        bail!("quote not found in the extracted source text after lp-norm-v1; nothing written");
    };
    let match_type = if source_text.contains(&quote_text) {
        "exact"
    } else {
        "normalised"
    };
    let now = now_rfc3339();
    let record = CitationRecord {
        lexproof_version: SPEC_VERSION.into(),
        kind: "citation".into(),
        id: args.id,
        instrument: Instrument {
            jurisdiction: args.jurisdiction,
            title: args.title,
            official_id: args.official_id,
            language: args.language.clone(),
        },
        provision: Provision {
            article: args.article,
            paragraph: args.paragraph,
            point: args.point,
            annex: args.annex,
            language: args.language.clone(),
        },
        quote: Quote {
            sha256: sha256_hex(quote_text.as_bytes()),
            text: quote_text.clone(),
            language: args.language,
            context_before: None,
            context_after: None,
        },
        source: Source {
            url: args.url,
            retrieved_at: now.clone(),
            http_status: status,
            content_type,
            content_sha256: sha256_hex(&body),
            extraction: Extraction {
                method: method.into(),
                tool: extraction_tool.into(),
                page: None,
                anchor: None,
            },
            snapshot: None,
        },
        match_info: MatchInfo {
            match_type: match_type.into(),
            normalisation: "lp-norm-v1".into(),
            offset: Some(found.offset),
            occurrences: Some(found.occurrences),
        },
        checked: Checked {
            by: "tool".into(),
            at: now,
            tool: tool_version(),
        },
        notes: String::new(),
    };
    record.validate()?;

    let mut citations: Vec<CitationRecord> = read_optional_json(&args.out)?.unwrap_or_default();
    if citations.iter().any(|c| c.id == record.id) {
        bail!("citation id already exists: {}", record.id);
    }
    citations.push(record.clone());
    write_json(&args.out, &citations)?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&record)?);
    } else {
        println!("citation added: {}", record.id);
        println!(
            "match:          {} ({} occurrence(s), offset {})",
            match_type, found.occurrences, found.offset
        );
        println!("quote sha256:   {}", record.quote.sha256);
        println!("source sha256:  {}", record.source.content_sha256);
        if non_whitespace_len(&quote_text) < 40 {
            println!(
                "warning:        quote is short ({} characters); verify it in context",
                non_whitespace_len(&quote_text)
            );
        }
        println!("written to:     {}", args.out.display());
    }
    Ok(())
}

#[derive(Serialize)]
struct CheckEntry {
    id: String,
    valid: bool,
    errors: Vec<String>,
    warnings: Vec<String>,
    snapshot: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    online: Option<String>,
}

#[derive(Serialize)]
struct CheckReport {
    file: String,
    online: bool,
    entries: Vec<CheckEntry>,
    failed: usize,
    warnings: usize,
    changed_or_unreachable: usize,
}

fn cmd_check(args: CheckArgs) -> Result<i32> {
    let citations: Vec<CitationRecord> = read_optional_json(&args.file)?
        .ok_or_else(|| anyhow::anyhow!("{} does not exist", args.file.display()))?;
    let base_dir = args.file.parent().unwrap_or_else(|| Path::new("."));
    let mut entries: Vec<CheckEntry> = Vec::new();
    let mut failed = 0usize;
    let mut warnings = 0usize;
    let mut changed_or_unreachable = 0usize;

    for c in &citations {
        let mut errors = Vec::new();
        let mut entry_warnings = c.warnings();
        if let Err(e) = c.validate() {
            errors.push(e.to_string());
        }
        // Offline snapshot check (snapshot file is the extracted UTF-8 text).
        let snapshot_status = match &c.source.snapshot {
            None => "none",
            Some(snap) => {
                let path = base_dir.join(&snap.path);
                match fs::read(&path) {
                    Err(e) => {
                        errors.push(format!("snapshot {}: {e}", path.display()));
                        "failed"
                    }
                    Ok(bytes) => {
                        if sha256_hex(&bytes) != snap.sha256 {
                            errors.push(format!(
                                "snapshot {} hash does not match snapshot.sha256",
                                path.display()
                            ));
                            "failed"
                        } else {
                            match String::from_utf8(bytes) {
                                Err(_) => {
                                    errors.push(format!(
                                        "snapshot {} is not UTF-8 text",
                                        path.display()
                                    ));
                                    "failed"
                                }
                                Ok(text) => {
                                    if find_quote(&text, &c.quote.text).is_some() {
                                        "verified"
                                    } else {
                                        errors.push(format!(
                                            "quote not found in snapshot {}",
                                            path.display()
                                        ));
                                        "failed"
                                    }
                                }
                            }
                        }
                    }
                }
            }
        };

        let online_status = if args.online {
            let value = match fetch_url(&c.source.url) {
                Err(e) => {
                    changed_or_unreachable += 1;
                    format!("unreachable: {e}")
                }
                Ok(fetched) => match fetched.status {
                    Some(code) if !(200..300).contains(&code) => {
                        changed_or_unreachable += 1;
                        format!("unreachable: HTTP {code}")
                    }
                    _ => {
                        let digest = sha256_hex(&fetched.body);
                        if digest == c.source.content_sha256 {
                            "unchanged".to_string()
                        } else {
                            changed_or_unreachable += 1;
                            format!("changed: source hash is now {digest}")
                        }
                    }
                },
            };
            Some(value)
        } else {
            None
        };

        let valid = errors.is_empty();
        if !valid {
            failed += 1;
        }
        if !entry_warnings.is_empty() {
            warnings += 1;
        }
        entries.push(CheckEntry {
            id: c.id.clone(),
            valid,
            errors,
            warnings: std::mem::take(&mut entry_warnings),
            snapshot: snapshot_status.to_string(),
            online: online_status,
        });
    }

    let report = CheckReport {
        file: args.file.display().to_string(),
        online: args.online,
        entries,
        failed,
        warnings,
        changed_or_unreachable,
    };
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        for e in &report.entries {
            let label = if !e.valid {
                "FAIL"
            } else if !e.warnings.is_empty()
                || e.online
                    .as_deref()
                    .map(|s| s != "unchanged")
                    .unwrap_or(false)
            {
                "WARN"
            } else {
                "OK  "
            };
            let online = e
                .online
                .as_deref()
                .map(|s| format!(" online={s}"))
                .unwrap_or_default();
            println!("{label} {} snapshot={}{}", e.id, e.snapshot, online);
            for w in &e.warnings {
                println!("      {w}");
            }
            for err in &e.errors {
                println!("      {err}");
            }
        }
        println!(
            "{} checked; {} failed; {} with warnings; {} online change(s)/unreachable",
            report.entries.len(),
            report.failed,
            report.warnings,
            report.changed_or_unreachable
        );
    }
    if report.failed > 0 {
        Ok(1)
    } else if report.changed_or_unreachable > 0 {
        Ok(3)
    } else {
        Ok(0)
    }
}

fn cmd_list(file: &Path) -> Result<()> {
    let citations: Vec<CitationRecord> = read_optional_json(file)?
        .ok_or_else(|| anyhow::anyhow!("{} does not exist", file.display()))?;
    for c in &citations {
        let paragraph = c
            .provision
            .paragraph
            .as_deref()
            .map(|p| format!("({p})"))
            .unwrap_or_default();
        println!(
            "{}  art {}{}  {}",
            c.id, c.provision.article, paragraph, c.instrument.title
        );
    }
    Ok(())
}

pub fn run(command: CiteCommand) -> Result<i32> {
    match command {
        CiteCommand::Add(args) => {
            cmd_add(*args)?;
            Ok(0)
        }
        CiteCommand::Check(args) => cmd_check(*args),
        CiteCommand::List { file } => {
            cmd_list(&file)?;
            Ok(0)
        }
    }
}
