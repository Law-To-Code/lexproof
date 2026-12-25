use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use lexproof_core::SPEC_VERSION;
use lexproof_core::crypto::sign_record;
use lexproof_core::domains;
use lexproof_core::records::{Decision, ReleaseRecord, ReviewRecord, Reviewer, Signature};
use lexproof_core::verify::release_id;

use crate::keys::load_signer;
use crate::util::{now_rfc3339, read_json, read_optional_json, write_json};

#[derive(Subcommand, Debug)]
pub enum ReviewCommand {
    /// Sign a review record for a release
    Sign(SignArgs),
}

#[derive(Args, Debug)]
pub struct SignArgs {
    /// release.json or the release directory
    #[arg(long, default_value = "release.json")]
    release: PathBuf,
    #[arg(long)]
    key: PathBuf,
    #[arg(long)]
    key_record: PathBuf,
    /// Comma-separated rule ids, or "all"
    #[arg(long)]
    scope: String,
    #[arg(long, value_enum)]
    decision: DecisionArg,
    #[arg(long)]
    notes: Option<String>,
    /// reviews.json to append to (default: beside release.json)
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    id: Option<String>,
    /// Confirm signing after printing the summary
    #[arg(long)]
    yes: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum DecisionArg {
    #[value(name = "approved")]
    Approved,
    #[value(name = "approved_with_notes")]
    ApprovedWithNotes,
    #[value(name = "rejected")]
    Rejected,
}

impl From<DecisionArg> for Decision {
    fn from(value: DecisionArg) -> Self {
        match value {
            DecisionArg::Approved => Decision::Approved,
            DecisionArg::ApprovedWithNotes => Decision::ApprovedWithNotes,
            DecisionArg::Rejected => Decision::Rejected,
        }
    }
}

fn parse_scope(raw: &str) -> Result<Vec<String>> {
    let parts: Vec<String> = raw
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if parts.is_empty() {
        bail!("--scope must be a comma-separated list of rule ids or \"all\"");
    }
    if parts.iter().any(|s| s == "all") && parts.len() > 1 {
        bail!("--scope can be \"all\" or a list of rule ids, not both");
    }
    Ok(parts)
}

fn cmd_sign(args: SignArgs) -> Result<i32> {
    let release_file = if args.release.is_dir() {
        args.release.join("release.json")
    } else {
        args.release.clone()
    };
    let release: ReleaseRecord = read_json(&release_file)?;
    release.validate()?;
    let rid = release_id(&release)?;
    let (signing_key, key_record) = load_signer(&args.key, &args.key_record)?;
    let scope = parse_scope(&args.scope)?;
    let decision: Decision = args.decision.into();
    let out = args.out.unwrap_or_else(|| {
        release_file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .join("reviews.json")
    });
    let mut reviews: Vec<ReviewRecord> = read_optional_json(&out)?.unwrap_or_default();

    let id = match args.id {
        Some(id) => {
            if reviews.iter().any(|r| r.id == id) {
                bail!("review id already exists: {id}");
            }
            id
        }
        None => {
            let mut n = reviews.len() + 1;
            loop {
                let candidate = format!("{}@{}/review/{}", release.pack, release.version, n);
                if !reviews.iter().any(|r| r.id == candidate) {
                    break candidate;
                }
                n += 1;
            }
        }
    };

    let mut review = ReviewRecord {
        lexproof_version: SPEC_VERSION.into(),
        kind: "review".into(),
        id: id.clone(),
        pack: release.pack.clone(),
        pack_version: release.version.clone(),
        pack_sha256: rid.clone(),
        scope: scope.clone(),
        decision,
        notes: args.notes.clone(),
        reviewer: Reviewer {
            name: key_record.name.clone(),
            role: key_record.role.clone(),
            jurisdiction: key_record.jurisdiction.clone(),
            organisation: key_record.organisation.clone(),
            key: key_record.key.clone(),
            credentials: "self-attested".into(),
        },
        reviewed_at: now_rfc3339(),
        signature: Signature {
            alg: "Ed25519".into(),
            key: key_record.key.clone(),
            domain: domains::REVIEW.into(),
            value: "pending".into(),
        },
    };

    println!("review summary:");
    println!("  pack:          {}@{}", review.pack, review.pack_version);
    println!("  release id:    {rid}");
    println!("  scope:         {}", review.scope.join(", "));
    println!("  decision:      {:?}", review.decision);
    println!(
        "  reviewer:      {} ({}, {})",
        key_record.name, key_record.role, key_record.jurisdiction
    );
    println!("  reviewer key:  {}", key_record.key);
    if !args.yes {
        bail!("not signed: pass --yes to confirm");
    }

    let value = serde_json::to_value(&review)?;
    let signature_value = sign_record(&signing_key, domains::REVIEW, &value)?;
    review.signature.value = signature_value;
    review.validate().with_context(|| {
        format!("review {id} is not valid (check --notes for approved_with_notes/rejected)")
    })?;
    reviews.push(review.clone());
    write_json(&out, &reviews)?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&review)?);
    } else {
        println!("review signed: {id}");
        println!("written to:    {}", out.display());
    }
    Ok(0)
}

pub fn run(command: ReviewCommand) -> Result<i32> {
    match command {
        ReviewCommand::Sign(args) => cmd_sign(args),
    }
}
