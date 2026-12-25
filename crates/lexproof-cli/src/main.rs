use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use lexproof_core::SPEC_VERSION;
use lexproof_core::crypto::{
    decode_public_key, encode_public_key, encode_signing_key, generate_signing_key, key_id_hex,
};
use lexproof_core::records::KeyRecord;
use lexproof_core::verify::{
    Verdict, VerdictStatus, release_id as compute_release_id, verdict_summary,
};
use lexproof_core::verify_dir;
use time::OffsetDateTime;

#[derive(Parser, Debug)]
#[command(
    name = "lexproof",
    version,
    about = "Lexproof — provenance, review and registry for law packs",
    long_about = "Evidence for a human to check. Not legal advice, not a certification."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Generate an Ed25519 keypair and a public key record
    Keygen {
        #[arg(long)]
        name: String,
        #[arg(long)]
        role: String,
        #[arg(long)]
        jurisdiction: String,
        #[arg(long)]
        organisation: Option<String>,
        #[arg(long)]
        contact: Option<String>,
        /// Directory for the key files
        #[arg(long, default_value = ".")]
        out: PathBuf,
        /// Overwrite existing key files
        #[arg(long)]
        force: bool,
    },
    /// Key utilities
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
    /// Pack operations
    Pack {
        #[command(subcommand)]
        command: PackCommand,
    },
}

#[derive(Subcommand, Debug)]
enum KeyCommand {
    /// Print the key id of an ed25519:... public key
    Id { key: String },
}

#[derive(Subcommand, Debug)]
enum PackCommand {
    /// Verify a release directory offline
    Verify {
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Machine-readable verdict
        #[arg(long)]
        json: bool,
        /// Treat warnings as failures
        #[arg(long)]
        strict: bool,
    },
    /// Print the release id of a release.json
    Id {
        #[arg(default_value = "release.json")]
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

fn now_rfc3339() -> String {
    let now = OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

fn write_private_file(path: &Path, contents: &str, force: bool) -> Result<()> {
    if path.exists() && !force {
        bail!(
            "{} already exists; pass --force to overwrite",
            path.display()
        );
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(contents.as_bytes())?;
    file.write_all(b"\n")?;
    Ok(())
}

fn cmd_keygen(
    name: String,
    role: String,
    jurisdiction: String,
    organisation: Option<String>,
    contact: Option<String>,
    out: PathBuf,
    force: bool,
) -> Result<ExitCode> {
    fs::create_dir_all(&out).with_context(|| format!("create {}", out.display()))?;
    let signing_key = generate_signing_key()?;
    let verifying_key = signing_key.verifying_key();
    let public_key = encode_public_key(&verifying_key);
    let id = key_id_hex(&verifying_key);
    let record = KeyRecord {
        lexproof_version: SPEC_VERSION.into(),
        kind: "key".into(),
        key: public_key.clone(),
        name,
        role,
        jurisdiction,
        organisation,
        contact,
        created_at: now_rfc3339(),
        revoked_at: None,
        credentials: "self-attested".into(),
    };
    record.validate()?;
    let record_path = out.join(format!("{id}.key.json"));
    let private_path = out.join(format!("{id}.key"));
    if (record_path.exists() || private_path.exists()) && !force {
        bail!("key files for {id} already exist; pass --force to overwrite");
    }
    let record_json = serde_json::to_string_pretty(&record)?;
    fs::write(&record_path, format!("{record_json}\n"))
        .with_context(|| format!("write {}", record_path.display()))?;
    write_private_file(&private_path, &encode_signing_key(&signing_key), force)?;
    eprintln!(
        "note: the private key is written unencrypted with mode 0600; passphrase encryption is not in this build"
    );
    println!("key id:       {id}");
    println!("public key:   {public_key}");
    println!("public record: {}", record_path.display());
    println!("private key:   {}", private_path.display());
    Ok(ExitCode::SUCCESS)
}

fn print_verdict_human(verdict: &Verdict) {
    if let Some(id) = &verdict.release_id {
        println!("release id: {id}");
    }
    for check in &verdict.checks {
        let label = match check.status {
            lexproof_core::verify::CheckStatus::Pass => "PASS",
            lexproof_core::verify::CheckStatus::Warn => "WARN",
            lexproof_core::verify::CheckStatus::Fail => "FAIL",
        };
        println!("{label}  {}", check.name);
        for message in &check.messages {
            println!("      {message}");
        }
    }
    println!("{}", verdict_summary(verdict));
    println!("Evidence for a human to check. Not legal advice, not a certification.");
}

fn cmd_pack_verify(path: &Path, json: bool, strict: bool) -> Result<ExitCode> {
    let verdict = verify_dir(path).with_context(|| format!("verify {}", path.display()))?;
    if json {
        println!("{}", serde_json::to_string_pretty(&verdict)?);
    } else {
        print_verdict_human(&verdict);
    }
    if strict && verdict.status == VerdictStatus::VerifiedWithWarnings {
        return Ok(ExitCode::from(1));
    }
    Ok(ExitCode::from(verdict.exit_code() as u8))
}

fn cmd_pack_id(path: &Path, json: bool) -> Result<ExitCode> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let release: lexproof_core::records::ReleaseRecord =
        serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    release.validate()?;
    let id = compute_release_id(&release)?;
    if json {
        println!("{}", serde_json::json!({"release_id": id}));
    } else {
        println!("{id}");
    }
    Ok(ExitCode::SUCCESS)
}

fn run(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Command::Keygen {
            name,
            role,
            jurisdiction,
            organisation,
            contact,
            out,
            force,
        } => cmd_keygen(name, role, jurisdiction, organisation, contact, out, force),
        Command::Key { command } => match command {
            KeyCommand::Id { key } => {
                let public_key = decode_public_key(&key)?;
                println!("{}", key_id_hex(&public_key));
                Ok(ExitCode::SUCCESS)
            }
        },
        Command::Pack { command } => match command {
            PackCommand::Verify { path, json, strict } => cmd_pack_verify(&path, json, strict),
            PackCommand::Id { path, json } => cmd_pack_id(&path, json),
        },
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}
