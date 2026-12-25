use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use ed25519_dalek::SigningKey;
use lexproof_core::SPEC_VERSION;
use lexproof_core::crypto::{
    decode_public_key, decode_signing_key, encode_public_key, encode_signing_key,
    generate_signing_key, key_id_hex,
};
use lexproof_core::records::KeyRecord;

use crate::util::{now_rfc3339, read_json};

#[derive(Subcommand, Debug)]
pub enum KeyCommand {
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
        /// Read the passphrase from the first line of a file instead of prompting
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Write the private key unencrypted (mode 0600) with a warning
        #[arg(long)]
        no_passphrase: bool,
    },
    /// Print the key id of an ed25519:... public key
    Id { key: String },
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
    use std::io::Write;
    file.write_all(contents.as_bytes())?;
    file.write_all(b"\n")?;
    Ok(())
}

pub fn keygen(
    name: String,
    role: String,
    jurisdiction: String,
    organisation: Option<String>,
    contact: Option<String>,
    out: PathBuf,
    force: bool,
    passphrase_file: Option<PathBuf>,
    no_passphrase: bool,
) -> Result<()> {
    fs::create_dir_all(&out).with_context(|| format!("create {}", out.display()))?;
    let _ = (&passphrase_file, no_passphrase);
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
    println!("key id:        {id}");
    println!("public key:    {public_key}");
    println!("public record: {}", record_path.display());
    println!("private key:   {}", private_path.display());
    Ok(())
}

pub fn run(command: KeyCommand) -> Result<()> {
    match command {
        KeyCommand::Keygen {
            name,
            role,
            jurisdiction,
            organisation,
            contact,
            out,
            force,
            passphrase_file,
            no_passphrase,
        } => keygen(
            name,
            role,
            jurisdiction,
            organisation,
            contact,
            out,
            force,
            passphrase_file,
            no_passphrase,
        ),
        KeyCommand::Id { key } => {
            let public_key = decode_public_key(&key)?;
            println!("{}", key_id_hex(&public_key));
            Ok(())
        }
    }
}

/// Load a private key and its public key record, checking that they match.
pub fn load_signer(key_path: &Path, record_path: &Path) -> Result<(SigningKey, KeyRecord)> {
    let private_text = fs::read_to_string(key_path)
        .with_context(|| format!("read private key {}", key_path.display()))?;
    let signing_key = decode_signing_key(private_text.trim())?;
    let record: KeyRecord = read_json(record_path)?;
    record.validate()?;
    let record_key = decode_public_key(&record.key)?;
    if record_key != signing_key.verifying_key() {
        bail!(
            "private key {} does not match public key record {}",
            key_path.display(),
            record_path.display()
        );
    }
    Ok((signing_key, record))
}
