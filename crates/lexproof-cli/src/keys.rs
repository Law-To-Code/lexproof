use std::env;
use std::fs;
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use clap::Subcommand;
use ed25519_dalek::SigningKey;
use lexproof_core::SPEC_VERSION;
use lexproof_core::crypto::{
    decode_public_key, decode_signing_key, encode_public_key, encode_signing_key,
    generate_signing_key, key_id_hex,
};
use lexproof_core::records::KeyRecord;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::util::{now_rfc3339, read_json};

const KEY_FILE_FORMAT: &str = "lexproof-key";
const KEY_FILE_VERSION: u32 = 1;
/// Bound into the AEAD so a ciphertext cannot be replayed under another format or version.
const KEY_FILE_AAD: &[u8] = b"lexproof-key.v1";
const KDF_ALGORITHM: &str = "argon2id";
const KDF_VERSION: u32 = 0x13;
/// OWASP-style Argon2id parameters, also the argon2 crate defaults: 19 MiB, t=2, p=1.
const KDF_M_COST_KIB: u32 = 19 * 1024;
const KDF_T_COST: u32 = 2;
const KDF_P_COST: u32 = 1;
const KDF_OUTPUT_LEN: usize = 32;
const SALT_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const SEED_LEN: usize = 32;
const TAG_LEN: usize = 16;
const CIPHERTEXT_LEN: usize = SEED_LEN + TAG_LEN;
const CIPHER_ALGORITHM: &str = "xchacha20poly1305";

// Bounds applied to fields read from an encrypted key file before running Argon2 or the AEAD.
const MIN_SALT_LEN: usize = 16;
const MAX_SALT_LEN: usize = 64;
const MIN_KDF_M_COST_KIB: u32 = 8;
const MAX_KDF_M_COST_KIB: u32 = 256 * 1024;
const MAX_KDF_T_COST: u32 = 32;
const MAX_KDF_P_COST: u32 = 16;
const MAX_PASSPHRASE_BYTES: usize = 4096;
const MAX_PASSPHRASE_FILE_BYTES: u64 = 64 * 1024;

const PASSPHRASE_ENV: &str = "LEXPROOF_PASSPHRASE";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EncryptedKeyFile {
    format: String,
    version: u32,
    kdf: KdfParams,
    cipher: CipherParams,
    ciphertext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KdfParams {
    algorithm: String,
    version: u32,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    salt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CipherParams {
    algorithm: String,
    nonce: String,
}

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

fn ensure_passphrase(passphrase: &str) -> Result<()> {
    if passphrase.is_empty() {
        bail!("passphrase must not be empty");
    }
    if passphrase.len() > MAX_PASSPHRASE_BYTES {
        bail!("passphrase is too long (maximum {MAX_PASSPHRASE_BYTES} bytes)");
    }
    Ok(())
}

fn derive_key(
    passphrase: &str,
    salt: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<[u8; KDF_OUTPUT_LEN]> {
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(KDF_OUTPUT_LEN))
        .map_err(|_| anyhow::anyhow!("invalid Argon2 parameters"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; KDF_OUTPUT_LEN];
    if argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .is_err()
    {
        key.zeroize();
        bail!("key derivation failed");
    }
    Ok(key)
}

/// Encrypt a 32-byte seed with the given Argon2id parameters. Returns the JSON file text.
fn encrypt_seed_with_params(
    seed: &[u8; SEED_LEN],
    passphrase: &str,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<String> {
    ensure_passphrase(passphrase)?;
    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).map_err(|e| anyhow::anyhow!("random source: {e}"))?;
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|e| anyhow::anyhow!("random source: {e}"))?;

    let mut key = derive_key(passphrase, &salt, m_cost_kib, t_cost, p_cost)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| anyhow::anyhow!("invalid cipher key"))?;
    key.zeroize();

    let nonce_array: XNonce = nonce.into();
    let ciphertext = cipher
        .encrypt(
            &nonce_array,
            Payload {
                msg: seed,
                aad: KEY_FILE_AAD,
            },
        )
        .map_err(|_| anyhow::anyhow!("encryption failed"))?;
    if ciphertext.len() != CIPHERTEXT_LEN {
        bail!("encryption produced an unexpected ciphertext length");
    }

    let file = EncryptedKeyFile {
        format: KEY_FILE_FORMAT.into(),
        version: KEY_FILE_VERSION,
        kdf: KdfParams {
            algorithm: KDF_ALGORITHM.into(),
            version: KDF_VERSION,
            m_cost_kib,
            t_cost,
            p_cost,
            salt: URL_SAFE_NO_PAD.encode(salt),
        },
        cipher: CipherParams {
            algorithm: CIPHER_ALGORITHM.into(),
            nonce: URL_SAFE_NO_PAD.encode(nonce),
        },
        ciphertext: URL_SAFE_NO_PAD.encode(ciphertext),
    };
    Ok(serde_json::to_string_pretty(&file)?)
}

fn encrypt_signing_key(signing_key: &SigningKey, passphrase: &str) -> Result<String> {
    let mut seed = signing_key.to_bytes();
    let result =
        encrypt_seed_with_params(&seed, passphrase, KDF_M_COST_KIB, KDF_T_COST, KDF_P_COST);
    seed.zeroize();
    result
}

/// Validate the header, derive the key and decrypt. Any failure is reported without detail
/// about whether the passphrase or the file was wrong.
fn decrypt_key_file(file: &EncryptedKeyFile, passphrase: &str) -> Result<[u8; SEED_LEN]> {
    ensure_passphrase(passphrase)?;
    if file.format != KEY_FILE_FORMAT {
        bail!("unsupported key file format");
    }
    if file.version != KEY_FILE_VERSION {
        bail!("unsupported key file version {}", file.version);
    }
    if file.kdf.algorithm != KDF_ALGORITHM {
        bail!("unsupported key derivation algorithm");
    }
    if file.kdf.version != KDF_VERSION {
        bail!("unsupported key derivation version");
    }
    if file.cipher.algorithm != CIPHER_ALGORITHM {
        bail!("unsupported cipher algorithm");
    }
    if !(MIN_KDF_M_COST_KIB..=MAX_KDF_M_COST_KIB).contains(&file.kdf.m_cost_kib) {
        bail!("Argon2 memory cost is outside the supported range");
    }
    if !(1..=MAX_KDF_T_COST).contains(&file.kdf.t_cost) {
        bail!("Argon2 time cost is outside the supported range");
    }
    if !(1..=MAX_KDF_P_COST).contains(&file.kdf.p_cost) {
        bail!("Argon2 parallelism is outside the supported range");
    }
    if file.kdf.m_cost_kib < file.kdf.p_cost.saturating_mul(8) {
        bail!("Argon2 memory cost is too small for the parallelism");
    }

    let salt = URL_SAFE_NO_PAD
        .decode(&file.kdf.salt)
        .map_err(|_| anyhow::anyhow!("invalid salt encoding"))?;
    if !(MIN_SALT_LEN..=MAX_SALT_LEN).contains(&salt.len()) {
        bail!("salt length is outside the supported range");
    }
    let nonce = URL_SAFE_NO_PAD
        .decode(&file.cipher.nonce)
        .map_err(|_| anyhow::anyhow!("invalid nonce encoding"))?;
    if nonce.len() != NONCE_LEN {
        bail!("invalid nonce length");
    }
    let ciphertext = URL_SAFE_NO_PAD
        .decode(&file.ciphertext)
        .map_err(|_| anyhow::anyhow!("invalid ciphertext encoding"))?;
    if ciphertext.len() != CIPHERTEXT_LEN {
        bail!("invalid ciphertext length");
    }

    let mut key = derive_key(
        passphrase,
        &salt,
        file.kdf.m_cost_kib,
        file.kdf.t_cost,
        file.kdf.p_cost,
    )?;
    let cipher = match XChaCha20Poly1305::new_from_slice(&key) {
        Ok(c) => c,
        Err(_) => {
            key.zeroize();
            bail!("could not decrypt private key: wrong passphrase or corrupted file");
        }
    };
    key.zeroize();

    let nonce_bytes: [u8; NONCE_LEN] = nonce
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid nonce length"))?;
    let nonce_array: XNonce = nonce_bytes.into();
    let mut plaintext = cipher
        .decrypt(
            &nonce_array,
            Payload {
                msg: &ciphertext,
                aad: KEY_FILE_AAD,
            },
        )
        .map_err(|_| {
            anyhow::anyhow!("could not decrypt private key: wrong passphrase or corrupted file")
        })?;
    if plaintext.len() != SEED_LEN {
        plaintext.zeroize();
        bail!("decrypted key has an unexpected length");
    }
    let mut seed = [0u8; SEED_LEN];
    seed.copy_from_slice(&plaintext);
    plaintext.zeroize();
    Ok(seed)
}

fn parse_encrypted_key_file(text: &str) -> Result<EncryptedKeyFile> {
    serde_json::from_str(text).map_err(|_| {
        anyhow::anyhow!("invalid encrypted private key file (malformed or unexpected fields)")
    })
}

fn read_passphrase_file(path: &Path) -> Result<Zeroizing<String>> {
    let file =
        fs::File::open(path).with_context(|| format!("open passphrase file {}", path.display()))?;
    let mut buf = Zeroizing::new(String::new());
    file.take(MAX_PASSPHRASE_FILE_BYTES + 1)
        .read_to_string(&mut buf)
        .with_context(|| format!("read passphrase file {}", path.display()))?;
    let first_line = buf.split('\n').next().unwrap_or("");
    let passphrase = Zeroizing::new(first_line.trim_end_matches('\r').to_string());
    ensure_passphrase(passphrase.as_str())?;
    Ok(passphrase)
}

fn env_passphrase() -> Result<Option<Zeroizing<String>>> {
    match env::var(PASSPHRASE_ENV) {
        Ok(value) => {
            let passphrase = Zeroizing::new(value);
            ensure_passphrase(passphrase.as_str())?;
            Ok(Some(passphrase))
        }
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => bail!("{PASSPHRASE_ENV} is not valid UTF-8"),
    }
}

/// Passphrase for a new key: --passphrase-file, then LEXPROOF_PASSPHRASE, then an interactive prompt twice.
fn resolve_new_passphrase(passphrase_file: Option<&Path>) -> Result<Zeroizing<String>> {
    if let Some(path) = passphrase_file {
        return read_passphrase_file(path);
    }
    if let Some(passphrase) = env_passphrase()? {
        return Ok(passphrase);
    }
    if !std::io::stdin().is_terminal() {
        bail!(
            "no passphrase source: pass --passphrase-file, set {PASSPHRASE_ENV}, or run in a terminal"
        );
    }
    let first = Zeroizing::new(
        rpassword::prompt_password("Passphrase for private key: ")
            .context("read passphrase from terminal")?,
    );
    ensure_passphrase(first.as_str())?;
    let second = Zeroizing::new(
        rpassword::prompt_password("Repeat passphrase: ")
            .context("read passphrase confirmation from terminal")?,
    );
    if first.as_str() != second.as_str() {
        bail!("passphrases do not match");
    }
    Ok(first)
}

/// Passphrase for an existing encrypted key: LEXPROOF_PASSPHRASE, then a prompt.
fn resolve_decrypt_passphrase() -> Result<Zeroizing<String>> {
    if let Some(passphrase) = env_passphrase()? {
        return Ok(passphrase);
    }
    if !std::io::stdin().is_terminal() {
        bail!(
            "no passphrase available for encrypted private key: set {PASSPHRASE_ENV} or run in a terminal"
        );
    }
    let passphrase = Zeroizing::new(
        rpassword::prompt_password("Passphrase for private key: ")
            .context("read passphrase from terminal")?,
    );
    ensure_passphrase(passphrase.as_str())?;
    Ok(passphrase)
}

#[allow(clippy::too_many_arguments)]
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
    if no_passphrase && passphrase_file.is_some() {
        bail!("pass --no-passphrase or --passphrase-file, not both");
    }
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

    // Resolve and encrypt before writing anything, so a failed prompt leaves no partial key files.
    let private_contents = if no_passphrase {
        eprintln!(
            "warning: --no-passphrase: private key is written unencrypted (mode 0600); anyone who can read the file can sign as this key"
        );
        encode_signing_key(&signing_key)
    } else {
        let passphrase = resolve_new_passphrase(passphrase_file.as_deref())?;
        encrypt_signing_key(&signing_key, passphrase.as_str())?
    };

    let record_json = serde_json::to_string_pretty(&record)?;
    fs::write(&record_path, format!("{record_json}\n"))
        .with_context(|| format!("write {}", record_path.display()))?;
    write_private_file(&private_path, &private_contents, force)?;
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
    load_signer_with_passphrase(key_path, record_path, None)
}

/// Internal helper with an explicit passphrase for tests and callers that already have one.
fn load_signer_with_passphrase(
    key_path: &Path,
    record_path: &Path,
    explicit_passphrase: Option<&str>,
) -> Result<(SigningKey, KeyRecord)> {
    let private_text = fs::read_to_string(key_path)
        .with_context(|| format!("read private key {}", key_path.display()))?;
    let trimmed = private_text.trim();

    let signing_key = if trimmed.starts_with('{') {
        let file = parse_encrypted_key_file(trimmed)
            .with_context(|| format!("private key {}", key_path.display()))?;
        let passphrase = match explicit_passphrase {
            Some(value) => {
                ensure_passphrase(value)?;
                Zeroizing::new(value.to_string())
            }
            None => resolve_decrypt_passphrase()?,
        };
        let mut seed = decrypt_key_file(&file, passphrase.as_str())
            .with_context(|| format!("load encrypted private key {}", key_path.display()))?;
        let signing_key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        signing_key
    } else {
        eprintln!(
            "warning: {} is an unencrypted legacy private key; recreate it with a passphrase",
            key_path.display()
        );
        decode_signing_key(trimmed)
            .with_context(|| format!("read private key {}", key_path.display()))?
    };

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

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    fn test_seed() -> [u8; 32] {
        [7u8; 32]
    }

    fn read_ciphertext(file: &mut EncryptedKeyFile) -> Vec<u8> {
        URL_SAFE_NO_PAD.decode(&file.ciphertext).unwrap()
    }

    fn write_ciphertext(file: &mut EncryptedKeyFile, bytes: &[u8]) {
        file.ciphertext = URL_SAFE_NO_PAD.encode(bytes);
    }

    #[test]
    fn encrypt_decrypt_round_trip_with_production_params() {
        let seed = test_seed();
        let json = encrypt_seed_with_params(
            &seed,
            "correct horse battery staple",
            KDF_M_COST_KIB,
            KDF_T_COST,
            KDF_P_COST,
        )
        .unwrap();
        let file: EncryptedKeyFile = serde_json::from_str(&json).unwrap();
        assert_eq!(file.format, "lexproof-key");
        assert_eq!(file.version, 1);
        assert_eq!(file.kdf.algorithm, "argon2id");
        assert_eq!(file.kdf.m_cost_kib, KDF_M_COST_KIB);
        assert_eq!(
            URL_SAFE_NO_PAD.decode(&file.kdf.salt).unwrap().len(),
            SALT_LEN
        );
        assert_eq!(
            URL_SAFE_NO_PAD.decode(&file.cipher.nonce).unwrap().len(),
            NONCE_LEN
        );
        assert_eq!(
            URL_SAFE_NO_PAD.decode(&file.ciphertext).unwrap().len(),
            CIPHERTEXT_LEN
        );
        assert!(!json.contains("correct horse"));
        let out = decrypt_key_file(&file, "correct horse battery staple").unwrap();
        assert_eq!(out, seed);
    }

    #[test]
    fn encrypt_decrypt_round_trip_fast_params() {
        let seed = test_seed();
        let json = encrypt_seed_with_params(&seed, "pass", 1024, 1, 1).unwrap();
        let file: EncryptedKeyFile = serde_json::from_str(&json).unwrap();
        assert_eq!(decrypt_key_file(&file, "pass").unwrap(), seed);
    }

    #[test]
    fn wrong_passphrase_fails_without_leaking() {
        let json = encrypt_seed_with_params(&test_seed(), "right-passphrase", 1024, 1, 1).unwrap();
        let file: EncryptedKeyFile = serde_json::from_str(&json).unwrap();
        let err = decrypt_key_file(&file, "wrong-passphrase").unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("could not decrypt"), "{text}");
        assert!(!text.contains("wrong-passphrase"), "{text}");
        assert!(!text.contains("right-passphrase"), "{text}");
    }

    #[test]
    fn tampered_ciphertext_and_tag_fail() {
        let json = encrypt_seed_with_params(&test_seed(), "pass", 1024, 1, 1).unwrap();
        let file: EncryptedKeyFile = serde_json::from_str(&json).unwrap();

        // Tamper the ciphertext body (first byte).
        let mut body_tampered = file.clone();
        let mut bytes = read_ciphertext(&mut body_tampered);
        bytes[0] ^= 0x01;
        write_ciphertext(&mut body_tampered, &bytes);
        assert!(decrypt_key_file(&body_tampered, "pass").is_err());

        // Tamper the authentication tag (last byte).
        let mut tag_tampered = file.clone();
        let mut bytes = read_ciphertext(&mut tag_tampered);
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        write_ciphertext(&mut tag_tampered, &bytes);
        assert!(decrypt_key_file(&tag_tampered, "pass").is_err());

        // Tamper the nonce.
        let mut nonce_tampered = file.clone();
        let mut nonce = URL_SAFE_NO_PAD
            .decode(&nonce_tampered.cipher.nonce)
            .unwrap();
        nonce[0] ^= 0x01;
        nonce_tampered.cipher.nonce = URL_SAFE_NO_PAD.encode(nonce);
        assert!(decrypt_key_file(&nonce_tampered, "pass").is_err());
    }

    #[test]
    fn header_validation_is_strict() {
        let json = encrypt_seed_with_params(&test_seed(), "pass", 1024, 1, 1).unwrap();
        let mut file: EncryptedKeyFile = serde_json::from_str(&json).unwrap();

        let mut wrong_format = file.clone();
        wrong_format.format = "other-key".into();
        assert!(decrypt_key_file(&wrong_format, "pass").is_err());

        let mut wrong_version = file.clone();
        wrong_version.version = 2;
        assert!(decrypt_key_file(&wrong_version, "pass").is_err());

        let mut too_small_salt = file.clone();
        too_small_salt.kdf.salt = URL_SAFE_NO_PAD.encode([0u8; 8]);
        assert!(decrypt_key_file(&too_small_salt, "pass").is_err());

        let mut huge_cost = file.clone();
        huge_cost.kdf.m_cost_kib = MAX_KDF_M_COST_KIB + 1;
        assert!(decrypt_key_file(&huge_cost, "pass").is_err());

        file.kdf.m_cost_kib = 4; // below minimum
        assert!(decrypt_key_file(&file, "pass").is_err());

        // Unknown fields are rejected when parsing JSON.
        let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("extra".into(), serde_json::json!(1));
        assert!(serde_json::from_value::<EncryptedKeyFile>(value).is_err());
    }

    #[test]
    fn empty_passphrase_is_refused() {
        assert!(encrypt_seed_with_params(&test_seed(), "", 1024, 1, 1).is_err());
        let json = encrypt_seed_with_params(&test_seed(), "pass", 1024, 1, 1).unwrap();
        let file: EncryptedKeyFile = serde_json::from_str(&json).unwrap();
        assert!(decrypt_key_file(&file, "").is_err());
    }

    fn find_key_files(dir: &Path) -> (PathBuf, PathBuf) {
        let mut private = None;
        let mut public = None;
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if name.ends_with(".key.json") {
                public = Some(path);
            } else if name.ends_with(".key") {
                private = Some(path);
            }
        }
        (private.unwrap(), public.unwrap())
    }

    #[test]
    fn keygen_no_passphrase_writes_raw_seed_and_loads() {
        let dir = tempfile::tempdir().unwrap();
        keygen(
            "Test Reviewer".into(),
            "Lawyer".into(),
            "EU".into(),
            None,
            None,
            dir.path().to_path_buf(),
            false,
            None,
            true,
        )
        .unwrap();
        let (private, public) = find_key_files(dir.path());
        let text = fs::read_to_string(&private).unwrap();
        let trimmed = text.trim();
        assert!(
            !trimmed.starts_with('{'),
            "raw key must not be encrypted JSON"
        );
        assert!(decode_signing_key(trimmed).is_ok());
        #[cfg(unix)]
        {
            let mode = fs::metadata(&private).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let (sk, record) = load_signer_with_passphrase(&private, &public, None).unwrap();
        assert_eq!(record.key, encode_public_key(&sk.verifying_key()));
    }

    #[test]
    fn keygen_passphrase_file_encrypts_and_loads() {
        let dir = tempfile::tempdir().unwrap();
        let passphrase_file = dir.path().join("pass.txt");
        fs::write(
            &passphrase_file,
            "correct horse\r\nsecond line is ignored\n",
        )
        .unwrap();
        keygen(
            "Encrypted Reviewer".into(),
            "Lawyer".into(),
            "EU".into(),
            None,
            None,
            dir.path().to_path_buf(),
            false,
            Some(passphrase_file),
            false,
        )
        .unwrap();
        let (private, public) = find_key_files(dir.path());
        let text = fs::read_to_string(&private).unwrap();
        assert!(text.trim().starts_with('{'));
        let file: EncryptedKeyFile = parse_encrypted_key_file(text.trim()).unwrap();
        assert_eq!(file.format, "lexproof-key");
        assert_eq!(file.kdf.algorithm, "argon2id");
        #[cfg(unix)]
        {
            let mode = fs::metadata(&private).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let (sk, record) =
            load_signer_with_passphrase(&private, &public, Some("correct horse")).unwrap();
        assert_eq!(record.key, encode_public_key(&sk.verifying_key()));

        // Odd trailing CR must not be part of the passphrase; a wrong one fails.
        let err =
            load_signer_with_passphrase(&private, &public, Some("correct horse\r")).unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("could not decrypt"), "{text}");
    }

    #[test]
    fn load_signer_rejects_mismatched_public_record() {
        let dir = tempfile::tempdir().unwrap();
        let private_path = dir.path().join("signer.key");
        let record_path = dir.path().join("signer.key.json");
        let sk = generate_signing_key().unwrap();
        fs::write(&private_path, format!("{}\n", encode_signing_key(&sk))).unwrap();
        let other = generate_signing_key().unwrap();
        let record = KeyRecord {
            lexproof_version: SPEC_VERSION.into(),
            kind: "key".into(),
            key: encode_public_key(&other.verifying_key()),
            name: "Other".into(),
            role: "Lawyer".into(),
            jurisdiction: "EU".into(),
            organisation: None,
            contact: None,
            created_at: "2026-12-25T00:00:00Z".into(),
            revoked_at: None,
            credentials: "self-attested".into(),
        };
        fs::write(&record_path, serde_json::to_string_pretty(&record).unwrap()).unwrap();
        let err = load_signer_with_passphrase(&private_path, &record_path, None).unwrap_err();
        assert!(format!("{err:#}").contains("does not match public key record"));
    }

    #[test]
    fn legacy_raw_seed_still_loads() {
        let dir = tempfile::tempdir().unwrap();
        let private_path = dir.path().join("legacy.key");
        let record_path = dir.path().join("legacy.key.json");
        let sk = generate_signing_key().unwrap();
        // Round-trip the raw seed through the legacy encoder.
        fs::write(&private_path, format!("{}\n", encode_signing_key(&sk))).unwrap();
        let record = KeyRecord {
            lexproof_version: SPEC_VERSION.into(),
            kind: "key".into(),
            key: encode_public_key(&sk.verifying_key()),
            name: "Legacy".into(),
            role: "Reviewer".into(),
            jurisdiction: "EU".into(),
            organisation: None,
            contact: None,
            created_at: "2026-12-25T00:00:00Z".into(),
            revoked_at: None,
            credentials: "self-attested".into(),
        };
        fs::write(&record_path, serde_json::to_string_pretty(&record).unwrap()).unwrap();
        let (loaded, rec) = load_signer_with_passphrase(&private_path, &record_path, None).unwrap();
        assert_eq!(rec.key, record.key);
        // The loaded key signs and verifies as the original key.
        let msg = b"lexproof test";
        let sig = loaded.sign(msg);
        assert!(sk.verifying_key().verify_strict(msg, &sig).is_ok());
    }
}
