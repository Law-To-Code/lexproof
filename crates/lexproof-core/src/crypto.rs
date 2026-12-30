use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::canon::canonical_without_signature;
use crate::domains;
use crate::error::{LexproofError, Result};

pub const KEY_PREFIX: &str = "ed25519:";

/// Generate a fresh Ed25519 signing key from the operating system's random source.
pub fn generate_signing_key() -> Result<SigningKey> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| LexproofError::Key(format!("random source: {e}")))?;
    let signing_key = SigningKey::from_bytes(&seed);
    seed.zeroize();
    Ok(signing_key)
}

/// `ed25519:<base64url>` form of a public key.
pub fn encode_public_key(key: &VerifyingKey) -> String {
    format!("{KEY_PREFIX}{}", URL_SAFE_NO_PAD.encode(key.to_bytes()))
}

/// Parse `ed25519:<base64url>` into a verifying key.
pub fn decode_public_key(s: &str) -> Result<VerifyingKey> {
    let b64 = s
        .strip_prefix(KEY_PREFIX)
        .ok_or_else(|| LexproofError::Key("public key must start with ed25519:".into()))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|e| LexproofError::Key(format!("public key base64url: {e}")))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| LexproofError::Key("public key must be 32 bytes".into()))?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|e| LexproofError::Key(format!("invalid public key: {e}")))
}

/// Base64url (no padding) of the 32-byte signing-key seed.
pub fn encode_signing_key(key: &SigningKey) -> String {
    let mut bytes = key.to_bytes();
    let encoded = URL_SAFE_NO_PAD.encode(bytes);
    bytes.zeroize();
    encoded
}

/// Parse a base64url signing-key seed.
pub fn decode_signing_key(s: &str) -> Result<SigningKey> {
    let mut bytes = URL_SAFE_NO_PAD
        .decode(s.trim())
        .map_err(|e| LexproofError::Key(format!("signing key base64url: {e}")))?;
    let mut arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| LexproofError::Key("signing key must be 32 bytes".into()))?;
    bytes.zeroize();
    let key = SigningKey::from_bytes(&arr);
    arr.zeroize();
    Ok(key)
}

/// 32 lowercase hex characters: first 16 bytes of SHA-256(`lexproof.key.v1\n` || public key bytes).
pub fn key_id_hex(public_key: &VerifyingKey) -> String {
    let mut h = Sha256::new();
    h.update(domains::KEY.as_bytes());
    h.update(b"\n");
    h.update(public_key.to_bytes());
    hex::encode(&h.finalize()[..16])
}

/// The signed message: ASCII domain, `\n`, then JCS bytes of the record without `signature`.
pub fn domain_message(domain: &str, payload: &Value) -> Result<Vec<u8>> {
    let canonical = canonical_without_signature(payload)?;
    let mut msg = Vec::with_capacity(domain.len() + 1 + canonical.len());
    msg.extend_from_slice(domain.as_bytes());
    msg.push(b'\n');
    msg.extend_from_slice(&canonical);
    Ok(msg)
}

/// Sign a record with Ed25519 using the given domain. Returns base64url (no padding).
pub fn sign_record(signing_key: &SigningKey, domain: &str, record: &Value) -> Result<String> {
    let msg = domain_message(domain, record)?;
    Ok(URL_SAFE_NO_PAD.encode(signing_key.sign(&msg).to_bytes()))
}

/// Verify an Ed25519 signature over `domain` + `\n` + JCS(record without `signature`).
pub fn verify_record(
    public_key: &VerifyingKey,
    domain: &str,
    record: &Value,
    signature_b64: &str,
) -> Result<()> {
    let bytes = URL_SAFE_NO_PAD
        .decode(signature_b64)
        .map_err(|e| LexproofError::Signature(format!("signature base64url: {e}")))?;
    let arr: [u8; 64] = bytes
        .try_into()
        .map_err(|_| LexproofError::Signature("signature must be 64 bytes".into()))?;
    let signature = Signature::from_bytes(&arr);
    let msg = domain_message(domain, record)?;
    public_key
        .verify_strict(&msg, &signature)
        .map_err(|_| LexproofError::Signature("signature does not verify".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn key_round_trip_and_id() {
        let sk = generate_signing_key().unwrap();
        let pk = sk.verifying_key();
        let encoded = encode_public_key(&pk);
        assert!(encoded.starts_with("ed25519:"));
        let decoded = decode_public_key(&encoded).unwrap();
        assert_eq!(decoded, pk);
        let id = key_id_hex(&pk);
        assert_eq!(id.len(), 32);
        assert!(
            id.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert_eq!(key_id_hex(&pk), id);
    }

    #[test]
    fn signing_key_round_trip() {
        let sk = generate_signing_key().unwrap();
        let encoded = encode_signing_key(&sk);
        let decoded = decode_signing_key(&encoded).unwrap();
        assert_eq!(decoded.verifying_key(), sk.verifying_key());
    }

    #[test]
    fn sign_and_verify_record() {
        let sk = generate_signing_key().unwrap();
        let pk = sk.verifying_key();
        let record = json!({"b": 2, "a": 1});
        let sig = sign_record(&sk, domains::REVIEW, &record).unwrap();
        assert!(verify_record(&pk, domains::REVIEW, &record, &sig).is_ok());
        // Wrong domain.
        assert!(verify_record(&pk, domains::RELEASE, &record, &sig).is_err());
        // Tampered record.
        let tampered = json!({"b": 3, "a": 1});
        assert!(verify_record(&pk, domains::REVIEW, &tampered, &sig).is_err());
        // A signature field present on the record is excluded from the signed bytes.
        let with_sig = json!({"b": 2, "a": 1, "signature": {"value": "anything"}});
        assert!(verify_record(&pk, domains::REVIEW, &with_sig, &sig).is_ok());
    }

    #[test]
    fn verify_rejects_bad_inputs() {
        let sk = generate_signing_key().unwrap();
        let pk = sk.verifying_key();
        let record = json!({"a": 1});
        assert!(verify_record(&pk, domains::REVIEW, &record, "not-base64!").is_err());
        assert!(verify_record(&pk, domains::REVIEW, &record, "AAAA").is_err());
    }
}
