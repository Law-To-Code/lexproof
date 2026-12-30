use crate::error::{LexproofError, Result};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// RFC 8785 JSON Canonicalization Scheme bytes for any serializable value.
pub fn canonical_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    serde_jcs::to_vec(value).map_err(|e| LexproofError::Canon(e.to_string()))
}

/// Lowercase hexadecimal SHA-256 of arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// SHA-256 of the RFC 8785 canonical bytes of a value.
pub fn sha256_of_canonical<T: Serialize + ?Sized>(value: &T) -> Result<String> {
    Ok(sha256_hex(&canonical_bytes(value)?))
}

/// True when `s` is a lowercase 64-character SHA-256 hex string.
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Return a copy of a JSON object without its top-level `signature` member.
pub fn remove_signature(value: &Value) -> Result<Value> {
    let obj = value
        .as_object()
        .ok_or_else(|| LexproofError::Canon("expected a JSON object".into()))?;
    let mut out = obj.clone();
    out.remove("signature");
    Ok(Value::Object(out))
}

/// RFC 8785 canonical bytes of a JSON object after removing top-level `signature`.
pub fn canonical_without_signature(value: &Value) -> Result<Vec<u8>> {
    let stripped = remove_signature(value)?;
    canonical_bytes(&stripped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn jcs_matches_rfc_vector_shape() {
        let value = json!({"b": [1.50, "\u{20ac}"], "a": null});
        let canonical = String::from_utf8(canonical_bytes(&value).unwrap()).unwrap();
        assert_eq!(canonical, "{\"a\":null,\"b\":[1.5,\"\u{20ac}\"]}");
    }

    #[test]
    fn jcs_sorts_keys_by_utf16_code_units() {
        let value = json!({"\u{1f600}": 2, "\u{fb33}": 1});
        let canonical = String::from_utf8(canonical_bytes(&value).unwrap()).unwrap();
        // RFC 8785 sorts on UTF-16 code units: U+1F600 (0xD83D 0xDE00) before U+FB33 (0xFB33).
        assert_eq!(canonical, "{\"\u{1f600}\":2,\"\u{fb33}\":1}");
    }

    #[test]
    fn sha256_hex_is_lowercase_and_stable() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(is_sha256_hex(&sha256_hex(b"")));
        assert!(!is_sha256_hex("ABC"));
        assert!(!is_sha256_hex("abc"));
    }

    #[test]
    fn jcs_test_vectors_pass() {
        // Copy of spec/v0.1/test-vectors/jcs.json kept inside the crate for crates.io packaging.
        let raw = include_str!("../tests/vectors/jcs.json");
        let vectors: serde_json::Value = serde_json::from_str(raw).unwrap();
        for case in vectors["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let input = &case["input"];
            let strip = case["strip_signature"].as_bool().unwrap_or(false);
            let bytes = if strip {
                canonical_without_signature(input).unwrap()
            } else {
                canonical_bytes(input).unwrap()
            };
            assert_eq!(
                String::from_utf8(bytes.clone()).unwrap(),
                case["canonical"],
                "{name}"
            );
            assert_eq!(sha256_hex(&bytes), case["sha256"], "{name}");
        }
    }

    #[test]
    fn remove_signature_does_not_mutate_nested_values() {
        let value =
            json!({"kind": "review", "signature": {"value": "x"}, "nested": {"signature": 1}});
        let stripped = remove_signature(&value).unwrap();
        assert!(stripped.get("signature").is_none());
        assert_eq!(stripped["nested"]["signature"], 1);
        assert!(value.get("signature").is_some());
    }
}
