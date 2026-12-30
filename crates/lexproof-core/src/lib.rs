#![forbid(unsafe_code)]
//! Core library for Lexproof: records, canonical bytes, signatures and verification.

pub mod bundle;
pub mod canon;
pub mod crypto;
pub mod error;
pub mod norm;
pub mod records;
pub mod verify;

pub use bundle::{
    MAX_RECORD_FILE_BYTES, ReleaseBundle, load_release_dir, verify_dir, verify_dir_at,
    verify_dir_with_signers_at,
};
pub use canon::{canonical_bytes, canonical_without_signature, sha256_hex, sha256_of_canonical};
pub use error::{LexproofError, Result};
pub use norm::{find_quote, normalise_text};
pub use records::*;
pub use verify::*;

/// Version of the record format implemented by this crate.
pub const SPEC_VERSION: &str = "0.1";

/// Domain prefixes for signatures (without the newline that separates the prefix from the payload).
pub mod domains {
    pub const KEY: &str = "lexproof.key.v1";
    pub const RELEASE: &str = "lexproof.release.v1";
    pub const REVIEW: &str = "lexproof.review.v1";
    pub const CITATION: &str = "lexproof.citation.v1";
    pub const CURRENCY: &str = "lexproof.currency.v1";
}
