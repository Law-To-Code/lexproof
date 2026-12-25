use thiserror::Error;

#[derive(Debug, Error)]
pub enum LexproofError {
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("canonical json: {0}")]
    Canon(String),
    #[error("encoding: {0}")]
    Encoding(String),
    #[error("key: {0}")]
    Key(String),
    #[error("signature: {0}")]
    Signature(String),
    #[error("validation: {0}")]
    Validation(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, LexproofError>;
