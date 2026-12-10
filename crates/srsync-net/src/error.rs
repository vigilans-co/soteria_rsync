use std::path::PathBuf;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum NetError {
    #[error("key error: {0}")]
    Key(String),
    #[error("insecure permissions on {path}: {reason}")]
    InsecurePermissions { path: PathBuf, reason: String },
    #[error("trust store error in {path}:{line}: {message}")]
    TrustParse {
        path: PathBuf,
        line: usize,
        message: String,
    },
    #[error("TLS configuration error: {0}")]
    Tls(String),
    #[error("connection error: {0}")]
    Connect(String),
    #[error("connect timeout to {0}")]
    ConnectTimeout(String),
    #[error("the server does not authorise this key")]
    Unauthorized,
    #[error("HOST KEY MISMATCH for {host}: expected {expected}, received {received}")]
    HostKeyMismatch {
        host: String,
        expected: String,
        received: String,
    },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
