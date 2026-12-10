use std::io;

use srsync_proto::AbortCode;
use thiserror::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    PerFile,
    Fatal,
}

#[derive(Error, Debug)]
pub enum EngineError {
    #[error("protocol violation: {0}")]
    Protocol(String),
    #[error("connection lost: {0}")]
    Link(#[source] io::Error),
    #[error("timed out")]
    Timeout,
    #[error("aborted by peer: {message}")]
    Peer { code: AbortCode, message: String },
    #[error("{op} {path}: {source}")]
    Io {
        op: &'static str,
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("source or destination error: {0}")]
    PathError(String),
    #[error("interrupted")]
    Cancelled,
}

impl EngineError {
    pub fn is_enospc(&self) -> bool {
        matches!(self, Self::Io { source, .. } if source.raw_os_error() == Some(libc_enospc()))
    }
}

fn libc_enospc() -> i32 {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        28
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        28
    }
}
