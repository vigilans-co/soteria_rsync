use std::io;

/// Errors raised by the filesystem layer itself, as opposed to errors returned by the OS.
///
/// Public functions in this crate return `io::Result`; these variants convert into an
/// `io::Error` with a matching `io::ErrorKind` so callers can keep matching on kinds.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum FsError {
    /// A name passed to a C API contained an interior NUL byte.
    #[error("{0} contains NUL")]
    NulByte(&'static str),
    /// A delete walk reached a different device than the root it started from.
    #[error("refusing to cross mount point during delete")]
    CrossMountDelete,
    /// `pwrite` reported zero bytes written for a non-empty buffer.
    #[error("pwrite returned 0")]
    WriteZero,
    /// The shared directory-metadata thread pool lock was poisoned by a panic.
    #[error("directory metadata pool lock poisoned")]
    PoolPoisoned,
    /// The shared directory-metadata thread pool could not be built.
    #[error("directory metadata pool unavailable: {0}")]
    PoolUnavailable(String),
}

impl FsError {
    /// The `io::ErrorKind` this error maps to.
    pub fn kind(&self) -> io::ErrorKind {
        match self {
            Self::NulByte(_) => io::ErrorKind::InvalidInput,
            Self::WriteZero => io::ErrorKind::WriteZero,
            Self::CrossMountDelete | Self::PoolPoisoned | Self::PoolUnavailable(_) => {
                io::ErrorKind::Other
            }
        }
    }
}

impl From<FsError> for io::Error {
    fn from(error: FsError) -> Self {
        io::Error::new(error.kind(), error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_to_io_error_with_kind_and_message() {
        let cases = [
            (
                FsError::NulByte("symlink target"),
                io::ErrorKind::InvalidInput,
                "symlink target contains NUL",
            ),
            (
                FsError::CrossMountDelete,
                io::ErrorKind::Other,
                "refusing to cross mount point during delete",
            ),
            (
                FsError::WriteZero,
                io::ErrorKind::WriteZero,
                "pwrite returned 0",
            ),
            (
                FsError::PoolPoisoned,
                io::ErrorKind::Other,
                "directory metadata pool lock poisoned",
            ),
            (
                FsError::PoolUnavailable("no threads".into()),
                io::ErrorKind::Other,
                "directory metadata pool unavailable: no threads",
            ),
        ];
        for (error, kind, message) in cases {
            let expected = error.clone();
            let io_error: io::Error = error.into();
            assert_eq!(io_error.kind(), kind);
            assert_eq!(io_error.to_string(), message);
            let inner = io_error
                .get_ref()
                .and_then(|e| e.downcast_ref::<FsError>())
                .expect("inner FsError");
            assert_eq!(inner, &expected);
        }
    }
}
