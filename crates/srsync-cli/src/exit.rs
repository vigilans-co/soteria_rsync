use srsync_engine::EngineError;
use srsync_net::{NetError, is_unauthorized_io_error};
use srsync_proto::{AbortCode, SideStats};

/// Normative exit codes (§14).
pub const EXIT_OK: i32 = 0;
pub const EXIT_USAGE: i32 = 1;
pub const EXIT_PROTOCOL: i32 = 2;
pub const EXIT_PATH: i32 = 3;
pub const EXIT_AUTH: i32 = 5;
pub const EXIT_DAEMON_CONFIG: i32 = 6;
pub const EXIT_IO: i32 = 11;
pub const EXIT_NET: i32 = 12;
pub const EXIT_PARTIAL: i32 = 23;
pub const EXIT_VANISHED: i32 = 24;
pub const EXIT_MAX_DELETE: i32 = 25;
pub const EXIT_TIMEOUT: i32 = 35;
pub const EXIT_INTERRUPTED: i32 = 130;

#[derive(Debug)]
pub struct CliError {
    pub code: i32,
    pub message: String,
    pub fatal: bool,
}

impl CliError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            fatal: code != EXIT_OK
                && code != EXIT_PARTIAL
                && code != EXIT_VANISHED
                && code != EXIT_MAX_DELETE,
        }
    }

    pub fn usage(msg: impl Into<String>) -> Self {
        Self::new(EXIT_USAGE, msg)
    }

    pub fn auth(msg: impl Into<String>) -> Self {
        Self::new(EXIT_AUTH, msg)
    }

    pub fn config(msg: impl Into<String>) -> Self {
        Self::new(EXIT_DAEMON_CONFIG, msg)
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

pub fn map_abort_code(code: AbortCode) -> i32 {
    match code {
        AbortCode::Protocol | AbortCode::Version | AbortCode::Unsupported => EXIT_PROTOCOL,
        AbortCode::PermissionDenied | AbortCode::Limit => EXIT_AUTH,
        AbortCode::NotFound => EXIT_PATH,
        AbortCode::Io => EXIT_IO,
        AbortCode::Cancelled => EXIT_INTERRUPTED,
        AbortCode::Internal => EXIT_PROTOCOL,
    }
}

pub fn map_net_error(err: NetError, pub_line_hint: Option<&str>) -> CliError {
    match err {
        NetError::Unauthorized => {
            let mut msg = "the server does not authorize this key".to_string();
            if let Some(line) = pub_line_hint {
                msg.push_str(&format!(
                    "\nAdd this line to the server's authorized_keys:\n  {line}"
                ));
            }
            CliError::new(EXIT_AUTH, msg)
        }
        NetError::HostKeyMismatch {
            host,
            expected,
            received,
        } => CliError::new(
            EXIT_AUTH,
            format!(
                "HOST KEY MISMATCH for {host}\n  expected: {expected}\n  received: {received}\nIf the server was intentionally re-keyed, run:\n  srsync key forget {host}\n  srsync key trust {host} {received}"
            ),
        ),
        NetError::InsecurePermissions { path, reason } => {
            CliError::new(EXIT_AUTH, format!("{}: {reason}", path.display()))
        }
        NetError::ConnectTimeout(h) => {
            CliError::new(EXIT_TIMEOUT, format!("connection timed out to {h}"))
        }
        NetError::Connect(m) => CliError::new(EXIT_NET, m),
        other => CliError::new(EXIT_AUTH, other.to_string()),
    }
}

pub fn map_engine_error(err: EngineError, pub_line_hint: Option<&str>) -> CliError {
    match err {
        EngineError::Protocol(m) => CliError::new(EXIT_PROTOCOL, format!("protocol error: {m}")),
        EngineError::Link(e) => {
            if is_unauthorized_io_error(&e) {
                return map_net_error(NetError::Unauthorized, pub_line_hint);
            }
            if e.kind() == std::io::ErrorKind::TimedOut {
                CliError::new(EXIT_TIMEOUT, format!("connection timed out: {e}"))
            } else {
                CliError::new(EXIT_NET, format!("connection lost: {e}"))
            }
        }
        EngineError::Timeout => CliError::new(EXIT_TIMEOUT, "operation timed out"),
        EngineError::Peer { code, message } => CliError::new(map_abort_code(code), message),
        EngineError::Io { op, path, source } => {
            CliError::new(EXIT_IO, format!("{op} {path}: {source}"))
        }
        EngineError::PathError(m) => CliError::new(EXIT_PATH, m),
        EngineError::Canceled => CliError::new(EXIT_INTERRUPTED, "interrupted"),
    }
}

/// Compute exit code for a completed session from sender & receiver stats (§14).
pub fn exit_code_for_stats(
    sender: &SideStats,
    receiver: &SideStats,
    max_delete_exceeded: bool,
    vanished: u64,
) -> i32 {
    if max_delete_exceeded {
        return EXIT_MAX_DELETE;
    }
    if sender.errors > 0 || receiver.errors > 0 || sender.scan.io_errors > 0 {
        return EXIT_PARTIAL;
    }
    if vanished > 0 {
        return EXIT_VANISHED;
    }
    EXIT_OK
}
