use std::collections::HashSet;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use srsync_engine::SymlinkPolicy;
use srsync_net::{AuthorizedKeys, Congestion, Identity, MinIdentity};
use srsync_proto::validate_module_name;

use crate::config::{parse_congestion, parse_duration, parse_size};
use crate::exit::CliError;

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct DaemonConfigFile {
    pub server: ServerSection,
    #[serde(default)]
    pub limits: LimitsSection,
    #[serde(default)]
    pub module: Vec<ModuleSection>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ServerSection {
    #[serde(default = "default_listen")]
    pub listen: String,
    pub host_key: PathBuf,
    pub authorized_keys: PathBuf,
    #[serde(default = "default_min_identity")]
    pub min_identity: String,
    #[serde(default = "default_congestion")]
    pub congestion: String,
    #[serde(default = "default_stream_window")]
    pub stream_window: String,
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default = "default_log_format")]
    pub log_format: String,
    #[serde(default)]
    pub check_key_permissions: Option<bool>,
}

fn default_listen() -> String {
    "[::]:8730".into()
}
fn default_min_identity() -> String {
    "ml-dsa-65".into()
}
fn default_congestion() -> String {
    "cubic".into()
}
fn default_stream_window() -> String {
    "16M".into()
}
fn default_log_level() -> String {
    "info".into()
}
fn default_log_format() -> String {
    "text".into()
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct LimitsSection {
    #[serde(default = "default_max_sessions")]
    pub max_sessions: usize,
    #[serde(default = "default_max_sessions_per_key")]
    pub max_sessions_per_key: usize,
    #[serde(default = "default_max_streams_per_session")]
    pub max_streams_per_session: u16,
    #[serde(default = "default_idle_timeout")]
    pub idle_timeout: String,
    #[serde(default)]
    pub max_bw_total: Option<String>,
    #[serde(default)]
    pub max_bw_per_session: Option<String>,
    #[serde(default = "default_max_handshakes")]
    pub max_handshakes: usize,
    #[serde(default = "default_per_ip_rate")]
    pub per_ip_rate: usize,
    #[serde(default = "default_per_ip_burst")]
    pub per_ip_burst: usize,
}

fn default_max_sessions() -> usize {
    64
}
fn default_max_sessions_per_key() -> usize {
    8
}
fn default_max_streams_per_session() -> u16 {
    32
}
fn default_idle_timeout() -> String {
    "60s".into()
}
fn default_max_handshakes() -> usize {
    32
}
fn default_per_ip_rate() -> usize {
    10
}
fn default_per_ip_burst() -> usize {
    20
}

impl Default for LimitsSection {
    fn default() -> Self {
        Self {
            max_sessions: default_max_sessions(),
            max_sessions_per_key: default_max_sessions_per_key(),
            max_streams_per_session: default_max_streams_per_session(),
            idle_timeout: default_idle_timeout(),
            max_bw_total: None,
            max_bw_per_session: None,
            max_handshakes: default_max_handshakes(),
            per_ip_rate: default_per_ip_rate(),
            per_ip_burst: default_per_ip_burst(),
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ModuleSection {
    pub name: String,
    pub path: PathBuf,
    #[serde(default)]
    pub comment: String,
    #[serde(default = "default_read_only")]
    pub read_only: bool,
    #[serde(default = "default_allow_delete")]
    pub allow_delete: bool,
    #[serde(default)]
    pub allow_suid: bool,
    #[serde(default = "default_xattr_namespaces")]
    pub xattr_namespaces: Vec<String>,
    #[serde(default = "default_owner")]
    pub owner: String,
    #[serde(default)]
    pub force_uid: Option<u32>,
    #[serde(default)]
    pub force_gid: Option<u32>,
    #[serde(default)]
    pub symlinks: Option<String>,
    #[serde(default)]
    pub max_delete: Option<u64>,
    #[serde(default)]
    pub append_only: bool,
    #[serde(default)]
    pub max_file_size: Option<String>,
    #[serde(default)]
    pub max_partial_age: Option<String>,
    #[serde(default)]
    pub signature_cache: Option<PathBuf>,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub max_bw: Option<String>,
}

fn default_read_only() -> bool {
    true
}
fn default_allow_delete() -> bool {
    false
}
fn default_xattr_namespaces() -> Vec<String> {
    vec!["user".into()]
}
fn default_owner() -> String {
    "daemon".into()
}

/// Validated, ready-to-run daemon configuration (§13.2).
#[derive(Debug, Clone)]
pub struct ValidatedDaemonConfig {
    pub listen: SocketAddr,
    pub host_key_path: PathBuf,
    pub authorized_keys_path: PathBuf,
    pub min_identity: MinIdentity,
    pub congestion: Congestion,
    pub stream_window: u32,
    pub max_sessions: usize,
    pub max_sessions_per_key: usize,
    pub max_streams_per_session: u16,
    pub idle_timeout: Duration,
    pub max_bw_per_session: Option<u64>,
    pub max_handshakes: usize,
    pub per_ip_rate: usize,
    pub per_ip_burst: usize,
    pub modules: Vec<ValidatedModule>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ValidatedModule {
    pub name: String,
    pub path: PathBuf,
    pub comment: String,
    pub read_only: bool,
    pub allow_delete: bool,
    pub allow: HashSet<String>,
    pub max_bw: Option<u64>,
    pub receive_policy: srsync_engine::ReceivePolicy,
    pub max_delete: Option<u64>,
    pub signature_cache: Option<PathBuf>,
}

pub fn load_and_validate_daemon_config(
    path: &Path,
    listen_override: Option<&str>,
    port_override: Option<u16>,
) -> Result<(ValidatedDaemonConfig, Identity, AuthorizedKeys), CliError> {
    let config_meta = fs::metadata(path).map_err(|e| {
        CliError::config(format!(
            "cannot inspect daemon config {}: {e}",
            path.display()
        ))
    })?;
    let config_mode = config_meta.mode() & 0o777;
    let euid = rustix::process::geteuid().as_raw();
    if config_meta.uid() != 0 && config_meta.uid() != euid {
        return Err(CliError::config(format!(
            "daemon config {} must be owned by root or the service user",
            path.display()
        )));
    }
    if config_mode & 0o022 != 0 {
        return Err(CliError::config(format!(
            "daemon config {} is writable by group or others",
            path.display()
        )));
    }
    let text = fs::read_to_string(path).map_err(|e| {
        CliError::config(format!("cannot read daemon config {}: {e}", path.display()))
    })?;
    let raw: DaemonConfigFile = toml::from_str(&text)
        .map_err(|e| CliError::config(format!("invalid TOML in {}: {e}", path.display())))?;

    let listen_str = listen_override.unwrap_or(&raw.server.listen);
    let mut listen: SocketAddr = listen_str
        .parse()
        .map_err(|e| CliError::config(format!("invalid server.listen {listen_str:?}: {e}")))?;
    if let Some(p) = port_override {
        listen.set_port(p);
    }

    let min_identity = match raw.server.min_identity.trim().to_ascii_lowercase().as_str() {
        "any" => MinIdentity::Any,
        "ml-dsa-65" => MinIdentity::MlDsa65,
        other => {
            return Err(CliError::config(format!(
                "invalid server.min_identity {other:?}: expected 'any' or 'ml-dsa-65'"
            )));
        }
    };
    let congestion =
        parse_congestion(&raw.server.congestion).map_err(|e| CliError::config(e.message))?;
    let stream_window =
        parse_size(&raw.server.stream_window).map_err(|e| CliError::config(e.message))?;
    if !(8 << 20..=256 << 20).contains(&stream_window) {
        return Err(CliError::config(
            "server.stream_window must be between 8 MiB and 256 MiB",
        ));
    }

    if raw.limits.max_streams_per_session < 1 {
        return Err(CliError::config(
            "limits.max_streams_per_session must be >= 1",
        ));
    }
    let idle_timeout =
        parse_duration(&raw.limits.idle_timeout).map_err(|e| CliError::config(e.message))?;
    if idle_timeout < Duration::from_secs(5) {
        return Err(CliError::config("limits.idle_timeout must be >= 5s"));
    }
    let max_bw_per_session = match &raw.limits.max_bw_per_session {
        Some(s) => Some(parse_size(s).map_err(|e| CliError::config(e.message))?),
        None => None,
    };
    if raw.limits.max_bw_total.is_some() {
        return Err(CliError::config(
            "limits.max_bw_total is not implemented; remove it from the configuration",
        ));
    }
    if raw.limits.max_handshakes == 0 || raw.limits.per_ip_rate == 0 || raw.limits.per_ip_burst == 0
    {
        return Err(CliError::config(
            "limits.max_handshakes, per_ip_rate, and per_ip_burst must be >= 1",
        ));
    }

    let identity = Identity::load_file(&raw.server.host_key)
        .map_err(|e| CliError::config(format!("server.host_key: {e}")))?;
    let check_perms = raw.server.check_key_permissions.unwrap_or(true);
    let authorized_keys = AuthorizedKeys::load_file(&raw.server.authorized_keys, check_perms)
        .map_err(|e| CliError::config(format!("server.authorized_keys: {e}")))?;

    let mut seen_names = HashSet::new();
    let mut modules = Vec::with_capacity(raw.module.len());
    let mut warnings = Vec::new();

    for m in raw.module {
        if validate_module_name(m.name.as_bytes()).is_err() {
            return Err(CliError::config(format!(
                "invalid module name {:?}: must match [A-Za-z0-9][A-Za-z0-9._-]{{0,63}}",
                m.name
            )));
        }
        if !seen_names.insert(m.name.clone()) {
            return Err(CliError::config(format!(
                "duplicate module name {:?}",
                m.name
            )));
        }
        if !m.path.is_absolute() {
            return Err(CliError::config(format!(
                "module {:?}: path {} must be absolute",
                m.name,
                m.path.display()
            )));
        }
        let meta = fs::metadata(&m.path).map_err(|e| {
            CliError::config(format!(
                "module {:?}: cannot access path {}: {e}",
                m.name,
                m.path.display()
            ))
        })?;
        if !meta.is_dir() {
            return Err(CliError::config(format!(
                "module {:?}: path {} is not a directory",
                m.name,
                m.path.display()
            )));
        }
        if m.signature_cache
            .as_ref()
            .is_some_and(|path| !path.is_absolute())
        {
            return Err(CliError::config(format!(
                "module {:?}: signature_cache path must be absolute",
                m.name
            )));
        }
        if m.allow.is_empty() {
            return Err(CliError::config(format!(
                "module {:?}: allow list must not be empty",
                m.name
            )));
        }
        if m.allow.iter().any(|key_name| key_name == "*") {
            warnings.push(format!(
                "module {:?}: wildcard access includes keys: {}",
                m.name,
                authorized_keys.names().join(", ")
            ));
        }
        let mut allow = HashSet::new();
        for key_name in m.allow {
            if key_name != "*" && !authorized_keys.contains_name(&key_name) {
                warnings.push(format!(
                    "module {:?}: allow entry {:?} is not in authorized_keys",
                    m.name, key_name
                ));
            }
            allow.insert(key_name);
        }
        let max_bw = match m.max_bw {
            Some(s) => Some(parse_size(&s).map_err(|e| CliError::config(e.message))?),
            None => None,
        };
        let owner = m.owner.trim().to_ascii_lowercase();
        if owner != "daemon" && owner != "keep" {
            return Err(CliError::config(format!(
                "module {:?}: owner must be 'daemon' or 'keep'",
                m.name
            )));
        }
        let (default_uid, default_gid) = if owner == "daemon" {
            (
                Some(rustix::process::geteuid().as_raw()),
                Some(rustix::process::getegid().as_raw()),
            )
        } else {
            (None, None)
        };
        let symlinks =
            match m
                .symlinks
                .as_deref()
                .unwrap_or(if m.read_only { "keep" } else { "safe" })
            {
                "keep" => SymlinkPolicy::Keep,
                "safe" => SymlinkPolicy::Safe,
                "refuse" => SymlinkPolicy::Refuse,
                value => {
                    return Err(CliError::config(format!(
                        "module {:?}: symlinks must be 'keep', 'safe', or 'refuse', got {value:?}",
                        m.name
                    )));
                }
            };
        let max_file_size = m
            .max_file_size
            .as_deref()
            .map(parse_size)
            .transpose()
            .map_err(|e| CliError::config(e.message))?;
        let max_partial_age = m
            .max_partial_age
            .as_deref()
            .map(parse_duration)
            .transpose()
            .map_err(|e| CliError::config(e.message))?;
        let receive_policy = srsync_engine::ReceivePolicy {
            allow_suid: m.allow_suid,
            xattr_namespaces: Some(m.xattr_namespaces.clone()),
            force_uid: m.force_uid.or(default_uid),
            force_gid: m.force_gid.or(default_gid),
            symlinks,
            append_only: m.append_only,
            max_file_size,
            max_partial_age,
        };
        modules.push(ValidatedModule {
            name: m.name,
            path: m.path,
            comment: m.comment,
            read_only: m.read_only,
            allow_delete: m.allow_delete,
            allow,
            max_bw,
            receive_policy,
            max_delete: m.max_delete,
            signature_cache: m.signature_cache,
        });
    }

    Ok((
        ValidatedDaemonConfig {
            listen,
            host_key_path: raw.server.host_key,
            authorized_keys_path: raw.server.authorized_keys,
            min_identity,
            congestion,
            stream_window: stream_window as u32,
            max_sessions: raw.limits.max_sessions,
            max_sessions_per_key: raw.limits.max_sessions_per_key,
            max_streams_per_session: raw.limits.max_streams_per_session,
            idle_timeout,
            max_bw_per_session,
            max_handshakes: raw.limits.max_handshakes,
            per_ip_rate: raw.limits.per_ip_rate,
            per_ip_burst: raw.limits.per_ip_burst,
            modules,
            warnings,
        },
        identity,
        authorized_keys,
    ))
}
