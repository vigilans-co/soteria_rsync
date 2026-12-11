use std::collections::HashSet;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use srsync_net::{AuthorizedKeys, Congestion, Identity, MinIdentity};
use srsync_proto::validate_module_name;

use crate::config::{parse_congestion, parse_duration, parse_size};
use crate::exit::CliError;

#[derive(Debug, Deserialize, Clone)]
pub struct DaemonConfigFile {
    pub server: ServerSection,
    #[serde(default)]
    pub limits: LimitsSection,
    #[serde(default)]
    pub module: Vec<ModuleSection>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ServerSection {
    #[serde(default = "default_listen")]
    pub listen: String,
    pub host_key: PathBuf,
    pub authorized_keys: PathBuf,
    #[serde(default = "default_min_identity")]
    pub min_identity: String,
    #[serde(default = "default_congestion")]
    pub congestion: String,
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
    "any".into()
}
fn default_congestion() -> String {
    "cubic".into()
}
fn default_log_level() -> String {
    "info".into()
}
fn default_log_format() -> String {
    "text".into()
}

#[derive(Debug, Deserialize, Clone)]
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

impl Default for LimitsSection {
    fn default() -> Self {
        Self {
            max_sessions: default_max_sessions(),
            max_sessions_per_key: default_max_sessions_per_key(),
            max_streams_per_session: default_max_streams_per_session(),
            idle_timeout: default_idle_timeout(),
            max_bw_total: None,
            max_bw_per_session: None,
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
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
    pub allow: Vec<String>,
    #[serde(default)]
    pub max_bw: Option<String>,
}

fn default_read_only() -> bool {
    true
}
fn default_allow_delete() -> bool {
    true
}

/// Validated, ready-to-run daemon configuration (§13.2).
#[derive(Debug, Clone)]
pub struct ValidatedDaemonConfig {
    pub listen: SocketAddr,
    pub host_key_path: PathBuf,
    pub authorized_keys_path: PathBuf,
    pub min_identity: MinIdentity,
    pub congestion: Congestion,
    pub max_sessions: usize,
    pub max_sessions_per_key: usize,
    pub max_streams_per_session: u16,
    pub idle_timeout: Duration,
    pub max_bw_per_session: Option<u64>,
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
}

pub fn load_and_validate_daemon_config(
    path: &Path,
    listen_override: Option<&str>,
    port_override: Option<u16>,
) -> Result<(ValidatedDaemonConfig, Identity, AuthorizedKeys), CliError> {
    let text = fs::read_to_string(path).map_err(|e| {
        CliError::config(format!("cannot read daemon config {}: {e}", path.display()))
    })?;
    let raw: DaemonConfigFile = toml::from_str(&text).map_err(|e| {
        CliError::config(format!("invalid TOML in {}: {e}", path.display()))
    })?;

    let listen_str = listen_override.unwrap_or(&raw.server.listen);
    let mut listen: SocketAddr = listen_str.parse().map_err(|e| {
        CliError::config(format!("invalid server.listen {listen_str:?}: {e}"))
    })?;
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
    let congestion = parse_congestion(&raw.server.congestion)
        .map_err(|e| CliError::config(e.message))?;

    if raw.limits.max_streams_per_session < 1 {
        return Err(CliError::config(
            "limits.max_streams_per_session must be >= 1",
        ));
    }
    let idle_timeout = parse_duration(&raw.limits.idle_timeout)
        .map_err(|e| CliError::config(e.message))?;
    if idle_timeout < Duration::from_secs(5) {
        return Err(CliError::config("limits.idle_timeout must be >= 5s"));
    }
    let max_bw_per_session = match &raw.limits.max_bw_per_session {
        Some(s) => Some(parse_size(s).map_err(|e| CliError::config(e.message))?),
        None => None,
    };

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
        if m.allow.is_empty() {
            return Err(CliError::config(format!(
                "module {:?}: allow list must not be empty",
                m.name
            )));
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
        modules.push(ValidatedModule {
            name: m.name,
            path: m.path,
            comment: m.comment,
            read_only: m.read_only,
            allow_delete: m.allow_delete,
            allow,
            max_bw,
        });
    }

    Ok((
        ValidatedDaemonConfig {
            listen,
            host_key_path: raw.server.host_key,
            authorized_keys_path: raw.server.authorized_keys,
            min_identity,
            congestion,
            max_sessions: raw.limits.max_sessions,
            max_sessions_per_key: raw.limits.max_sessions_per_key,
            max_streams_per_session: raw.limits.max_streams_per_session,
            idle_timeout,
            max_bw_per_session,
            modules,
            warnings,
        },
        identity,
        authorized_keys,
    ))
}
