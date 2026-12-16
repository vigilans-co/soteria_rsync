use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use srsync_net::Congestion;

use crate::exit::CliError;

pub fn config_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join("Library/Application Support/srsync");
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("srsync");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".config/srsync");
    }
    PathBuf::from(".srsync")
}

pub fn default_identity_path() -> PathBuf {
    config_dir().join("id.key")
}

pub fn default_known_hosts_path() -> PathBuf {
    config_dir().join("known_hosts")
}

pub fn default_client_config_path() -> PathBuf {
    config_dir().join("config.toml")
}

#[derive(Debug, Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub struct ClientConfigFile {
    #[serde(default)]
    pub defaults: ClientDefaults,
    #[serde(default)]
    pub host: HashMap<String, HostOverrides>,
}

#[derive(Debug, Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub struct ClientDefaults {
    pub identity: Option<PathBuf>,
    pub known_hosts: Option<PathBuf>,
    pub port: Option<u16>,
    pub jobs: Option<u16>,
    pub compress: Option<bool>,
    pub compress_level: Option<i8>,
    pub progress: Option<String>,
    pub stats: Option<bool>,
    pub congestion: Option<String>,
    pub stream_window: Option<String>,
    pub signature_cache: Option<PathBuf>,
    pub bwlimit: Option<String>,
    pub connect_timeout: Option<String>,
    pub io_timeout: Option<String>,
    pub retries: Option<u32>,
    pub require_pq_host: Option<bool>,
}

#[derive(Debug, Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub struct HostOverrides {
    pub identity: Option<PathBuf>,
    pub port: Option<u16>,
    pub jobs: Option<u16>,
    pub compress: Option<bool>,
    pub compress_level: Option<i8>,
    pub congestion: Option<String>,
    pub stream_window: Option<String>,
    pub signature_cache: Option<PathBuf>,
    pub bwlimit: Option<String>,
    pub connect_timeout: Option<String>,
    pub io_timeout: Option<String>,
    pub retries: Option<u32>,
}

impl ClientConfigFile {
    pub fn load(path: &Path, explicit: bool) -> Result<Self, CliError> {
        if !path.exists() {
            if explicit {
                return Err(CliError::usage(format!(
                    "config file not found: {}",
                    path.display()
                )));
            }
            return Ok(Self::default());
        }
        let text = fs::read_to_string(path)
            .map_err(|e| CliError::usage(format!("failed to read {}: {e}", path.display())))?;
        toml::from_str(&text)
            .map_err(|e| CliError::usage(format!("invalid client config {}: {e}", path.display())))
    }

    pub fn host_overrides(&self, host: &str) -> Option<&HostOverrides> {
        self.host.get(host).or_else(|| {
            let lower = host.to_ascii_lowercase();
            self.host
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(&lower))
                .map(|(_, v)| v)
        })
    }
}

/// Expand leading `~/` against `$HOME`.
pub fn expand_tilde(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    path.to_path_buf()
}

/// Parse byte size suffixes: `K`/`KiB`, `M`/`MiB`, `G`/`GiB`, `T`/`TiB`, or plain bytes.
pub fn parse_size(raw: &str) -> Result<u64, CliError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(CliError::usage("empty size value"));
    }
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let num: u64 = s[..split]
        .parse()
        .map_err(|_| CliError::usage(format!("invalid size: {raw:?}")))?;
    let unit = s[split..].trim().to_ascii_lowercase();
    let mult: u64 = match unit.as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        "t" | "tb" | "tib" => 1024 * 1024 * 1024 * 1024,
        _ => return Err(CliError::usage(format!("unknown size unit in {raw:?}"))),
    };
    num.checked_mul(mult)
        .ok_or_else(|| CliError::usage(format!("size overflows u64: {raw:?}")))
}

/// Parse duration strings: `500ms`, `30s`, `2m`, `1h`, or plain seconds.
pub fn parse_duration(raw: &str) -> Result<Duration, CliError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(CliError::usage("empty duration value"));
    }
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let num: u64 = s[..split]
        .parse()
        .map_err(|_| CliError::usage(format!("invalid duration: {raw:?}")))?;
    let unit = s[split..].trim().to_ascii_lowercase();
    match unit.as_str() {
        "" | "s" | "sec" | "secs" => Ok(Duration::from_secs(num)),
        "ms" => Ok(Duration::from_millis(num)),
        "m" | "min" | "mins" => Ok(Duration::from_secs(num.saturating_mul(60))),
        "h" | "hr" | "hrs" => Ok(Duration::from_secs(num.saturating_mul(3600))),
        _ => Err(CliError::usage(format!("unknown duration unit in {raw:?}"))),
    }
}

pub fn parse_congestion(raw: &str) -> Result<Congestion, CliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "cubic" => Ok(Congestion::Cubic),
        "bbr" => Ok(Congestion::Bbr),
        _ => Err(CliError::usage(format!(
            "invalid congestion algorithm {raw:?}: expected 'cubic' or 'bbr'"
        ))),
    }
}
