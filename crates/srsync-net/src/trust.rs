use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::error::NetError;
use crate::identity::{Fingerprint, KeyAlgorithm, validate_key_name};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum MinIdentity {
    #[default]
    Any,
    MlDsa65,
}

impl MinIdentity {
    pub fn allows(self, alg: KeyAlgorithm) -> bool {
        match self {
            Self::Any => true,
            Self::MlDsa65 => alg == KeyAlgorithm::MlDsa65,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEntry {
    pub name: String,
    pub algorithm: KeyAlgorithm,
    pub fingerprint: Fingerprint,
}

#[derive(Clone, Debug, Default)]
pub struct AuthorizedKeys {
    by_fp: HashMap<Fingerprint, KeyEntry>,
    by_name: HashMap<String, Fingerprint>,
}

impl AuthorizedKeys {
    pub fn parse(content: &str, path: &Path) -> Result<Self, NetError> {
        let mut by_fp = HashMap::new();
        let mut by_name = HashMap::new();
        for (idx, raw) in content.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let entry = parse_authorized_line(trimmed, path, line_no)?;
            if by_name.contains_key(&entry.name) {
                return Err(NetError::TrustParse {
                    path: path.to_path_buf(),
                    line: line_no,
                    message: format!("duplicate key name {:?}", entry.name),
                });
            }
            if by_fp.contains_key(&entry.fingerprint) {
                return Err(NetError::TrustParse {
                    path: path.to_path_buf(),
                    line: line_no,
                    message: format!("duplicate fingerprint {}", entry.fingerprint),
                });
            }
            by_name.insert(entry.name.clone(), entry.fingerprint);
            by_fp.insert(entry.fingerprint, entry);
        }
        Ok(Self { by_fp, by_name })
    }

    pub fn load_file(path: &Path, check_permissions: bool) -> Result<Self, NetError> {
        if check_permissions {
            let meta = fs::metadata(path)?;
            let mode = meta.mode() & 0o777;
            if mode & 0o022 != 0 {
                return Err(NetError::InsecurePermissions {
                    path: path.to_path_buf(),
                    reason: format!(
                        "authorized_keys has mode {mode:04o}; must not be writable by group or others"
                    ),
                });
            }
        }
        let content = fs::read_to_string(path)?;
        Self::parse(&content, path)
    }

    pub fn lookup(&self, fp: &Fingerprint) -> Option<&KeyEntry> {
        self.by_fp.get(fp)
    }

    pub fn contains_name(&self, name: &str) -> bool {
        self.by_name.contains_key(name)
    }

    pub fn len(&self) -> usize {
        self.by_fp.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_fp.is_empty()
    }
}

pub fn parse_authorized_line(line: &str, path: &Path, line_no: usize) -> Result<KeyEntry, NetError> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() != 3 {
        return Err(NetError::TrustParse {
            path: path.to_path_buf(),
            line: line_no,
            message: format!("expected 3 fields (algorithm fingerprint name), found {}", fields.len()),
        });
    }
    let algorithm = KeyAlgorithm::from_pub_tag(fields[0]).ok_or_else(|| NetError::TrustParse {
        path: path.to_path_buf(),
        line: line_no,
        message: format!("unknown key algorithm {:?}", fields[0]),
    })?;
    let fingerprint = Fingerprint::parse(fields[1]).map_err(|e| NetError::TrustParse {
        path: path.to_path_buf(),
        line: line_no,
        message: e.to_string(),
    })?;
    validate_key_name(fields[2]).map_err(|e| NetError::TrustParse {
        path: path.to_path_buf(),
        line: line_no,
        message: e.to_string(),
    })?;
    Ok(KeyEntry {
        name: fields[2].to_string(),
        algorithm,
        fingerprint,
    })
}

/// Validate and atomically append a public key line to `authorized_keys`.
pub fn authorize_key_in_file(path: &Path, line: &str) -> Result<KeyEntry, NetError> {
    let entry = parse_authorized_line(line.trim(), path, 1)?;
    let existing = if path.exists() {
        fs::read_to_string(path)?
    } else {
        String::new()
    };
    let parsed = AuthorizedKeys::parse(&existing, path)?;
    if parsed.by_name.contains_key(&entry.name) {
        return Err(NetError::Key(format!(
            "key name {:?} already exists in {}",
            entry.name,
            path.display()
        )));
    }
    if parsed.by_fp.contains_key(&entry.fingerprint) {
        return Err(NetError::Key(format!(
            "fingerprint {} already exists in {}",
            entry.fingerprint,
            path.display()
        )));
    }
    let mut new_content = existing;
    if !new_content.is_empty() && !new_content.ends_with('\n') {
        new_content.push('\n');
    }
    new_content.push_str(&format!(
        "{} {} {}\n",
        entry.algorithm.pub_tag(),
        entry.fingerprint,
        entry.name
    ));
    atomic_write(path, new_content.as_bytes())?;
    Ok(entry)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownHostEntry {
    pub host_port: String,
    pub algorithm: KeyAlgorithm,
    pub fingerprint: Fingerprint,
}

#[derive(Clone, Debug, Default)]
pub struct KnownHosts {
    entries: HashMap<String, Vec<(KeyAlgorithm, Fingerprint)>>,
}

impl KnownHosts {
    pub fn parse(content: &str, path: &Path) -> Result<Self, NetError> {
        let mut entries: HashMap<String, Vec<(KeyAlgorithm, Fingerprint)>> = HashMap::new();
        for (idx, raw) in content.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = trimmed.split_whitespace().collect();
            if fields.len() != 3 {
                return Err(NetError::TrustParse {
                    path: path.to_path_buf(),
                    line: line_no,
                    message: format!("expected 3 fields (host:port algorithm fingerprint), found {}", fields.len()),
                });
            }
            let host_port = fields[0].to_ascii_lowercase();
            let algorithm =
                KeyAlgorithm::from_pub_tag(fields[1]).ok_or_else(|| NetError::TrustParse {
                    path: path.to_path_buf(),
                    line: line_no,
                    message: format!("unknown key algorithm {:?}", fields[1]),
                })?;
            let fingerprint = Fingerprint::parse(fields[2]).map_err(|e| NetError::TrustParse {
                path: path.to_path_buf(),
                line: line_no,
                message: e.to_string(),
            })?;
            entries
                .entry(host_port)
                .or_default()
                .push((algorithm, fingerprint));
        }
        Ok(Self { entries })
    }

    pub fn load_file(path: &Path) -> Result<Self, NetError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let content = fs::read_to_string(path)?;
        Self::parse(&content, path)
    }

    pub fn lookup(&self, host_port: &str) -> Option<&[(KeyAlgorithm, Fingerprint)]> {
        self.entries
            .get(&host_port.to_ascii_lowercase())
            .map(Vec::as_slice)
    }

    pub fn trust_in_file(
        path: &Path,
        host_port: &str,
        algorithm: KeyAlgorithm,
        fp: Fingerprint,
    ) -> Result<(), NetError> {
        let key = host_port.to_ascii_lowercase();
        let existing = if path.exists() {
            fs::read_to_string(path)?
        } else {
            String::new()
        };
        let parsed = Self::parse(&existing, path)?;
        if let Some(list) = parsed.lookup(&key)
            && list.iter().any(|&(a, f)| a == algorithm && f == fp)
        {
            return Ok(());
        }
        let mut new_content = existing;
        if !new_content.is_empty() && !new_content.ends_with('\n') {
            new_content.push('\n');
        }
        new_content.push_str(&format!("{key} {} {fp}\n", algorithm.pub_tag()));
        atomic_write(path, new_content.as_bytes())
    }

    pub fn forget_in_file(path: &Path, host_port: &str) -> Result<usize, NetError> {
        if !path.exists() {
            return Ok(0);
        }
        let target = host_port.to_ascii_lowercase();
        let existing = fs::read_to_string(path)?;
        let _ = Self::parse(&existing, path)?;
        let mut kept = Vec::new();
        let mut removed = 0usize;
        for line in existing.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty()
                && !trimmed.starts_with('#')
                && trimmed
                    .split_whitespace()
                    .next()
                    .map(|h| h.eq_ignore_ascii_case(&target))
                    .unwrap_or(false)
            {
                removed += 1;
                continue;
            }
            kept.push(line);
        }
        let mut out = kept.join("\n");
        if !out.is_empty() {
            out.push('\n');
        }
        atomic_write(path, out.as_bytes())?;
        Ok(removed)
    }

    pub fn hosts(&self) -> HashSet<String> {
        self.entries.keys().cloned().collect()
    }
}

pub fn format_host_port(host: &str, port: u16) -> String {
    let lower = host.to_ascii_lowercase();
    if lower.contains(':') && !lower.starts_with('[') {
        format!("[{lower}]:{port}")
    } else {
        format!("{lower}:{port}")
    }
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<(), NetError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("srsync"),
        std::process::id()
    );
    let tmp = path.with_file_name(tmp_name);
    fs::write(&tmp, data)?;
    fs::rename(&tmp, path)?;
    Ok(())
}
