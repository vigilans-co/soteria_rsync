use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::fs::{Gid, Mode, OFlags, RawMode, Uid, fchmod, fchown, open};

use crate::error::NetError;
use crate::identity::{Fingerprint, KeyAlgorithm, validate_key_name};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum MinIdentity {
    Any,
    #[default]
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
    pub expires: Option<String>,
}

impl KeyEntry {
    pub fn is_expired_at(&self, now: SystemTime) -> bool {
        let Some(expires) = &self.expires else {
            return false;
        };
        let Some(expiry_date) = parse_date(expires) else {
            return true;
        };
        let now_day = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() / 86_400;
        let (year, month, day) = civil_from_days(now_day as i64);
        date_number(year, month, day) > expiry_date
    }
}

fn parse_date(raw: &str) -> Option<i32> {
    let bytes = raw.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let year = raw[0..4].parse::<i32>().ok()?;
    let month = raw[5..7].parse::<u32>().ok()?;
    let day = raw[8..10].parse::<u32>().ok()?;
    if !(1..=12).contains(&month) {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let max_day = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    (1..=max_day)
        .contains(&day)
        .then_some(year * 10_000 + month as i32 * 100 + day as i32)
}

fn date_number(year: i32, month: u32, day: u32) -> i32 {
    year * 10_000 + month as i32 * 100 + day as i32
}

fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    (year as i32, month as u32, day as u32)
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
            let euid = rustix::process::geteuid().as_raw();
            if meta.uid() != 0 && meta.uid() != euid {
                return Err(NetError::InsecurePermissions {
                    path: path.to_path_buf(),
                    reason: "authorized_keys must be owned by root or the service user".into(),
                });
            }
            if mode & 0o022 != 0 {
                return Err(NetError::InsecurePermissions {
                    path: path.to_path_buf(),
                    reason: format!(
                        "authorized_keys has mode {mode:04o}; must not be writable by group or others (run: chmod go-w {})",
                        path.display()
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

    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<_> = self.by_name.keys().cloned().collect();
        names.sort();
        names
    }

    pub fn len(&self) -> usize {
        self.by_fp.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_fp.is_empty()
    }
}

pub fn parse_authorized_line(
    line: &str,
    path: &Path,
    line_no: usize,
) -> Result<KeyEntry, NetError> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if !(3..=4).contains(&fields.len()) {
        return Err(NetError::TrustParse {
            path: path.to_path_buf(),
            line: line_no,
            message: format!(
                "expected 3 or 4 fields (algorithm fingerprint name [expires=YYYY-MM-DD]), found {}",
                fields.len()
            ),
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
    let expires = fields
        .get(3)
        .map(|field| {
            field
                .strip_prefix("expires=")
                .filter(|date| parse_date(date).is_some())
                .ok_or_else(|| NetError::TrustParse {
                    path: path.to_path_buf(),
                    line: line_no,
                    message: "expected expiration in expires=YYYY-MM-DD format".into(),
                })
                .map(ToOwned::to_owned)
        })
        .transpose()?;
    Ok(KeyEntry {
        name: fields[2].to_string(),
        algorithm,
        fingerprint,
        expires,
    })
}

/// Validate and atomically append a public key line to `authorized_keys`.
pub fn authorize_key_in_file(path: &Path, line: &str) -> Result<KeyEntry, NetError> {
    authorize_key_in_file_with_expiry(path, line, None)
}

pub fn authorize_key_in_file_with_expiry(
    path: &Path,
    line: &str,
    expires: Option<&str>,
) -> Result<KeyEntry, NetError> {
    let raw = line.trim();
    let with_expiry = match expires {
        Some(expires) if raw.split_whitespace().count() == 3 => format!("{raw} expires={expires}"),
        Some(_) => {
            return Err(NetError::Key(
                "public key line already contains an expiration".into(),
            ));
        }
        None => raw.to_string(),
    };
    let entry = parse_authorized_line(&with_expiry, path, 1)?;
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
        "{} {} {}{}\n",
        entry.algorithm.pub_tag(),
        entry.fingerprint,
        entry.name,
        entry
            .expires
            .as_ref()
            .map(|d| format!(" expires={d}"))
            .unwrap_or_default()
    ));
    atomic_write(path, new_content.as_bytes())?;
    Ok(entry)
}

pub fn remove_key_in_file(path: &Path, name: &str) -> Result<bool, NetError> {
    if !path.exists() {
        return Ok(false);
    }
    let existing = fs::read_to_string(path)?;
    let parsed = AuthorizedKeys::parse(&existing, path)?;
    if !parsed.contains_name(name) {
        return Ok(false);
    }
    let mut kept = Vec::new();
    for line in existing.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && trimmed.split_whitespace().nth(2) == Some(name)
        {
            continue;
        }
        kept.push(line);
    }
    let mut out = kept.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    atomic_write(path, out.as_bytes())?;
    Ok(true)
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
                    message: format!(
                        "expected 3 fields (host:port algorithm fingerprint), found {}",
                        fields.len()
                    ),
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

    pub fn permission_warning(path: &Path) -> Option<String> {
        let meta = fs::metadata(path).ok()?;
        let mode = meta.mode() & 0o777;
        if mode & 0o022 == 0 {
            None
        } else {
            Some(format!(
                "known_hosts is writable by group or others (mode {mode:04o}); run chmod go-w {}",
                path.display()
            ))
        }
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
    let existing_meta = fs::metadata(path).ok();
    // Preserve existing permissions (stripping group/other write bits so the daemon
    // never rejects an authorized_keys file updated under a permissive umask such as
    // Ubuntu's default 0002), or default to 0644 for a new file.
    let target_mode: u32 = match &existing_meta {
        Some(m) => (m.mode() & 0o777) & !0o022,
        None => 0o644,
    };

    let tmp_name = format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("srsync"),
        std::process::id()
    );
    let tmp = path.with_file_name(tmp_name);

    let write_res: Result<(), NetError> = (|| {
        let fd = open(
            &tmp,
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600 as RawMode),
        )
        .map_err(|e| NetError::Io(e.into()))?;
        let mut f = File::from(fd);
        f.write_all(data)?;
        f.sync_all()?;
        fchmod(&f, Mode::from_raw_mode(target_mode as RawMode))
            .map_err(|e| NetError::Io(e.into()))?;
        if let Some(m) = &existing_meta {
            // Preserve owner/group (e.g. root:srsync on /etc/srsync/authorized_keys when run via sudo).
            let _ = fchown(
                &f,
                Some(Uid::from_raw(m.uid())),
                Some(Gid::from_raw(m.gid())),
            );
        }
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}
