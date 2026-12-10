use std::sync::atomic::{AtomicU64, Ordering};

use unicode_normalization::UnicodeNormalization;

use crate::platform::FsCaps;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

pub const TMP_SUFFIX: &[u8] = b".srsync-tmp";
pub const PARTIAL_SUFFIX: &[u8] = b".srsync-partial";

/// Canonical comparison key for a file name on a given destination filesystem (§9.3).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MatchKey(pub Vec<u8>);

pub fn match_key(name: &[u8], caps: FsCaps) -> MatchKey {
    if caps.case_sensitive && caps.normalization_sensitive {
        return MatchKey(name.to_vec());
    }
    match std::str::from_utf8(name) {
        Ok(s) => {
            let nfc: String = s.nfc().collect();
            if !caps.case_sensitive {
                MatchKey(nfc.to_lowercase().into_bytes())
            } else {
                MatchKey(nfc.into_bytes())
            }
        }
        Err(_) => MatchKey(name.to_vec()),
    }
}

pub fn is_temp_name(name: &[u8]) -> bool {
    name.starts_with(b".") && name.ends_with(TMP_SUFFIX) && name.len() > TMP_SUFFIX.len() + 1
}

pub fn is_partial_name(name: &[u8]) -> bool {
    name.starts_with(b".")
        && name.ends_with(PARTIAL_SUFFIX)
        && name.len() > PARTIAL_SUFFIX.len() + 1
}

pub fn is_reserved_name(name: &[u8]) -> bool {
    is_temp_name(name) || is_partial_name(name)
}

/// Build `.<name>.<8 hex chars>.srsync-tmp`, truncating the prefix if needed to stay within 255 bytes.
pub fn temp_name_for(name: &[u8]) -> Vec<u8> {
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id() as u64;
    let rand = (seq.wrapping_mul(0x9e3779b97f4a7c15) ^ pid) & 0xffff_ffff;
    let suffix = format!(".{rand:08x}.srsync-tmp");
    let max_prefix = 250usize.saturating_sub(1 + suffix.len());
    let prefix = if name.len() > max_prefix {
        &name[..max_prefix]
    } else {
        name
    };
    let mut out = Vec::with_capacity(1 + prefix.len() + suffix.len());
    out.push(b'.');
    out.extend_from_slice(prefix);
    out.extend_from_slice(suffix.as_bytes());
    out
}

/// Build `.<name>.srsync-partial`.
pub fn partial_name_for(name: &[u8]) -> Vec<u8> {
    let max_prefix = 250usize.saturating_sub(1 + PARTIAL_SUFFIX.len());
    let prefix = if name.len() > max_prefix {
        &name[..max_prefix]
    } else {
        name
    };
    let mut out = Vec::with_capacity(1 + prefix.len() + PARTIAL_SUFFIX.len());
    out.push(b'.');
    out.extend_from_slice(prefix);
    out.extend_from_slice(PARTIAL_SUFFIX);
    out
}

/// Escape control characters so a hostile filename cannot move the terminal cursor (§11.2, §11.3).
pub fn escape_display(bytes: &[u8]) -> String {
    let lossy = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(lossy.len());
    for ch in lossy.chars() {
        if ch.is_control() {
            for esc in ch.escape_default() {
                out.push(esc);
            }
        } else {
            out.push(ch);
        }
    }
    out
}
