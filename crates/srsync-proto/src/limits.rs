use std::io;
use std::time::Duration;

use crate::types::ChunkParams;

pub const MAX_FRAME: usize = 1 << 20;
pub const MAX_DATA: usize = 1 << 20;
pub const MAX_NAME: usize = 1024;
pub const MAX_DEPTH: usize = 1024;
pub const MAX_ENTRIES_PER_LISTING: usize = 4096;
pub const MAX_SYMLINK_TARGET: usize = 4096;
pub const MAX_XATTRS_BYTES: usize = 64 << 10;
pub const MAX_XATTR_NAMES: usize = 256;
pub const MAX_CHUNKS_PER_SIG_PART: usize = 8192;
pub const MAX_CHUNKS_PER_BASIS: usize = 16_777_216;
pub const MAX_BASES: u8 = 4;
pub const MAX_BATCH_FILES: usize = 1024;
pub const MIN_CHUNK_SIZE: u32 = 1 << 10;
pub const MAX_CHUNK_SIZE: u32 = 16 << 20;
pub const MAX_FILTER_RULES: usize = 4096;
pub const MAX_FILTER_PATTERN: usize = 4096;
pub const MAX_PULL_PATHS: usize = 1024;
pub const HELLO_DEADLINE: Duration = Duration::from_secs(120);

fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, what)
}

/// One path component as it may appear on the wire (§7.7).
pub fn validate_name(name: &[u8]) -> io::Result<()> {
    let ok = !name.is_empty()
        && name.len() <= MAX_NAME
        && name != b"."
        && name != b".."
        && !name.contains(&b'/')
        && !name.contains(&0);
    if ok {
        Ok(())
    } else {
        Err(invalid("invalid path component"))
    }
}

/// Strict split of a relative path received from the peer. Nothing is repaired here: an empty
/// component (leading, trailing or doubled '/'), "." or ".." is an error. Empty input = the root.
pub fn split_relative(path: &[u8]) -> io::Result<Vec<&[u8]>> {
    if path.is_empty() {
        return Ok(Vec::new());
    }
    let comps: Vec<&[u8]> = path.split(|&c| c == b'/').collect();
    if comps.len() > MAX_DEPTH {
        return Err(invalid("path too deep"));
    }
    for c in &comps {
        validate_name(c)?;
    }
    Ok(comps)
}

/// Validate a module name: `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` (§3.3.5, §12.2).
pub fn validate_module_name(b: &[u8]) -> Result<String, &'static str> {
    let ok = (1..=64).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'));
    if !ok {
        return Err("invalid module name");
    }
    String::from_utf8(b.to_vec()).map_err(|_| "invalid module name")
}

/// Validate chunk parameters (§7.7): 1 KiB <= min <= avg <= max <= 16 MiB.
pub fn validate_chunk_params(p: ChunkParams) -> io::Result<()> {
    if p.min >= MIN_CHUNK_SIZE && p.min <= p.avg && p.avg <= p.max && p.max <= MAX_CHUNK_SIZE {
        Ok(())
    } else {
        Err(invalid("invalid chunk parameters"))
    }
}
