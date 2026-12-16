use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use srsync_fs::{RawStat, fstat};
use srsync_proto::{ChunkParams, ChunkSig};

const MAGIC: &[u8; 8] = b"SRSSIG01";
const MAX_CACHE_BYTES: u64 = 64 << 20;
const MAX_CACHED_CHUNKS: usize = 2_000_000;
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// Persistent, bounded cache for receiver-side delta signatures.
#[derive(Debug)]
pub struct SigCache {
    root: PathBuf,
}

impl SigCache {
    /// Opens or creates a cache directory.
    pub fn new(path: impl Into<PathBuf>) -> io::Result<Self> {
        let root = path.into();
        fs::create_dir_all(&root)?;
        let metadata = fs::symlink_metadata(&root)?;
        if !metadata.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "signature cache path is not a directory",
            ));
        }
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
        Ok(Self { root })
    }

    /// Loads signatures only when the file identity and chunk parameters still match.
    pub fn load(&self, file: &File, params: ChunkParams) -> io::Result<Option<Vec<ChunkSig>>> {
        let stat = fstat(file.as_fd())?;
        let path = self.cache_path(stat, params);
        let mut options = OpenOptions::new();
        options
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let mut cache = match options.open(path) {
            Ok(cache) => cache,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) if error.raw_os_error() == Some(libc::ELOOP) => return Ok(None),
            Err(error) => return Err(error),
        };
        let metadata = cache.metadata()?;
        if !metadata.is_file()
            || metadata.mode() & 0o077 != 0
            || metadata.len() < (MAGIC.len() + 4) as u64
            || metadata.len() > MAX_CACHE_BYTES
        {
            return Ok(None);
        }

        let mut magic = [0u8; 8];
        cache.read_exact(&mut magic)?;
        if &magic != MAGIC {
            return Ok(None);
        }
        let mut count_buf = [0u8; 4];
        cache.read_exact(&mut count_buf)?;
        let count = u32::from_le_bytes(count_buf) as usize;
        let Some(expected_len) = count.checked_mul(20).and_then(|n| n.checked_add(12)) else {
            return Ok(None);
        };
        if count > MAX_CACHED_CHUNKS || expected_len as u64 != metadata.len() {
            return Ok(None);
        }
        let mut signatures = Vec::with_capacity(count);
        let mut total_len = 0u64;
        for _ in 0..count {
            let mut record = [0u8; 20];
            cache.read_exact(&mut record)?;
            let len = u32::from_le_bytes(record[..4].try_into().map_err(invalid_data)?);
            if len == 0 || len > params.max {
                return Ok(None);
            }
            total_len = total_len.saturating_add(u64::from(len));
            if total_len > stat.size {
                return Ok(None);
            }
            let mut hash = [0u8; 16];
            hash.copy_from_slice(&record[4..]);
            signatures.push(ChunkSig { len, hash });
        }
        if total_len != stat.size {
            return Ok(None);
        }
        Ok(Some(signatures))
    }

    /// Atomically stores a signature list using mode 0600 and a no-follow temporary file.
    pub fn store(
        &self,
        file: &File,
        params: ChunkParams,
        signatures: &[ChunkSig],
    ) -> io::Result<()> {
        if signatures.len() > MAX_CACHED_CHUNKS
            || signatures.len().saturating_mul(20).saturating_add(12) as u64 > MAX_CACHE_BYTES
        {
            return Ok(());
        }
        let stat = fstat(file.as_fd())?;
        let path = self.cache_path(stat, params);
        let temp_name = format!(
            ".tmp-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        );
        let temp_path = self.root.join(temp_name);
        let mut options = OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let mut output = options.open(&temp_path)?;
        let result = (|| {
            output.write_all(MAGIC)?;
            output.write_all(&(signatures.len() as u32).to_le_bytes())?;
            for signature in signatures {
                output.write_all(&signature.len.to_le_bytes())?;
                output.write_all(&signature.hash)?;
            }
            output.sync_all()?;
            drop(output);
            fs::rename(&temp_path, &path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp_path);
        }
        result
    }

    fn cache_path(&self, stat: RawStat, params: ChunkParams) -> PathBuf {
        self.root.join(format!(
            "{}-{}-{}-{}-{}-{}-{}-{}",
            stat.dev,
            stat.ino,
            stat.size,
            stat.mtime.secs,
            stat.mtime.nanos,
            params.min,
            params.avg,
            params.max,
        ))
    }
}

fn invalid_data(_: std::array::TryFromSliceError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid signature cache record")
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::io::{Seek, SeekFrom, Write};
    use std::os::fd::AsFd;

    use srsync_delta::build_signature;
    use srsync_proto::ChunkParams;
    use tempfile::tempdir;

    use super::SigCache;

    #[test]
    fn cache_hits_only_for_matching_parameters_and_basis_identity()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        let basis_path = dir.path().join("basis");
        let mut basis = OpenOptions::new()
            .create_new(true)
            .write(true)
            .read(true)
            .open(&basis_path)?;
        basis.write_all(&vec![b'x'; 128 << 10])?;
        basis.seek(SeekFrom::Start(0))?;
        let params = ChunkParams::for_size(128 << 10);
        let (_, signatures) = build_signature(&basis, params)?;
        let cache = SigCache::new(dir.path().join("cache"))?;

        cache.store(&basis, params, &signatures)?;
        assert_eq!(cache.load(&basis, params)?, Some(signatures.clone()));
        assert_eq!(cache.load(&basis, ChunkParams::for_size(1 << 30))?, None);

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn cache_rejects_symlink_entries_and_corrupt_files() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        let basis_path = dir.path().join("basis");
        let mut basis = OpenOptions::new()
            .create_new(true)
            .write(true)
            .read(true)
            .open(&basis_path)?;
        basis.write_all(b"some bytes")?;
        basis.seek(SeekFrom::Start(0))?;
        let params = ChunkParams::for_size(10);
        let cache = SigCache::new(dir.path().join("cache"))?;
        let (_, signatures) = build_signature(&basis, params)?;
        cache.store(&basis, params, &signatures)?;
        let stat = srsync_fs::fstat(basis.as_fd())?;
        let cache_path = cache.cache_path(stat, params);
        std::fs::remove_file(&cache_path)?;
        std::os::unix::fs::symlink(&basis_path, &cache_path)?;
        assert_eq!(cache.load(&basis, params)?, None);
        std::fs::remove_file(&cache_path)?;
        std::fs::write(&cache_path, b"broken")?;
        assert_eq!(cache.load(&basis, params)?, None);
        Ok(())
    }
}
