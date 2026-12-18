#[cfg(target_os = "macos")]
use std::ffi::CString;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::sync::{Arc, Mutex, OnceLock};

use rayon::prelude::*;
use rustix::fs::AtFlags;
#[cfg(target_os = "linux")]
use rustix::fs::{Mode, OFlags, RawMode};
use srsync_proto::{EntryKind, Timestamp};

use crate::error::FsError;
use crate::safe_root::{fstat, futimens, lstat_at, open_file_temp, stat_to_raw, unlink_at};

static READ_DIR_POOL: OnceLock<Mutex<Option<rayon::ThreadPool>>> = OnceLock::new();

#[derive(Debug, Clone)]
pub struct RawEntry {
    pub name: Vec<u8>,
    pub kind: EntryKind,
    pub size: u64,
    pub mtime: Timestamp,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsCaps {
    pub case_sensitive: bool,
    pub normalization_sensitive: bool,
    pub reflink: bool,
    pub mtime_granularity_ns: u32,
    pub xattrs: bool,
}

impl Default for FsCaps {
    fn default() -> Self {
        Self {
            case_sensitive: true,
            normalization_sensitive: true,
            reflink: false,
            mtime_granularity_ns: 1,
            xattrs: false,
        }
    }
}

pub trait PlatformFs: Send + Sync + 'static {
    /// One pass over a directory: names plus `lstat` data, "." and ".." removed, unsorted.
    fn read_dir(&self, dir: BorrowedFd<'_>, out: &mut Vec<RawEntry>) -> io::Result<()>;
    /// Reads a directory and parallelizes per-entry metadata lookup when supported.
    fn read_dir_parallel(
        &self,
        dir: BorrowedFd<'_>,
        out: &mut Vec<RawEntry>,
        _threads: usize,
    ) -> io::Result<()> {
        self.read_dir(dir, out)
    }
    /// Empirical probe of the filesystem holding `dir` (creates and removes probe files).
    fn probe(&self, dir: BorrowedFd<'_>) -> io::Result<FsCaps>;
    /// Copy `len` bytes between files, in the kernel where possible. Returns bytes copied.
    fn copy_range(
        &self,
        src: BorrowedFd<'_>,
        src_off: u64,
        dst: BorrowedFd<'_>,
        dst_off: u64,
        len: u64,
    ) -> io::Result<u64>;
    /// Copy-on-write clone of a whole file to a new name. `Ok(false)` = not supported here.
    fn reflink(
        &self,
        src: BorrowedFd<'_>,
        dst_dir: BorrowedFd<'_>,
        dst_name: &[u8],
    ) -> io::Result<bool>;
    fn preallocate(&self, file: BorrowedFd<'_>, len: u64) -> io::Result<()>;
    fn advise_sequential(&self, file: BorrowedFd<'_>);
    /// Durable flush. Linux: fsync. macOS: fcntl(F_FULLFSYNC).
    fn sync(&self, fd: BorrowedFd<'_>) -> io::Result<()>;
    fn list_xattrs(&self, file: BorrowedFd<'_>) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>>;
    fn set_xattrs(&self, file: BorrowedFd<'_>, xattrs: &[(Vec<u8>, Vec<u8>)]) -> io::Result<()>;
}

pub fn platform() -> Arc<dyn PlatformFs> {
    #[cfg(target_os = "linux")]
    {
        Arc::new(LinuxFs)
    }
    #[cfg(target_os = "macos")]
    {
        Arc::new(MacFs)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Arc::new(PortableFs)
    }
}

fn read_dir_common(dir: BorrowedFd<'_>, out: &mut Vec<RawEntry>) -> io::Result<()> {
    out.clear();
    let cloned = dir.try_clone_to_owned()?;
    let reader = rustix::fs::Dir::read_from(cloned)?;
    for ent in reader {
        let ent = ent?;
        let name = ent.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => {
                let raw = stat_to_raw(&st);
                out.push(RawEntry {
                    name: name.to_vec(),
                    kind: raw.kind,
                    size: raw.size,
                    mtime: raw.mtime,
                    mode: raw.mode,
                    uid: raw.uid,
                    gid: raw.gid,
                    dev: raw.dev,
                    ino: raw.ino,
                    nlink: raw.nlink,
                });
            }
            Err(rustix::io::Errno::NOENT) => {
                // Vanished between readdir and lstat
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn read_dir_parallel_common(
    dir: BorrowedFd<'_>,
    out: &mut Vec<RawEntry>,
    threads: usize,
) -> io::Result<()> {
    if threads < 2 {
        return read_dir_common(dir, out);
    }
    out.clear();
    let cloned = dir.try_clone_to_owned()?;
    let reader = rustix::fs::Dir::read_from(cloned)?;
    let mut names = Vec::new();
    for entry in reader {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            names.push(name.to_vec());
        }
    }
    if names.len() < 2 {
        for name in names {
            match rustix::fs::statat(dir, &name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => {
                    let raw = stat_to_raw(&stat);
                    out.push(RawEntry {
                        name,
                        kind: raw.kind,
                        size: raw.size,
                        mtime: raw.mtime,
                        mode: raw.mode,
                        uid: raw.uid,
                        gid: raw.gid,
                        dev: raw.dev,
                        ino: raw.ino,
                        nlink: raw.nlink,
                    });
                }
                Err(rustix::io::Errno::NOENT) => {}
                Err(error) => return Err(error.into()),
            }
        }
        return Ok(());
    }
    let worker_count = threads.min(names.len());
    let chunk_size = names.len().div_ceil(worker_count);
    let worker_dirs = (0..worker_count)
        .map(|_| dir.try_clone_to_owned())
        .collect::<io::Result<Vec<_>>>()?;
    let pool_lock = READ_DIR_POOL.get_or_init(|| Mutex::new(None));
    let mut pool_guard = pool_lock.lock().map_err(|_| FsError::PoolPoisoned)?;
    if pool_guard.is_none() {
        let pool_threads = std::thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(1)
            .min(16);
        *pool_guard = Some(
            rayon::ThreadPoolBuilder::new()
                .num_threads(pool_threads)
                .build()
                .map_err(|error| FsError::PoolUnavailable(error.to_string()))?,
        );
    }
    let pool = pool_guard
        .as_ref()
        .ok_or_else(|| FsError::PoolUnavailable("not initialized".into()))?;
    let chunks = pool.install(|| {
        names
            .par_chunks(chunk_size)
            .enumerate()
            .map(|(index, chunk)| -> io::Result<Vec<RawEntry>> {
                let worker_dir = &worker_dirs[index];
                let mut entries = Vec::with_capacity(chunk.len());
                for name in chunk {
                    match rustix::fs::statat(worker_dir.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW) {
                        Ok(stat) => {
                            let raw = stat_to_raw(&stat);
                            entries.push(RawEntry {
                                name: name.clone(),
                                kind: raw.kind,
                                size: raw.size,
                                mtime: raw.mtime,
                                mode: raw.mode,
                                uid: raw.uid,
                                gid: raw.gid,
                                dev: raw.dev,
                                ino: raw.ino,
                                nlink: raw.nlink,
                            });
                        }
                        Err(rustix::io::Errno::NOENT) => {}
                        Err(error) => return Err(error.into()),
                    }
                }
                Ok(entries)
            })
            .collect::<Vec<_>>()
    });
    for entries in chunks {
        out.extend(entries?);
    }
    Ok(())
}

fn copy_range_pread_pwrite(
    src: BorrowedFd<'_>,
    mut src_off: u64,
    dst: BorrowedFd<'_>,
    mut dst_off: u64,
    len: u64,
) -> io::Result<u64> {
    let mut remaining = len;
    let mut copied = 0u64;
    let mut buf = vec![0u8; (len.min(1 << 20) as usize).max(1)];
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let n = rustix::io::pread(src, &mut buf[..want], src_off)?;
        if n == 0 {
            break;
        }
        let mut written = 0usize;
        while written < n {
            let w = rustix::io::pwrite(dst, &buf[written..n], dst_off + written as u64)?;
            if w == 0 {
                return Err(FsError::WriteZero.into());
            }
            written += w;
        }
        src_off += n as u64;
        dst_off += n as u64;
        copied += n as u64;
        remaining -= n as u64;
    }
    Ok(copied)
}

fn probe_common(fs: &dyn PlatformFs, dir: BorrowedFd<'_>) -> io::Result<FsCaps> {
    let pid = std::process::id();
    let probe_lower = format!(".srsync-probe-{pid}-a.srsync-tmp").into_bytes();
    let probe_upper = format!(".srsync-probe-{pid}-A.srsync-tmp").into_bytes();
    // NFC "é" (U+00E9) vs NFD "e\u{0301}"
    let probe_nfc = format!(".srsync-probe-{pid}-\u{00e9}.srsync-tmp").into_bytes();
    let probe_nfd = format!(".srsync-probe-{pid}-e\u{0301}.srsync-tmp").into_bytes();

    let Ok(f) = open_file_temp(dir, &probe_lower) else {
        // Read-only or non-writable dir: return conservative defaults.
        return Ok(FsCaps::default());
    };

    // Case sensitivity check
    let case_sensitive = lstat_at(dir, &probe_upper).is_err();

    // mtime granularity check: set a timestamp with sub-microsecond and non-zero nanoseconds
    let test_ts = Timestamp {
        secs: 1_700_000_001,
        nanos: 123_456_789,
    };
    let mtime_granularity_ns = if futimens(f.as_fd(), test_ts).is_ok() {
        if let Ok(st) = fstat(f.as_fd()) {
            if st.mtime.nanos == 123_456_789 {
                1
            } else if st.mtime.nanos % 1000 == 0 && st.mtime.nanos != 0 {
                1_000
            } else if st.mtime.secs == test_ts.secs && st.mtime.nanos == 0 {
                1_000_000_000
            } else {
                2_000_000_000
            }
        } else {
            1
        }
    } else {
        1
    };

    // xattr check
    let xattrs = fs
        .set_xattrs(f.as_fd(), &[(b"user.srsync_probe".to_vec(), b"1".to_vec())])
        .is_ok();

    // Reflink check
    let probe_clone = format!(".srsync-probe-{pid}-clone.srsync-tmp").into_bytes();
    let reflink = fs.reflink(f.as_fd(), dir, &probe_clone).unwrap_or(false);
    let _ = unlink_at(dir, &probe_clone, false);

    drop(f);
    let _ = unlink_at(dir, &probe_lower, false);

    // Normalization sensitivity check
    let normalization_sensitive = if let Ok(fnfc) = open_file_temp(dir, &probe_nfc) {
        let sens = lstat_at(dir, &probe_nfd).is_err();
        drop(fnfc);
        let _ = unlink_at(dir, &probe_nfc, false);
        sens
    } else {
        true
    };

    Ok(FsCaps {
        case_sensitive,
        normalization_sensitive,
        reflink,
        mtime_granularity_ns,
        xattrs,
    })
}

#[cfg(target_os = "linux")]
pub struct LinuxFs;

#[cfg(target_os = "linux")]
impl PlatformFs for LinuxFs {
    fn read_dir(&self, dir: BorrowedFd<'_>, out: &mut Vec<RawEntry>) -> io::Result<()> {
        read_dir_common(dir, out)
    }

    fn read_dir_parallel(
        &self,
        dir: BorrowedFd<'_>,
        out: &mut Vec<RawEntry>,
        threads: usize,
    ) -> io::Result<()> {
        read_dir_parallel_common(dir, out, threads)
    }

    fn probe(&self, dir: BorrowedFd<'_>) -> io::Result<FsCaps> {
        probe_common(self, dir)
    }

    fn copy_range(
        &self,
        src: BorrowedFd<'_>,
        mut src_off: u64,
        dst: BorrowedFd<'_>,
        mut dst_off: u64,
        len: u64,
    ) -> io::Result<u64> {
        let mut remaining = len;
        let mut copied = 0u64;
        while remaining > 0 {
            let chunk = remaining.min(usize::MAX as u64) as usize;
            match rustix::fs::copy_file_range(
                src,
                Some(&mut src_off),
                dst,
                Some(&mut dst_off),
                chunk,
            ) {
                Ok(0) => break,
                Ok(n) => {
                    copied += n as u64;
                    remaining -= n as u64;
                }
                Err(
                    rustix::io::Errno::XDEV
                    | rustix::io::Errno::NOSYS
                    | rustix::io::Errno::INVAL
                    | rustix::io::Errno::OPNOTSUPP,
                ) => {
                    let rest = copy_range_pread_pwrite(src, src_off, dst, dst_off, remaining)?;
                    return Ok(copied + rest);
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(copied)
    }

    fn reflink(
        &self,
        src: BorrowedFd<'_>,
        dst_dir: BorrowedFd<'_>,
        dst_name: &[u8],
    ) -> io::Result<bool> {
        let dst = rustix::fs::openat(
            dst_dir,
            dst_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600 as RawMode),
        )?;
        match rustix::fs::ioctl_ficlone(&dst, src) {
            Ok(()) => Ok(true),
            Err(
                rustix::io::Errno::OPNOTSUPP
                | rustix::io::Errno::XDEV
                | rustix::io::Errno::INVAL
                | rustix::io::Errno::NOTTY
                | rustix::io::Errno::NOSYS,
            ) => {
                drop(dst);
                let _ = unlink_at(dst_dir, dst_name, false);
                Ok(false)
            }
            Err(e) => {
                drop(dst);
                let _ = unlink_at(dst_dir, dst_name, false);
                Err(e.into())
            }
        }
    }

    fn preallocate(&self, file: BorrowedFd<'_>, len: u64) -> io::Result<()> {
        if len == 0 {
            return Ok(());
        }
        match rustix::fs::fallocate(file, rustix::fs::FallocateFlags::KEEP_SIZE, 0, len) {
            Ok(()) => Ok(()),
            Err(
                rustix::io::Errno::OPNOTSUPP | rustix::io::Errno::NOSYS | rustix::io::Errno::INVAL,
            ) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    fn advise_sequential(&self, file: BorrowedFd<'_>) {
        let _ = rustix::fs::fadvise(file, 0, None, rustix::fs::Advice::Sequential);
    }

    fn sync(&self, fd: BorrowedFd<'_>) -> io::Result<()> {
        Ok(rustix::fs::fsync(fd)?)
    }

    fn list_xattrs(&self, file: BorrowedFd<'_>) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let is_root = rustix::process::geteuid().is_root();
        let path = format!("/proc/self/fd/{}", file.as_raw_fd());
        let names = match xattr::list(&path) {
            Ok(n) => n,
            Err(e)
                if e.raw_os_error() == Some(libc::EOPNOTSUPP)
                    || e.raw_os_error() == Some(libc::ENOTSUP) =>
            {
                return Ok(Vec::new());
            }
            Err(e) => return Err(e),
        };
        let mut out = Vec::new();
        for name in names {
            use std::os::unix::ffi::OsStrExt;
            let nb = name.as_bytes();
            let allowed = nb.starts_with(b"user.")
                || (is_root && (nb.starts_with(b"security.") || nb.starts_with(b"trusted.")));
            if !allowed {
                continue;
            }
            if let Ok(Some(val)) = xattr::get(&path, &name) {
                out.push((nb.to_vec(), val));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    fn set_xattrs(&self, file: BorrowedFd<'_>, xattrs: &[(Vec<u8>, Vec<u8>)]) -> io::Result<()> {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let path = format!("/proc/self/fd/{}", file.as_raw_fd());
        for (name, val) in xattrs {
            xattr::set(&path, OsStr::from_bytes(name), val)?;
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
pub struct MacFs;

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn fclonefileat(
        src_fd: libc::c_int,
        dst_dir_fd: libc::c_int,
        dst_name: *const libc::c_char,
        flags: u32,
    ) -> libc::c_int;
}

#[cfg(target_os = "macos")]
impl PlatformFs for MacFs {
    fn read_dir(&self, dir: BorrowedFd<'_>, out: &mut Vec<RawEntry>) -> io::Result<()> {
        read_dir_common(dir, out)
    }

    fn read_dir_parallel(
        &self,
        dir: BorrowedFd<'_>,
        out: &mut Vec<RawEntry>,
        threads: usize,
    ) -> io::Result<()> {
        read_dir_parallel_common(dir, out, threads)
    }

    fn probe(&self, dir: BorrowedFd<'_>) -> io::Result<FsCaps> {
        probe_common(self, dir)
    }

    fn copy_range(
        &self,
        src: BorrowedFd<'_>,
        src_off: u64,
        dst: BorrowedFd<'_>,
        dst_off: u64,
        len: u64,
    ) -> io::Result<u64> {
        copy_range_pread_pwrite(src, src_off, dst, dst_off, len)
    }

    fn reflink(
        &self,
        src: BorrowedFd<'_>,
        dst_dir: BorrowedFd<'_>,
        dst_name: &[u8],
    ) -> io::Result<bool> {
        let name = CString::new(dst_name).map_err(|_| FsError::NulByte("clone destination"))?;
        // SAFETY: both descriptors are live for this call and `name` is a NUL-terminated
        // destination component backed by owned memory.
        let rc = unsafe { fclonefileat(src.as_raw_fd(), dst_dir.as_raw_fd(), name.as_ptr(), 0) };
        if rc == 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::ENOTSUP) | Some(libc::EXDEV) | Some(libc::EINVAL) | Some(libc::ENOSYS) => {
                Ok(false)
            }
            _ => Err(error),
        }
    }

    fn preallocate(&self, file: BorrowedFd<'_>, len: u64) -> io::Result<()> {
        if len == 0 {
            return Ok(());
        }
        let mut store = libc::fstore_t {
            fst_flags: libc::F_ALLOCATECONTIG,
            fst_posmode: libc::F_PEOFPOSMODE,
            fst_offset: 0,
            fst_length: len as libc::off_t,
            fst_bytesalloc: 0,
        };
        // SAFETY: `file` is a valid fd and `store` matches the Darwin `F_PREALLOCATE` struct.
        let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PREALLOCATE, &mut store) };
        if rc == -1 {
            store.fst_flags = libc::F_ALLOCATEALL;
            // SAFETY: same valid fd and struct.
            let _ = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PREALLOCATE, &mut store) };
        }
        Ok(())
    }

    fn advise_sequential(&self, file: BorrowedFd<'_>) {
        // SAFETY: valid fd, Darwin F_RDAHEAD takes an integer flag (1 = enable).
        let _ = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_RDAHEAD, 1) };
    }

    fn sync(&self, fd: BorrowedFd<'_>) -> io::Result<()> {
        // SAFETY: valid fd, Darwin F_FULLFSYNC flushes drive write cache.
        let rc = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_FULLFSYNC) };
        if rc == -1 {
            return Ok(rustix::fs::fsync(fd)?);
        }
        Ok(())
    }

    fn list_xattrs(&self, file: BorrowedFd<'_>) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        use std::ffi::CStr;
        let fd = file.as_raw_fd();
        // SAFETY: flistxattr with null buf returns required size.
        let size = unsafe { libc::flistxattr(fd, std::ptr::null_mut(), 0, 0) };
        if size <= 0 {
            return Ok(Vec::new());
        }
        let mut names_buf = vec![0u8; size as usize];
        // SAFETY: names_buf has capacity `size`.
        let got =
            unsafe { libc::flistxattr(fd, names_buf.as_mut_ptr().cast(), names_buf.len(), 0) };
        if got <= 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for raw_name in names_buf[..got as usize].split(|&b| b == 0) {
            if raw_name.is_empty()
                || raw_name == b"com.apple.quarantine"
                || raw_name == b"com.apple.provenance"
            {
                continue;
            }
            let Ok(cname) = std::ffi::CString::new(raw_name) else {
                continue;
            };
            // SAFETY: querying value length for valid fd and C string.
            let vsize =
                unsafe { libc::fgetxattr(fd, cname.as_ptr(), std::ptr::null_mut(), 0, 0, 0) };
            if vsize < 0 {
                continue;
            }
            let mut val = vec![0u8; vsize as usize];
            // SAFETY: reading value into `val`.
            let vgot = unsafe {
                libc::fgetxattr(fd, cname.as_ptr(), val.as_mut_ptr().cast(), val.len(), 0, 0)
            };
            if vgot >= 0 {
                val.truncate(vgot as usize);
                let _ = CStr::from_bytes_with_nul;
                out.push((raw_name.to_vec(), val));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    fn set_xattrs(&self, file: BorrowedFd<'_>, xattrs: &[(Vec<u8>, Vec<u8>)]) -> io::Result<()> {
        let fd = file.as_raw_fd();
        for (name, val) in xattrs {
            let cname = std::ffi::CString::new(name.as_slice())
                .map_err(|_| FsError::NulByte("xattr name"))?;
            // SAFETY: valid fd, C string, and byte slice.
            let rc = unsafe {
                libc::fsetxattr(fd, cname.as_ptr(), val.as_ptr().cast(), val.len(), 0, 0)
            };
            if rc == -1 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub struct PortableFs;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
impl PlatformFs for PortableFs {
    fn read_dir(&self, dir: BorrowedFd<'_>, out: &mut Vec<RawEntry>) -> io::Result<()> {
        read_dir_common(dir, out)
    }

    fn read_dir_parallel(
        &self,
        dir: BorrowedFd<'_>,
        out: &mut Vec<RawEntry>,
        threads: usize,
    ) -> io::Result<()> {
        read_dir_parallel_common(dir, out, threads)
    }
    fn probe(&self, dir: BorrowedFd<'_>) -> io::Result<FsCaps> {
        probe_common(self, dir)
    }
    fn copy_range(
        &self,
        src: BorrowedFd<'_>,
        src_off: u64,
        dst: BorrowedFd<'_>,
        dst_off: u64,
        len: u64,
    ) -> io::Result<u64> {
        copy_range_pread_pwrite(src, src_off, dst, dst_off, len)
    }
    fn reflink(
        &self,
        _src: BorrowedFd<'_>,
        _dst_dir: BorrowedFd<'_>,
        _dst_name: &[u8],
    ) -> io::Result<bool> {
        Ok(false)
    }
    fn preallocate(&self, _file: BorrowedFd<'_>, _len: u64) -> io::Result<()> {
        Ok(())
    }
    fn advise_sequential(&self, _file: BorrowedFd<'_>) {}
    fn sync(&self, fd: BorrowedFd<'_>) -> io::Result<()> {
        Ok(rustix::fs::fsync(fd)?)
    }
    fn list_xattrs(&self, _file: BorrowedFd<'_>) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        Ok(Vec::new())
    }
    fn set_xattrs(&self, _file: BorrowedFd<'_>, _xattrs: &[(Vec<u8>, Vec<u8>)]) -> io::Result<()> {
        Ok(())
    }
}

/// Returns `(user_us, sys_us, peak_rss_bytes)` from `getrusage(RUSAGE_SELF)`.
pub fn rusage_stats() -> (u64, u64, u64) {
    let mut ru = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: `ru` is a valid writable `rusage` struct.
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, ru.as_mut_ptr()) };
    if rc != 0 {
        return (0, 0, 0);
    }
    // SAFETY: `rc == 0`, so `ru` is initialized.
    let ru = unsafe { ru.assume_init() };
    let user_us =
        (ru.ru_utime.tv_sec.max(0) as u64) * 1_000_000 + (ru.ru_utime.tv_usec.max(0) as u64);
    let sys_us =
        (ru.ru_stime.tv_sec.max(0) as u64) * 1_000_000 + (ru.ru_stime.tv_usec.max(0) as u64);
    #[cfg(target_os = "macos")]
    let peak_rss = ru.ru_maxrss.max(0) as u64;
    #[cfg(not(target_os = "macos"))]
    let peak_rss = (ru.ru_maxrss.max(0) as u64) * 1024;
    (user_us, sys_us, peak_rss)
}

/// Raise `RLIMIT_NOFILE` soft limit up to the hard limit (capped at 65,536).
pub fn raise_nofile_limit() {
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: valid pointer to `rlimit`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0 {
        let target = rl.rlim_max.min(65536);
        if target > rl.rlim_cur {
            rl.rlim_cur = target;
            // SAFETY: raising soft limit within hard limit.
            let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rl) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File, OpenOptions};
    use std::io::{Read, Seek, SeekFrom};

    struct DefaultReadDirFs;

    impl PlatformFs for DefaultReadDirFs {
        fn read_dir(&self, dir: BorrowedFd<'_>, out: &mut Vec<RawEntry>) -> io::Result<()> {
            read_dir_common(dir, out)
        }

        fn probe(&self, _dir: BorrowedFd<'_>) -> io::Result<FsCaps> {
            Ok(FsCaps::default())
        }

        fn copy_range(
            &self,
            _src: BorrowedFd<'_>,
            _src_off: u64,
            _dst: BorrowedFd<'_>,
            _dst_off: u64,
            _len: u64,
        ) -> io::Result<u64> {
            Ok(0)
        }

        fn reflink(
            &self,
            _src: BorrowedFd<'_>,
            _dst_dir: BorrowedFd<'_>,
            _dst_name: &[u8],
        ) -> io::Result<bool> {
            Ok(false)
        }

        fn preallocate(&self, _file: BorrowedFd<'_>, _len: u64) -> io::Result<()> {
            Ok(())
        }

        fn advise_sequential(&self, _file: BorrowedFd<'_>) {}

        fn sync(&self, _fd: BorrowedFd<'_>) -> io::Result<()> {
            Ok(())
        }

        fn list_xattrs(&self, _file: BorrowedFd<'_>) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
            Ok(Vec::new())
        }

        fn set_xattrs(
            &self,
            _file: BorrowedFd<'_>,
            _xattrs: &[(Vec<u8>, Vec<u8>)],
        ) -> io::Result<()> {
            Ok(())
        }
    }

    fn names(entries: &[RawEntry]) -> Vec<Vec<u8>> {
        let mut names = entries
            .iter()
            .map(|entry| entry.name.clone())
            .collect::<Vec<_>>();
        names.sort();
        names
    }

    #[test]
    fn copy_range_fallback_handles_offsets_zero_length_and_eof() {
        let tmp = tempfile::tempdir().unwrap();
        let src_path = tmp.path().join("source");
        let dst_path = tmp.path().join("destination");
        fs::write(&src_path, b"abcdefgh").unwrap();
        fs::write(&dst_path, b"..........\0\0").unwrap();
        let src = File::open(src_path).unwrap();
        let dst = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&dst_path)
            .unwrap();

        assert_eq!(
            copy_range_pread_pwrite(src.as_fd(), 2, dst.as_fd(), 3, 4).unwrap(),
            4
        );
        assert_eq!(
            copy_range_pread_pwrite(src.as_fd(), 8, dst.as_fd(), 0, 4).unwrap(),
            0
        );
        assert_eq!(
            copy_range_pread_pwrite(src.as_fd(), 6, dst.as_fd(), 0, 8).unwrap(),
            2
        );
        assert_eq!(
            copy_range_pread_pwrite(src.as_fd(), 0, dst.as_fd(), 0, 0).unwrap(),
            0
        );

        let mut contents = Vec::new();
        let mut dst = dst;
        dst.seek(SeekFrom::Start(0)).unwrap();
        dst.read_to_end(&mut contents).unwrap();
        assert_eq!(&contents[3..7], b"cdef");
        assert_eq!(&contents[..2], b"gh");
    }

    #[test]
    fn read_dir_parallel_handles_fallback_single_entry_and_parallel_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = File::open(tmp.path()).unwrap();
        let mut entries = vec![RawEntry {
            name: b"stale".to_vec(),
            kind: EntryKind::File,
            size: 0,
            mtime: Timestamp { secs: 0, nanos: 0 },
            mode: 0,
            uid: 0,
            gid: 0,
            dev: 0,
            ino: 0,
            nlink: 0,
        }];

        read_dir_parallel_common(dir.as_fd(), &mut entries, 1).unwrap();
        assert!(entries.is_empty());

        fs::write(tmp.path().join("one"), b"1").unwrap();
        read_dir_parallel_common(dir.as_fd(), &mut entries, 4).unwrap();
        assert_eq!(names(&entries), vec![b"one".to_vec()]);

        fs::write(tmp.path().join("two"), b"22").unwrap();
        fs::create_dir(tmp.path().join("three")).unwrap();
        read_dir_parallel_common(dir.as_fd(), &mut entries, 4).unwrap();
        assert_eq!(
            names(&entries),
            vec![b"one".to_vec(), b"three".to_vec(), b"two".to_vec()]
        );
        assert!(entries.iter().any(|entry| entry.kind == EntryKind::Dir));
    }

    #[test]
    fn platform_trait_default_parallel_method_delegates_to_read_dir() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("entry"), b"data").unwrap();
        let dir = File::open(tmp.path()).unwrap();
        let mut entries = Vec::new();

        DefaultReadDirFs
            .read_dir_parallel(dir.as_fd(), &mut entries, 8)
            .unwrap();

        assert_eq!(names(&entries), vec![b"entry".to_vec()]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_filesystem_copy_preallocation_reflink_and_xattrs() {
        let tmp = tempfile::tempdir().unwrap();
        let src_path = tmp.path().join("source");
        let dst_path = tmp.path().join("destination");
        fs::write(&src_path, b"copy me").unwrap();
        let src = File::open(&src_path).unwrap();
        let dst = File::create(&dst_path).unwrap();
        let dir = File::open(tmp.path()).unwrap();
        let fs_ops = LinuxFs;

        fs_ops.preallocate(dst.as_fd(), 0).unwrap();
        fs_ops.preallocate(dst.as_fd(), 4096).unwrap();
        fs_ops.advise_sequential(src.as_fd());
        fs_ops.sync(dst.as_fd()).unwrap();
        let caps = fs_ops.probe(dir.as_fd()).unwrap();
        assert!(caps.case_sensitive);
        assert!(caps.normalization_sensitive);

        let mut entries = Vec::new();
        fs_ops.read_dir(dir.as_fd(), &mut entries).unwrap();
        assert!(entries.iter().any(|entry| entry.name == b"source"));
        fs_ops
            .read_dir_parallel(dir.as_fd(), &mut entries, 4)
            .unwrap();
        assert!(entries.iter().any(|entry| entry.name == b"destination"));

        assert_eq!(
            fs_ops
                .copy_range(src.as_fd(), 0, dst.as_fd(), 0, 7)
                .unwrap(),
            7
        );
        assert_eq!(fs::read(&dst_path).unwrap(), b"copy me");

        let cloned = fs_ops.reflink(src.as_fd(), dir.as_fd(), b"clone").unwrap();
        if cloned {
            assert_eq!(fs::read(tmp.path().join("clone")).unwrap(), b"copy me");
        } else {
            assert!(!tmp.path().join("clone").exists());
        }

        let xattrs = [(b"user.srsync-test".to_vec(), b"value".to_vec())];
        match fs_ops.set_xattrs(dst.as_fd(), &xattrs) {
            Ok(()) => assert!(
                fs_ops
                    .list_xattrs(dst.as_fd())
                    .unwrap()
                    .contains(&xattrs[0])
            ),
            Err(error)
                if error.raw_os_error() == Some(libc::EOPNOTSUPP)
                    || error.raw_os_error() == Some(libc::ENOTSUP)
                    || error.raw_os_error() == Some(libc::EPERM) => {}
            Err(error) => panic!("setting user xattr failed: {error}"),
        }
        assert_eq!(
            fs_ops
                .set_xattrs(dst.as_fd(), &[(b"user.invalid\0name".to_vec(), Vec::new())])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
