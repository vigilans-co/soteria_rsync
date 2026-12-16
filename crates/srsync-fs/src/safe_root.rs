#[cfg(target_os = "linux")]
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::Path;

use rustix::fs::{AtFlags, FileType, Gid, Mode, OFlags, RawMode, Timestamps, Uid};
use rustix::io::Errno;
pub use srsync_proto::{EntryKind, MAX_DEPTH, MAX_NAME, Timestamp, split_relative, validate_name};

use crate::error::FsError;

#[derive(Debug, Clone, Copy)]
pub struct RawStat {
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

pub(crate) fn stat_to_raw(st: &rustix::fs::Stat) -> RawStat {
    let kind = match FileType::from_raw_mode(st.st_mode as RawMode) {
        FileType::RegularFile => EntryKind::File,
        FileType::Directory => EntryKind::Dir,
        FileType::Symlink => EntryKind::Symlink,
        _ => EntryKind::Special,
    };
    #[allow(clippy::unnecessary_cast)]
    let raw = RawStat {
        kind,
        size: st.st_size.max(0) as u64,
        mtime: Timestamp {
            secs: st.st_mtime,
            nanos: st.st_mtime_nsec.clamp(0, 999_999_999) as u32,
        },
        mode: (st.st_mode as u32) & 0o7777,
        uid: st.st_uid,
        gid: st.st_gid,
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        nlink: st.st_nlink as u64,
    };
    raw
}

pub(crate) fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// Trusted directory root from which all peer-supplied relative paths are resolved
/// component-by-component without ever following symlinks (§9.2).
pub struct SafeRoot {
    root: OwnedFd,
}

/// Where a peer-supplied path leads, without having followed any symlink.
pub enum Located {
    /// The path was empty: the root directory itself.
    Root,
    /// `parent` is an open directory at or below the root; `name` is the last component.
    /// `kind` is `None` when nothing with that name exists.
    Entry {
        parent: OwnedFd,
        name: Vec<u8>,
        kind: Option<EntryKind>,
    },
}

impl SafeRoot {
    /// `path` is the *local, trusted* module or operand path. Symlinks in it are followed:
    /// the administrator (or the local user) chose it.
    pub fn open(path: &Path) -> io::Result<Self> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        Ok(Self {
            root: rustix::fs::open(path, flags, Mode::empty())?,
        })
    }

    pub fn from_owned_fd(fd: OwnedFd) -> Self {
        Self { root: fd }
    }

    pub fn root_fd(&self) -> BorrowedFd<'_> {
        self.root.as_fd()
    }

    pub fn try_clone_root(&self) -> io::Result<OwnedFd> {
        self.root.try_clone()
    }

    /// Open the directory `rel` below the root. With `create`, missing levels are made with that mode.
    pub fn open_dir(&self, rel: &[&[u8]], create: Option<u32>) -> io::Result<OwnedFd> {
        let mut cur = self.root.try_clone()?;
        for name in rel {
            validate_name(name)?;
            cur = match open_dir_component(cur.as_fd(), name) {
                Ok(fd) => fd,
                Err(e) if e.kind() == io::ErrorKind::NotFound && create.is_some() => {
                    let mode = Mode::from_raw_mode(create.unwrap_or(0o700) as RawMode);
                    match rustix::fs::mkdirat(&cur, *name, mode) {
                        Ok(()) | Err(Errno::EXIST) => {}
                        Err(e) => return Err(e.into()),
                    }
                    open_dir_component(cur.as_fd(), name)?
                }
                // ENOTDIR / ELOOP: a symlink or a file is in the way. Never a redirect.
                Err(e) => return Err(e),
            };
        }
        Ok(cur)
    }

    /// Resolve a relative path from the peer. The parents are walked with `open_dir`;
    /// the last component is only `lstat`ed, so a symlink there is reported, not followed.
    pub fn locate(&self, rel: &[u8], create_parents: Option<u32>) -> io::Result<Located> {
        let comps = split_relative(rel)?;
        let Some((name, parents)) = comps.split_last() else {
            return Ok(Located::Root);
        };
        let parent = self.open_dir(parents, create_parents)?;
        let kind = match rustix::fs::statat(&parent, *name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => Some(stat_to_raw(&st).kind),
            Err(Errno::NOENT) => None,
            Err(e) => return Err(e.into()),
        };
        Ok(Located::Entry {
            parent,
            name: name.to_vec(),
            kind,
        })
    }

    /// Walk `rel` until the first failing component and return `(failing_subpath, is_symlink, errno)`
    /// for building clear user-facing error messages (§9.2, §13.3).
    pub fn diagnose_walk(&self, rel: &[u8]) -> Option<(Vec<u8>, bool, io::Error)> {
        let comps = match split_relative(rel) {
            Ok(c) => c,
            Err(e) => return Some((rel.to_vec(), false, e)),
        };
        let Ok(mut cur) = self.root.try_clone() else {
            return None;
        };
        let mut prefix = Vec::new();
        for name in comps {
            if !prefix.is_empty() {
                prefix.push(b'/');
            }
            prefix.extend_from_slice(name);
            match open_dir_component(cur.as_fd(), name) {
                Ok(fd) => cur = fd,
                Err(e) => {
                    let is_link = matches!(
                        e.raw_os_error(),
                        Some(libc::ENOTDIR) | Some(libc::ELOOP) | Some(libc::EXDEV)
                    ) && rustix::fs::statat(&cur, name, AtFlags::SYMLINK_NOFOLLOW)
                        .map(|st| stat_to_raw(&st).kind == EntryKind::Symlink)
                        .unwrap_or(false);
                    return Some((prefix, is_link, e));
                }
            }
        }
        None
    }
}

fn open_dir_component(dir: BorrowedFd<'_>, name: &[u8]) -> io::Result<OwnedFd> {
    #[cfg(target_os = "linux")]
    {
        let path = CString::new(name).map_err(|_| FsError::NulByte("directory name"))?;
        // SAFETY: `open_how` contains only integer fields, for which zero is a valid value.
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags =
            (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64;
        how.resolve = 0x08 | 0x04 | 0x02;
        // SAFETY: `dir` is a live directory descriptor, `path` is NUL-terminated, and `how`
        // points to a fully initialized `open_how` for the duration of the syscall.
        let result = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                dir.as_raw_fd(),
                path.as_ptr(),
                &how,
                std::mem::size_of::<libc::open_how>(),
            )
        };
        if result >= 0 {
            // SAFETY: successful `openat2` returns a new owned file descriptor.
            return Ok(unsafe { OwnedFd::from_raw_fd(result as libc::c_int) });
        }
        let error = io::Error::last_os_error();
        if !matches!(
            error.raw_os_error(),
            Some(libc::ENOSYS) | Some(libc::EPERM) | Some(libc::EINVAL) | Some(libc::E2BIG)
        ) {
            return Err(error);
        }
    }
    Ok(rustix::fs::openat(dir, name, dir_flags(), Mode::empty())?)
}

pub fn open_dir_at(dir: BorrowedFd<'_>, name: &[u8]) -> io::Result<OwnedFd> {
    validate_name(name)?;
    Ok(rustix::fs::openat(dir, name, dir_flags(), Mode::empty())?)
}

pub fn open_file_ro(dir: BorrowedFd<'_>, name: &[u8]) -> io::Result<File> {
    validate_name(name)?;
    let fd = rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    Ok(File::from(fd))
}

pub fn open_file_rw(dir: BorrowedFd<'_>, name: &[u8]) -> io::Result<File> {
    validate_name(name)?;
    let fd = rustix::fs::openat(
        dir,
        name,
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    Ok(File::from(fd))
}

pub fn open_file_temp(dir: BorrowedFd<'_>, name: &[u8]) -> io::Result<File> {
    validate_name(name)?;
    let fd = rustix::fs::openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600 as RawMode),
    )?;
    Ok(File::from(fd))
}

pub fn lstat_at(dir: BorrowedFd<'_>, name: &[u8]) -> io::Result<RawStat> {
    validate_name(name)?;
    let st = rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    Ok(stat_to_raw(&st))
}

pub fn fstat(fd: BorrowedFd<'_>) -> io::Result<RawStat> {
    let st = rustix::fs::fstat(fd)?;
    Ok(stat_to_raw(&st))
}

pub fn mkdir_at(dir: BorrowedFd<'_>, name: &[u8], mode: u32) -> io::Result<()> {
    validate_name(name)?;
    Ok(rustix::fs::mkdirat(
        dir,
        name,
        Mode::from_raw_mode(mode as RawMode),
    )?)
}

pub fn unlink_at(dir: BorrowedFd<'_>, name: &[u8], is_dir: bool) -> io::Result<()> {
    validate_name(name)?;
    let flags = if is_dir {
        AtFlags::REMOVEDIR
    } else {
        AtFlags::empty()
    };
    Ok(rustix::fs::unlinkat(dir, name, flags)?)
}

pub fn rename_at(
    old_dir: BorrowedFd<'_>,
    old_name: &[u8],
    new_dir: BorrowedFd<'_>,
    new_name: &[u8],
) -> io::Result<()> {
    validate_name(old_name)?;
    validate_name(new_name)?;
    Ok(rustix::fs::renameat(old_dir, old_name, new_dir, new_name)?)
}

pub fn symlink_at(target: &[u8], dir: BorrowedFd<'_>, link_name: &[u8]) -> io::Result<()> {
    validate_name(link_name)?;
    if target.contains(&0) {
        return Err(FsError::NulByte("symlink target").into());
    }
    Ok(rustix::fs::symlinkat(target, dir, link_name)?)
}

pub fn readlink_at(dir: BorrowedFd<'_>, name: &[u8]) -> io::Result<Vec<u8>> {
    validate_name(name)?;
    let target = rustix::fs::readlinkat(dir, name, Vec::new())?;
    Ok(target.into_bytes())
}

pub fn link_at(
    old_dir: BorrowedFd<'_>,
    old_name: &[u8],
    new_dir: BorrowedFd<'_>,
    new_name: &[u8],
) -> io::Result<()> {
    validate_name(old_name)?;
    validate_name(new_name)?;
    // Explicitly no SYMLINK_FOLLOW
    Ok(rustix::fs::linkat(
        old_dir,
        old_name,
        new_dir,
        new_name,
        AtFlags::empty(),
    )?)
}

pub fn fchmod(fd: BorrowedFd<'_>, mode: u32) -> io::Result<()> {
    Ok(rustix::fs::fchmod(
        fd,
        Mode::from_raw_mode((mode & 0o7777) as RawMode),
    )?)
}

pub fn fchown(fd: BorrowedFd<'_>, uid: Option<u32>, gid: Option<u32>) -> io::Result<()> {
    // SAFETY: rustix::fs::Uid::from_raw / Gid::from_raw are safe in rustix 1.1;
    // unwrap_or / map turns Option<u32> into Option<Uid/Gid>.
    let u = uid.map(Uid::from_raw);
    let g = gid.map(Gid::from_raw);
    Ok(rustix::fs::fchown(fd, u, g)?)
}

pub fn lchown_at(
    dir: BorrowedFd<'_>,
    name: &[u8],
    uid: Option<u32>,
    gid: Option<u32>,
) -> io::Result<()> {
    validate_name(name)?;
    let u = uid.map(Uid::from_raw);
    let g = gid.map(Gid::from_raw);
    Ok(rustix::fs::chownat(
        dir,
        name,
        u,
        g,
        AtFlags::SYMLINK_NOFOLLOW,
    )?)
}

fn to_timestamps(mtime: Timestamp) -> Timestamps {
    Timestamps {
        last_access: rustix::fs::Timespec {
            tv_sec: 0,
            tv_nsec: rustix::fs::UTIME_OMIT,
        },
        last_modification: rustix::fs::Timespec {
            tv_sec: mtime.secs,
            tv_nsec: mtime.nanos as _,
        },
    }
}

pub fn futimens(fd: BorrowedFd<'_>, mtime: Timestamp) -> io::Result<()> {
    Ok(rustix::fs::futimens(fd, &to_timestamps(mtime))?)
}

pub fn utimens_at_nofollow(dir: BorrowedFd<'_>, name: &[u8], mtime: Timestamp) -> io::Result<()> {
    validate_name(name)?;
    Ok(rustix::fs::utimensat(
        dir,
        name,
        &to_timestamps(mtime),
        AtFlags::SYMLINK_NOFOLLOW,
    )?)
}

/// Remove a directory tree depth-first using fd-relative calls only, without crossing mount points.
pub fn remove_dir_tree(
    dir: BorrowedFd<'_>,
    name: &[u8],
    root_dev: u64,
    deleted_files: &mut u64,
    deleted_dirs: &mut u64,
) -> io::Result<()> {
    let st = lstat_at(dir, name)?;
    if st.kind != EntryKind::Dir {
        unlink_at(dir, name, false)?;
        *deleted_files += 1;
        return Ok(());
    }
    if st.dev != root_dev {
        return Err(FsError::CrossMountDelete.into());
    }
    let child_fd = open_dir_at(dir, name)?;
    let mut entries = Vec::new();
    let dir_clone = child_fd.try_clone()?;
    let reader = rustix::fs::Dir::read_from(dir_clone)?;
    for ent in reader {
        let ent = ent?;
        let n = ent.file_name().to_bytes();
        if n == b"." || n == b".." {
            continue;
        }
        entries.push(n.to_vec());
    }
    for sub in entries {
        remove_dir_tree(
            child_fd.as_fd(),
            &sub,
            root_dev,
            deleted_files,
            deleted_dirs,
        )?;
    }
    drop(child_fd);
    unlink_at(dir, name, true)?;
    *deleted_dirs += 1;
    Ok(())
}
