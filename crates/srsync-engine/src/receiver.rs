use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use srsync_delta::{BasisIndex, ChunkParams, build_signature};
use srsync_fs::{
    FsCaps, IdCache, Located, MatchKey, PlatformFs, RawEntry, escape_display, fchmod, fchown,
    fstat, futimens, is_partial_name, is_reserved_name, is_temp_name, lchown_at, link_at, lstat_at,
    match_key, mkdir_at, open_dir_at, open_file_ro, open_file_rw, open_file_temp, partial_name_for,
    readlink_at, remove_dir_tree, rename_at, symlink_at, temp_name_for, unlink_at,
    utimens_at_nofollow,
};
use srsync_proto::{
    Action, BatchItem, CompareMode, Decision, DirListing, Entry, EntryKind, ErrorCode, Event,
    EventLevel, FileErrorKind, FileId, Item, ItemChange, ListEnd, ListFrame,
    MAX_CHUNKS_PER_SIG_PART, MAX_DATA, MAX_DEPTH, MAX_ENTRIES_PER_LISTING, MAX_SYMLINK_TARGET,
    MAX_XATTR_NAMES, MAX_XATTRS_BYTES, Phase, Reason, RequestFrame, Role, Timestamp, TransferFrame,
    TransferMode, WarnCode, codec, read_frame, stream_kind, validate_name, write_frame_async,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc};

use crate::bridge::{ChannelReader, PUMP_QUEUE, PUMP_SLAB, pump_in};
use crate::error::EngineError;
use crate::filter::FilterSet;
use crate::metered::StageMeter;
use crate::{DestSpec, SessionCtx};

const SMALL_FILE_THRESHOLD: u64 = 64 << 10;
const DELTA_MIN_SIZE: u64 = 256 << 10;
const PARTIAL_MIN_SIZE: u64 = 1 << 20;
const BATCH_MAX_FILES: usize = 256;
const BATCH_MAX_BYTES: u64 = 4 << 20;
const STALE_TEMP_AGE_SECS: i64 = 24 * 3600;
const MAX_VERIFY_RETRIES: u8 = 2;

#[derive(Clone)]
struct DirInfo {
    parent: Option<FileId>,
    name: Vec<u8>,
    rel_path: Vec<u8>,
    depth: usize,
    meta: Option<Entry>,
    /// True if directory was NOT created on disk (e.g. dry-run missing dir).
    virtual_absent: bool,
    /// True for FileId(0) when dest.protect_root is true and dest.path is empty.
    protected: bool,
}

#[derive(Clone)]
struct InstalledEntry {
    dir_id: FileId,
    name: Vec<u8>,
}

struct PendingDelete {
    dir_id: FileId,
    name: Vec<u8>,
    rel_path: Vec<u8>,
    kind: EntryKind,
}

struct PendingHardLink {
    dir_id: FileId,
    name: Vec<u8>,
    rel_path: Vec<u8>,
    target_id: FileId,
    entry: Entry,
}

#[derive(Clone)]
struct FileTransferJob {
    file_id: FileId,
    dir_id: FileId,
    dest_name: Vec<u8>,
    rel_path: Vec<u8>,
    entry: Entry,
    is_new: bool,
    existing_dest_name: Option<Vec<u8>>,
    partial_name: Option<Vec<u8>>,
    dest_size: Option<u64>,
    dest_mtime: Option<Timestamp>,
    dest_mode: Option<u32>,
    mode: TransferMode,
    checksum_have: Option<[u8; 32]>,
}

/// LRU directory fd cache (capacity 256, §9.2) backed by `SafeRoot`.
struct DirTable {
    root_fd: OwnedFd,
    dirs: RwLock<HashMap<FileId, DirInfo>>,
    fd_cache: Mutex<LruFdCache>,
}

struct LruFdCache {
    cap: usize,
    map: HashMap<FileId, OwnedFd>,
    order: VecDeque<FileId>,
}

impl LruFdCache {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&mut self, id: FileId) -> Option<OwnedFd> {
        let fd = self.map.get(&id)?.try_clone().ok()?;
        if let Some(pos) = self.order.iter().position(|&k| k == id) {
            self.order.remove(pos);
        }
        self.order.push_back(id);
        Some(fd)
    }

    fn insert(&mut self, id: FileId, fd: OwnedFd) {
        if self.map.contains_key(&id) {
            return;
        }
        while self.order.len() >= self.cap {
            if let Some(evict) = self.order.pop_front() {
                self.map.remove(&evict);
            }
        }
        self.order.push_back(id);
        self.map.insert(id, fd);
    }
}

impl DirTable {
    fn new(root_fd: OwnedFd, protected_root: bool) -> Self {
        let mut dirs = HashMap::new();
        dirs.insert(
            FileId(0),
            DirInfo {
                parent: None,
                name: Vec::new(),
                rel_path: Vec::new(),
                depth: 0,
                meta: None,
                virtual_absent: false,
                protected: protected_root,
            },
        );
        Self {
            root_fd,
            dirs: RwLock::new(dirs),
            fd_cache: Mutex::new(LruFdCache::new(256)),
        }
    }

    fn dir_info(&self, id: FileId) -> Option<DirInfo> {
        self.dirs.read().ok()?.get(&id).cloned()
    }

    fn set_root_meta(&self, meta: Option<Entry>) {
        if let Ok(mut dirs) = self.dirs.write()
            && let Some(root) = dirs.get_mut(&FileId(0))
        {
            root.meta = meta;
        }
    }

    fn set_root_virtual_absent(&self) {
        if let Ok(mut dirs) = self.dirs.write()
            && let Some(root) = dirs.get_mut(&FileId(0))
        {
            root.virtual_absent = true;
        }
    }

    fn insert_dir(&self, id: FileId, info: DirInfo) {
        if let Ok(mut dirs) = self.dirs.write() {
            dirs.insert(id, info);
        }
    }

    fn open_dir_fd(&self, id: FileId) -> io::Result<OwnedFd> {
        if id == FileId(0) {
            return self.root_fd.try_clone();
        }
        if let Ok(mut cache) = self.fd_cache.lock()
            && let Some(fd) = cache.get(id)
        {
            return Ok(fd);
        }
        let dirs = self
            .dirs
            .read()
            .map_err(|_| io::Error::other("directory table lock poisoned"))?;
        let mut comps = Vec::new();
        let mut cur = id;
        while cur != FileId(0) {
            let info = dirs.get(&cur).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("unknown dir FileId({})", cur.0),
                )
            })?;
            comps.push(info.name.as_slice());
            cur = info.parent.unwrap_or(FileId(0));
        }
        comps.reverse();
        let mut fd = self.root_fd.try_clone()?;
        for c in comps {
            fd = open_dir_at(fd.as_fd(), c)?;
        }
        if let Ok(cloned) = fd.try_clone()
            && let Ok(mut cache) = self.fd_cache.lock()
        {
            cache.insert(id, cloned);
        }
        Ok(fd)
    }

    fn full_rel_path(&self, dir_id: FileId, name: &[u8]) -> Vec<u8> {
        let dirs = self.dirs.read().ok();
        let prefix = dirs
            .as_ref()
            .and_then(|d| d.get(&dir_id))
            .map(|d| d.rel_path.as_slice())
            .unwrap_or(b"");
        if prefix.is_empty() {
            name.to_vec()
        } else {
            let mut out = Vec::with_capacity(prefix.len() + 1 + name.len());
            out.extend_from_slice(prefix);
            out.push(b'/');
            out.extend_from_slice(name);
            out
        }
    }
}

struct RemoteIdMap {
    users: RwLock<HashMap<u32, String>>,
    groups: RwLock<HashMap<u32, String>>,
    cache: IdCache,
    force_uid: Option<u32>,
    force_gid: Option<u32>,
}

impl RemoteIdMap {
    fn new(policy: &crate::ReceivePolicy) -> Self {
        Self {
            users: RwLock::new(HashMap::new()),
            groups: RwLock::new(HashMap::new()),
            cache: IdCache::new(),
            force_uid: policy.force_uid,
            force_gid: policy.force_gid,
        }
    }

    fn resolve_uid(&self, remote_uid: u32, numeric: bool) -> u32 {
        if let Some(uid) = self.force_uid {
            return uid;
        }
        if numeric {
            return remote_uid;
        }
        self.users
            .read()
            .ok()
            .and_then(|users| users.get(&remote_uid).cloned())
            .as_ref()
            .and_then(|name| self.cache.uid_by_name(name))
            .unwrap_or(remote_uid)
    }

    fn resolve_gid(&self, remote_gid: u32, numeric: bool) -> u32 {
        if let Some(gid) = self.force_gid {
            return gid;
        }
        if numeric {
            return remote_gid;
        }
        self.groups
            .read()
            .ok()
            .and_then(|groups| groups.get(&remote_gid).cloned())
            .as_ref()
            .and_then(|name| self.cache.gid_by_name(name))
            .unwrap_or(remote_gid)
    }
}

enum DestTarget {
    /// Normal directory destination; optional `deferred_dir` means create on first need (or rename if single file).
    ReadyDir { fd: OwnedFd, protected_root: bool },
    /// Destination path's last component does not exist yet (no trailing slash): wait for root listing
    /// to distinguish single-file rename vs new directory!
    DeferredMissing { parent_fd: OwnedFd, name: Vec<u8> },
    /// Destination path's last component is an existing file or symlink (no trailing slash):
    /// single-file rename case.
    SingleFileTarget { parent_fd: OwnedFd, name: Vec<u8> },
}

fn prepare_destination(ctx: &SessionCtx, dest: &DestSpec) -> Result<DestTarget, EngineError> {
    let create_parents = if ctx.options.mkpath && !ctx.options.dry_run {
        Some(0o777)
    } else {
        None
    };
    let loc = dest.root.locate(&dest.path, create_parents).map_err(|e| {
        if let Some((sub, is_link, inner)) = dest.root.diagnose_walk(&dest.path) {
            if is_link {
                return EngineError::PathError(format!(
                    "{}: not a directory (symbolic links are not followed)",
                    escape_display(&sub)
                ));
            }
            if inner.kind() == io::ErrorKind::NotFound {
                return EngineError::PathError(format!(
                    "{}: parent directory does not exist (use --mkpath)",
                    escape_display(&dest.path)
                ));
            }
            return EngineError::PathError(format!("{}: {inner}", escape_display(&sub)));
        }
        EngineError::PathError(format!("{}: {e}", escape_display(&dest.path)))
    })?;

    match loc {
        Located::Root => {
            let fd = dest.root.try_clone_root().map_err(|e| EngineError::Io {
                op: "dup",
                path: String::new(),
                source: e,
            })?;
            Ok(DestTarget::ReadyDir {
                fd,
                protected_root: dest.protect_root,
            })
        }
        Located::Entry { parent, name, kind } => match kind {
            Some(EntryKind::Dir) => {
                let fd = open_dir_at(parent.as_fd(), &name).map_err(|e| {
                    EngineError::PathError(format!("{}: {e}", escape_display(&dest.path)))
                })?;
                Ok(DestTarget::ReadyDir {
                    fd,
                    protected_root: false,
                })
            }
            None if dest.trailing_slash => {
                if !ctx.options.dry_run {
                    mkdir_at(parent.as_fd(), &name, 0o777).map_err(|e| EngineError::Io {
                        op: "mkdir",
                        path: escape_display(&dest.path),
                        source: e,
                    })?;
                    ctx.stats.disk_mkdirs.fetch_add(1, Ordering::Relaxed);
                    let fd = open_dir_at(parent.as_fd(), &name).map_err(|e| EngineError::Io {
                        op: "open",
                        path: escape_display(&dest.path),
                        source: e,
                    })?;
                    Ok(DestTarget::ReadyDir {
                        fd,
                        protected_root: false,
                    })
                } else {
                    Ok(DestTarget::DeferredMissing {
                        parent_fd: parent,
                        name,
                    })
                }
            }
            None => Ok(DestTarget::DeferredMissing {
                parent_fd: parent,
                name,
            }),
            Some(EntryKind::File | EntryKind::Symlink) if !dest.trailing_slash => {
                Ok(DestTarget::SingleFileTarget {
                    parent_fd: parent,
                    name,
                })
            }
            Some(other) => {
                let suffix = if other == EntryKind::Symlink {
                    " (symbolic links are not followed)"
                } else {
                    ""
                };
                Err(EngineError::PathError(format!(
                    "{}: not a directory{suffix}",
                    escape_display(&dest.path)
                )))
            }
        },
    }
}

pub async fn run_receiver(
    ctx: SessionCtx,
    dest: DestSpec,
) -> Result<srsync_proto::SideStats, EngineError> {
    let filters = Arc::new(
        FilterSet::compile(&ctx.options.filters)
            .map_err(|e| EngineError::Protocol(format!("invalid filter: {e}")))?,
    );

    let dest_target = prepare_destination(&ctx, &dest)?;

    let compare_meter = StageMeter::new("compare", ctx.tuning.io_threads as u32);
    let sig_meter = StageMeter::new("signature", 2);
    let apply_meter = StageMeter::new("apply", ctx.options.jobs.max(1) as u32);
    ctx.stats.register_meter(compare_meter.clone());
    ctx.stats.register_meter(sig_meter.clone());
    ctx.stats.register_meter(apply_meter.clone());

    // Accept the unidirectional list stream from the sender.
    let mut list_stream = tokio::select! {
        biased;
        _ = ctx.cancel.cancelled() => return Err(EngineError::Canceled),
        res = ctx.link.accept_uni() => res.map_err(EngineError::Link)?,
    };

    let mut header = [0u8; 2];
    list_stream
        .read_exact(&mut header)
        .await
        .map_err(EngineError::Link)?;
    if header[0] != stream_kind::LIST {
        return Err(EngineError::Protocol(format!(
            "expected LIST stream (0x02), got 0x{:02x}",
            header[0]
        )));
    }
    let list_zstd = match header[1] {
        codec::NONE => false,
        codec::ZSTD => true,
        other => {
            return Err(EngineError::Protocol(format!(
                "unknown list codec 0x{other:02x}"
            )));
        }
    };

    // Pump list bytes into a sync decoder thread that emits validated ListFrames.
    let (slab_tx, slab_rx) = mpsc::channel(PUMP_QUEUE);
    let stats_list = ctx.stats.clone();
    let list_pump = tokio::spawn(async move {
        let res = pump_in(&mut list_stream, slab_tx, PUMP_SLAB).await;
        if let Ok(bytes) = res {
            stats_list
                .xfer_list_bytes
                .fetch_add(bytes, Ordering::Relaxed);
        }
        res.map_err(EngineError::Link)
    });

    let (frame_tx, mut frame_rx) = mpsc::channel::<Result<ListFrame, EngineError>>(64);
    let cancel_dec = ctx.cancel.flag();
    let dec_handle = tokio::task::spawn_blocking(move || {
        let cr = ChannelReader::new(slab_rx);
        if list_zstd {
            match zstd::stream::read::Decoder::new(cr) {
                Ok(mut dec) => match dec.window_log_max(24) {
                    Ok(()) => decode_list_loop(&mut dec, &frame_tx, &cancel_dec),
                    Err(e) => {
                        let _ = frame_tx.blocking_send(Err(EngineError::Protocol(e.to_string())));
                    }
                },
                Err(e) => {
                    let _ = frame_tx.blocking_send(Err(EngineError::Protocol(e.to_string())));
                }
            }
        } else {
            let mut r = cr;
            decode_list_loop(&mut r, &frame_tx, &cancel_dec);
        }
    });

    // Read Begin frame first.
    let begin_root = match tokio::select! {
        biased;
        _ = ctx.cancel.cancelled() => return Err(EngineError::Canceled),
        res = frame_rx.recv() => res,
    } {
        Some(Ok(ListFrame::Begin { root })) => root,
        Some(Ok(_)) => {
            return Err(EngineError::Protocol(
                "first list frame must be Begin".into(),
            ));
        }
        Some(Err(e)) => return Err(e),
        None => {
            return Err(EngineError::Protocol(
                "list stream ended before Begin".into(),
            ));
        }
    };

    let mut begin_root = begin_root;
    if let Some(root) = &mut begin_root
        && ctx.receive_policy.sanitize_entry(root)
    {
        emit_policy_warning(&ctx, None, "restricted root metadata from sender");
    }
    let id_map = RemoteIdMap::new(&ctx.receive_policy);
    let mut deferred_frames: VecDeque<ListFrame> = VecDeque::new();

    // Buffer until we know the root listing (needed if DestTarget is DeferredMissing or SingleFileTarget).
    let (dir_table, rename_override, root_virtual_absent) = match dest_target {
        DestTarget::ReadyDir { fd, protected_root } => {
            let dt = DirTable::new(fd, protected_root);
            dt.set_root_meta(begin_root);
            (dt, None, false)
        }
        DestTarget::DeferredMissing { parent_fd, name } => {
            // Pull first Dir(0) or End frame to decide single-file rename vs new directory.
            let mut root_entries_count = 0usize;
            let mut single_non_dir = false;
            loop {
                let next = tokio::select! {
                    biased;
                    _ = ctx.cancel.cancelled() => return Err(EngineError::Canceled),
                    res = frame_rx.recv() => res,
                };
                let Some(item) = next else {
                    return Err(EngineError::Protocol("unexpected EOF before End".into()));
                };
                let frame = item?;
                match &frame {
                    ListFrame::IdMap { users, groups } => {
                        if let Ok(mut map) = id_map.users.write() {
                            for (u, n) in users {
                                map.insert(*u, n.clone());
                            }
                        }
                        if let Ok(mut map) = id_map.groups.write() {
                            for (g, n) in groups {
                                map.insert(*g, n.clone());
                            }
                        }
                    }
                    ListFrame::Dir(dl) if dl.dir == FileId(0) => {
                        root_entries_count += dl.entries.len();
                        if dl.last {
                            single_non_dir = begin_root.is_none()
                                && root_entries_count == 1
                                && dl
                                    .entries
                                    .first()
                                    .map(|e| matches!(e.kind, EntryKind::File | EntryKind::Symlink))
                                    .unwrap_or(false);
                            deferred_frames.push_back(frame);
                            break;
                        }
                        deferred_frames.push_back(frame);
                    }
                    ListFrame::End(_) => {
                        deferred_frames.push_back(frame);
                        break;
                    }
                    _ => {
                        deferred_frames.push_back(frame);
                    }
                }
            }

            if single_non_dir {
                let dt = DirTable::new(parent_fd, true);
                (dt, Some(name), false)
            } else if ctx.options.dry_run {
                let dt = DirTable::new(parent_fd, true);
                dt.set_root_meta(begin_root);
                dt.set_root_virtual_absent();
                (dt, None, true)
            } else {
                mkdir_at(parent_fd.as_fd(), &name, 0o777).map_err(|e| EngineError::Io {
                    op: "mkdir",
                    path: escape_display(&dest.path),
                    source: e,
                })?;
                ctx.stats.disk_mkdirs.fetch_add(1, Ordering::Relaxed);
                let fd = open_dir_at(parent_fd.as_fd(), &name).map_err(|e| EngineError::Io {
                    op: "open",
                    path: escape_display(&dest.path),
                    source: e,
                })?;
                let dt = DirTable::new(fd, false);
                dt.set_root_meta(begin_root);
                (dt, None, false)
            }
        }
        DestTarget::SingleFileTarget { parent_fd, name } => {
            let dt = DirTable::new(parent_fd, true);
            (dt, Some(name), false)
        }
    };

    let fs_caps = if ctx.options.dry_run || root_virtual_absent {
        FsCaps::default()
    } else {
        ctx.fs.probe(dir_table.root_fd.as_fd()).unwrap_or_default()
    };

    let dir_table = Arc::new(dir_table);
    let id_map = Arc::new(id_map);
    let installed_shared = Arc::new(Mutex::new(HashMap::new()));
    let mut seen_ids: HashSet<FileId> = HashSet::new();
    seen_ids.insert(FileId(0));

    let mut compared_dirs: HashSet<FileId> = HashSet::new();
    // Gated child listings waiting for their parent directory to be compared
    let mut gated: HashMap<FileId, Vec<DirListing>> = HashMap::new();
    // Accumulated entries for a directory that spans multiple DirListing frames
    let mut partial_dir_entries: HashMap<FileId, Vec<(FileId, Entry)>> = HashMap::new();

    let mut pending_deletes: Vec<PendingDelete> = Vec::new();
    let mut pending_hard_links: Vec<PendingHardLink> = Vec::new();
    let mut dir_order: Vec<FileId> = vec![FileId(0)];
    let mut list_end: Option<ListEnd> = None;
    let mut seen_scanned_entries: u64 = 0;
    let mut seen_scanned_bytes: u64 = 0;

    let (job_tx, job_rx) = mpsc::channel::<FileTransferJob>(128);
    let transfer_handle = if ctx.options.dry_run {
        drop(job_rx);
        None
    } else {
        let transfer_ctx = ctx.clone();
        let transfer_dirs = dir_table.clone();
        let transfer_ids = id_map.clone();
        let sig_meter = sig_meter.clone();
        let apply_meter = apply_meter.clone();
        let installed = installed_shared.clone();
        Some(tokio::spawn(async move {
            execute_transfers_streaming(
                transfer_ctx,
                transfer_dirs,
                transfer_ids,
                job_rx,
                sig_meter,
                apply_meter,
                installed,
            )
            .await
        }))
    };

    let compare_t0 = Instant::now();

    loop {
        if ctx.cancel.is_cancelled() {
            return Err(EngineError::Canceled);
        }
        let next_frame = if let Some(f) = deferred_frames.pop_front() {
            Some(Ok(f))
        } else {
            tokio::select! {
                biased;
                _ = ctx.cancel.cancelled() => return Err(EngineError::Canceled),
                res = frame_rx.recv() => res,
            }
        };
        let Some(item) = next_frame else {
            break;
        };
        let frame = item?;
        match frame {
            ListFrame::Begin { .. } => {
                return Err(EngineError::Protocol("duplicate Begin frame".into()));
            }
            ListFrame::IdMap { users, groups } => {
                if let Ok(mut map) = id_map.users.write() {
                    for (u, n) in users {
                        map.insert(u, n);
                    }
                }
                if let Ok(mut map) = id_map.groups.write() {
                    for (g, n) in groups {
                        map.insert(g, n);
                    }
                }
            }
            ListFrame::SourceError { dir, name, message } => {
                let p = dir_table.full_rel_path(dir, &name);
                ctx.stats
                    .record_error(format!("{}: {message}", escape_display(&p)));
                ctx.events.counters.errors.fetch_add(1, Ordering::Relaxed);
                ctx.events.emit(Event::Error {
                    path: Some(p),
                    code: ErrorCode::SourceIo,
                    message,
                });
            }
            ListFrame::Dir(mut listing) => {
                validate_listing(&listing, &dir_table, &mut seen_ids)?;
                for entry in &mut listing.entries {
                    if ctx.receive_policy.sanitize_entry(entry) {
                        let path = dir_table.full_rel_path(listing.dir, &entry.name);
                        emit_policy_warning(
                            &ctx,
                            Some(path),
                            "restricted file metadata from sender",
                        );
                    }
                }
                // Gate child listings until their parent directory is compared (root FileId(0) is always ready).
                let parent_ready = listing.dir == FileId(0) || compared_dirs.contains(&listing.dir);
                if !parent_ready {
                    gated.entry(listing.dir).or_default().push(listing);
                    continue;
                }
                let mut ready_queue = VecDeque::new();
                ready_queue.push_back(listing);
                while let Some(dl) = ready_queue.pop_front() {
                    let dir_id = dl.dir;
                    let is_last = dl.last;
                    let acc = partial_dir_entries.entry(dir_id).or_default();
                    let mut batch_entries = 0u64;
                    let mut batch_bytes = 0u64;
                    for (i, e) in dl.entries.into_iter().enumerate() {
                        batch_entries += 1;
                        if e.kind == EntryKind::File {
                            batch_bytes = batch_bytes.saturating_add(e.size);
                        }
                        acc.push((FileId(dl.first.0 + i as u64), e));
                    }
                    if batch_entries > 0 {
                        seen_scanned_entries = seen_scanned_entries.saturating_add(batch_entries);
                        ctx.events
                            .counters
                            .scanned_entries
                            .fetch_max(seen_scanned_entries, Ordering::Relaxed);
                    }
                    if batch_bytes > 0 {
                        seen_scanned_bytes = seen_scanned_bytes.saturating_add(batch_bytes);
                        ctx.events
                            .counters
                            .scanned_bytes
                            .fetch_max(seen_scanned_bytes, Ordering::Relaxed);
                    }
                    if !is_last {
                        continue;
                    }
                    let entries = partial_dir_entries.remove(&dir_id).unwrap_or_default();
                    let new_dirs = compare_directory(
                        &ctx,
                        &dir_table,
                        &id_map,
                        &filters,
                        fs_caps,
                        dir_id,
                        entries,
                        if dir_id == FileId(0) {
                            rename_override.as_deref()
                        } else {
                            None
                        },
                        &compare_meter,
                        &job_tx,
                        &mut pending_deletes,
                        &mut pending_hard_links,
                        &installed_shared,
                    )
                    .await?;
                    for nd in new_dirs {
                        compared_dirs.insert(nd);
                        dir_order.push(nd);
                        if let Some(waiting) = gated.remove(&nd) {
                            for w in waiting {
                                ready_queue.push_back(w);
                            }
                        }
                    }
                }
            }
            ListFrame::End(end) => {
                list_end = Some(end);
                break;
            }
        }
    }

    let Some(list_end) = list_end else {
        return Err(EngineError::Protocol(
            "list stream ended without End frame".into(),
        ));
    };
    if !gated.is_empty() {
        return Err(EngineError::Protocol(
            "list contained directory listings whose parent never arrived".into(),
        ));
    }

    ctx.stats
        .phase_compare_us
        .store(compare_t0.elapsed().as_micros() as u64, Ordering::Relaxed);
    ctx.events.counters.scan_done.store(true, Ordering::Relaxed);
    ctx.events
        .counters
        .scanned_bytes
        .store(list_end.bytes, Ordering::Relaxed);

    // Join list decoder & pump.
    let _ = dec_handle.await;
    let _ = list_pump.await;

    // Close the bounded job queue; the scheduler drains any final partial batch.
    drop(job_tx);
    if let Some(handle) = transfer_handle {
        let transfer_us = handle
            .await
            .map_err(|e| EngineError::Protocol(format!("transfer scheduler panic: {e}")))??;
        ctx.stats
            .phase_transfer_us
            .store(transfer_us, Ordering::Relaxed);
    }

    // Create deferred hard links now that target files have been installed.
    if !ctx.options.dry_run && !pending_hard_links.is_empty() {
        let installed = installed_shared
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        for hl in pending_hard_links {
            if let Some(target) = installed.get(&hl.target_id)
                && let (Ok(target_dir), Ok(dst_dir)) = (
                    dir_table.open_dir_fd(target.dir_id),
                    dir_table.open_dir_fd(hl.dir_id),
                )
            {
                let tmp = temp_name_for(&hl.name);
                match link_at(target_dir.as_fd(), &target.name, dst_dir.as_fd(), &tmp)
                    .and_then(|()| rename_at(dst_dir.as_fd(), &tmp, dst_dir.as_fd(), &hl.name))
                {
                    Ok(()) => {
                        ctx.stats.disk_renames.fetch_add(1, Ordering::Relaxed);
                        ctx.events.emit(Event::Item(Box::new(Item {
                            path: hl.rel_path,
                            kind: EntryKind::File,
                            change: ItemChange {
                                hard_link: true,
                                new_entry: true,
                                ..Default::default()
                            },
                            link_target: None,
                            mode: None,
                            logical: hl.entry.size,
                            matched: hl.entry.size,
                            literal: 0,
                            elapsed_us: 0,
                            dry_run: false,
                        })));
                    }
                    Err(e) => {
                        let _ = unlink_at(dst_dir.as_fd(), &tmp, false);
                        ctx.stats.record_error(format!(
                            "{}: link failed: {e}",
                            escape_display(&hl.rel_path)
                        ));
                        ctx.events.counters.errors.fetch_add(1, Ordering::Relaxed);
                        ctx.events.emit(Event::Error {
                            path: Some(hl.rel_path),
                            code: ErrorCode::DestIo,
                            message: format!("hard link failed: {e}"),
                        });
                    }
                }
            }
        }
    }

    // Post-transfer deletions (§8.10).
    if ctx.options.delete && !pending_deletes.is_empty() {
        ctx.events.emit(Event::Phase(Phase::Deleting));
        let del_t0 = Instant::now();
        run_deletions(&ctx, &dir_table, list_end.io_errors, pending_deletes);
        ctx.stats
            .phase_delete_us
            .store(del_t0.elapsed().as_micros() as u64, Ordering::Relaxed);
    }

    // Bottom-up directory finalization (§8.7, respecting `protect_root` §13.3).
    if !ctx.options.dry_run {
        ctx.events.emit(Event::Phase(Phase::Finalising));
        let fin_t0 = Instant::now();
        finalise_directories(&ctx, &dir_table, &id_map, &dir_order);
        ctx.stats
            .phase_finalise_us
            .store(fin_t0.elapsed().as_micros() as u64, Ordering::Relaxed);
    }

    ctx.events.emit(Event::Phase(Phase::Done));

    if ctx.cancel.is_cancelled() {
        return Err(EngineError::Canceled);
    }

    Ok(ctx
        .stats
        .build_side_stats(Role::Receiver, &ctx.location, ctx.link.net_stats()))
}

fn decode_list_loop<R: Read>(
    r: &mut R,
    tx: &mpsc::Sender<Result<ListFrame, EngineError>>,
    cancel: &std::sync::atomic::AtomicBool,
) {
    let mut scratch = Vec::new();
    loop {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        match read_frame::<_, ListFrame>(r, &mut scratch) {
            Ok(Some(frame)) => {
                let is_end = matches!(frame, ListFrame::End(_));
                if tx.blocking_send(Ok(frame)).is_err() {
                    break;
                }
                if is_end {
                    break;
                }
            }
            Ok(None) => break,
            Err(e) => {
                let _ = tx.blocking_send(Err(EngineError::Protocol(format!(
                    "malformed list frame: {e}"
                ))));
                break;
            }
        }
    }
}

fn validate_listing(
    dl: &DirListing,
    dir_table: &DirTable,
    seen_ids: &mut HashSet<FileId>,
) -> Result<(), EngineError> {
    if dl.entries.len() > MAX_ENTRIES_PER_LISTING {
        return Err(EngineError::Protocol(
            "DirListing exceeds MAX_ENTRIES_PER_LISTING".into(),
        ));
    }
    let Some(parent_info) = dir_table.dir_info(dl.dir) else {
        return Err(EngineError::Protocol(format!(
            "DirListing for unknown directory FileId({})",
            dl.dir.0
        )));
    };
    if parent_info.depth + 1 > MAX_DEPTH {
        return Err(EngineError::Protocol(
            "directory depth exceeds MAX_DEPTH".into(),
        ));
    }
    for (i, e) in dl.entries.iter().enumerate() {
        let fid = FileId(dl.first.0 + i as u64);
        if fid == FileId(0) || !seen_ids.insert(fid) {
            return Err(EngineError::Protocol(format!(
                "duplicate or reserved FileId({})",
                fid.0
            )));
        }
        validate_name(&e.name).map_err(|err| EngineError::Protocol(err.to_string()))?;
        if let Some(ext) = &e.extra {
            if let Some(ref target) = ext.link_target
                && target.len() > MAX_SYMLINK_TARGET
            {
                return Err(EngineError::Protocol("symlink target too long".into()));
            }
            if ext.xattrs.len() > MAX_XATTR_NAMES {
                return Err(EngineError::Protocol("too many xattrs".into()));
            }
            let xbytes: usize = ext.xattrs.iter().map(|(k, v)| k.len() + v.len()).sum();
            if xbytes > MAX_XATTRS_BYTES {
                return Err(EngineError::Protocol("xattrs too large".into()));
            }
            if let Some(hl) = ext.hard_link_to
                && !seen_ids.contains(&hl)
            {
                return Err(EngineError::Protocol(
                    "hard_link_to refers to unknown FileId".into(),
                ));
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn compare_directory(
    ctx: &SessionCtx,
    dir_table: &DirTable,
    id_map: &RemoteIdMap,
    filters: &FilterSet,
    fs_caps: FsCaps,
    dir_id: FileId,
    source_entries: Vec<(FileId, Entry)>,
    rename_override: Option<&[u8]>,
    compare_meter: &StageMeter,
    job_tx: &mpsc::Sender<FileTransferJob>,
    pending_deletes: &mut Vec<PendingDelete>,
    pending_hard_links: &mut Vec<PendingHardLink>,
    installed_map: &Arc<Mutex<HashMap<FileId, InstalledEntry>>>,
) -> Result<Vec<FileId>, EngineError> {
    let dir_info = dir_table.dir_info(dir_id);
    let dir_virtual = dir_info.as_ref().map(|d| d.virtual_absent).unwrap_or(false);
    let dir_depth = dir_info.as_ref().map(|d| d.depth).unwrap_or(0);

    let dir_fd = if dir_virtual {
        None
    } else {
        let rel_path = dir_info
            .as_ref()
            .map(|info| info.rel_path.clone())
            .unwrap_or_default();
        Some(dir_table.open_dir_fd(dir_id).map_err(|e| EngineError::Io {
            op: "open",
            path: escape_display(&rel_path),
            source: e,
        })?)
    };

    // Read existing destination directory entries.
    let mut dest_raw = Vec::new();
    if let Some(ref fd) = dir_fd
        && let Err(e) = ctx
            .fs
            .read_dir_parallel(fd.as_fd(), &mut dest_raw, ctx.tuning.io_threads)
    {
        let p = dir_table
            .dir_info(dir_id)
            .map(|d| d.rel_path.clone())
            .unwrap_or_default();
        ctx.stats
            .record_error(format!("{}: readdir failed: {e}", escape_display(&p)));
        ctx.events.counters.errors.fetch_add(1, Ordering::Relaxed);
        ctx.events.emit(Event::Error {
            path: Some(p),
            code: ErrorCode::DestIo,
            message: e.to_string(),
        });
        return Ok(Vec::new());
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let mut dest_by_key: HashMap<MatchKey, RawEntry> = HashMap::new();
    let mut partials: HashMap<Vec<u8>, RawEntry> = HashMap::new();

    for d in dest_raw {
        if is_temp_name(&d.name) {
            // Remove stale temp files older than 24 h (§8.9).
            if !ctx.options.dry_run
                && now_secs - d.mtime.secs >= STALE_TEMP_AGE_SECS
                && let Some(ref fd) = dir_fd
            {
                let _ = unlink_at(fd.as_fd(), &d.name, false);
                ctx.stats.disk_unlinks.fetch_add(1, Ordering::Relaxed);
            }
            continue;
        }
        if is_partial_name(&d.name) {
            let expired = ctx.receive_policy.max_partial_age.is_some_and(|age| {
                now_secs.saturating_sub(d.mtime.secs) > age.as_secs().min(i64::MAX as u64) as i64
            });
            if expired {
                if !ctx.options.dry_run
                    && let Some(ref fd) = dir_fd
                    && unlink_at(fd.as_fd(), &d.name, false).is_ok()
                {
                    ctx.stats.disk_unlinks.fetch_add(1, Ordering::Relaxed);
                }
                emit_policy_warning(
                    ctx,
                    Some(dir_table.full_rel_path(dir_id, &d.name)),
                    if ctx.options.dry_run {
                        "would discard expired partial file"
                    } else {
                        "discarded expired partial file"
                    },
                );
                continue;
            }
            partials.insert(d.name.clone(), d);
            continue;
        }
        dest_by_key.insert(match_key(&d.name, fs_caps), d);
    }

    let mut matched_dest_keys: HashSet<MatchKey> = HashSet::new();
    let mut seen_source_keys: HashMap<MatchKey, Vec<u8>> = HashMap::new();
    let mut new_child_dirs: Vec<FileId> = Vec::new();

    let effective_window_ns = ctx
        .options
        .modify_window_ns
        .max(fs_caps.mtime_granularity_ns.saturating_sub(1) as u64);

    for (fid, entry) in source_entries {
        compare_meter.inc_items(1);
        ctx.events
            .counters
            .examined_entries
            .fetch_add(1, Ordering::Relaxed);

        let dest_name = rename_override
            .map(|o| o.to_vec())
            .unwrap_or_else(|| entry.name.clone());
        let rel_path = dir_table.full_rel_path(dir_id, &dest_name);
        let key = match_key(&dest_name, fs_caps);

        // Collision check on case/normalisation-insensitive filesystems (§9.3).
        if let Some(prev) = seen_source_keys.get(&key) {
            let msg = format!(
                "name collision between '{}' and '{}' on destination filesystem",
                escape_display(prev),
                escape_display(&dest_name)
            );
            ctx.stats.record_error(msg.clone());
            ctx.events.counters.errors.fetch_add(1, Ordering::Relaxed);
            ctx.events.emit(Event::Error {
                path: Some(rel_path),
                code: ErrorCode::NameCollision,
                message: msg,
            });
            continue;
        }
        seen_source_keys.insert(key.clone(), dest_name.clone());
        matched_dest_keys.insert(key.clone());

        let existing = dest_by_key.get(&key);

        if ctx.receive_policy.append_only
            && existing.is_some_and(|current| {
                entry.kind != EntryKind::Dir || current.kind != EntryKind::Dir
            })
        {
            ctx.stats.dec_skipped.fetch_add(1, Ordering::Relaxed);
            emit_decision(
                ctx,
                &rel_path,
                entry.kind,
                entry.size,
                Action::Skip,
                Reason::IgnoreExisting,
                None,
            );
            continue;
        }

        // Special files: listed, skipped, reported (§8.4).
        if entry.kind == EntryKind::Special {
            ctx.stats.dec_skipped.fetch_add(1, Ordering::Relaxed);
            ctx.stats.warnings.fetch_add(1, Ordering::Relaxed);
            ctx.events.counters.warnings.fetch_add(1, Ordering::Relaxed);
            emit_decision(
                ctx,
                &rel_path,
                entry.kind,
                0,
                Action::Skip,
                Reason::SpecialSkipped,
                None,
            );
            ctx.events.emit(Event::Warning {
                path: Some(rel_path),
                code: WarnCode::SkippedSpecial,
                message: "skipping special file (device, FIFO, or socket)".into(),
            });
            continue;
        }

        // Size bounds filter for regular files (§8.4).
        if entry.kind == EntryKind::File {
            if let Some(max) = ctx.receive_policy.max_file_size
                && entry.size > max
            {
                ctx.stats.dec_skipped.fetch_add(1, Ordering::Relaxed);
                emit_decision(
                    ctx,
                    &rel_path,
                    entry.kind,
                    entry.size,
                    Action::Skip,
                    Reason::SizeOutOfRange,
                    None,
                );
                continue;
            }
            if let Some(min) = ctx.options.min_size
                && entry.size < min
            {
                ctx.stats.dec_skipped.fetch_add(1, Ordering::Relaxed);
                emit_decision(
                    ctx,
                    &rel_path,
                    entry.kind,
                    entry.size,
                    Action::Skip,
                    Reason::SizeOutOfRange,
                    None,
                );
                continue;
            }
            if let Some(max) = ctx.options.max_size
                && entry.size > max
            {
                ctx.stats.dec_skipped.fetch_add(1, Ordering::Relaxed);
                emit_decision(
                    ctx,
                    &rel_path,
                    entry.kind,
                    entry.size,
                    Action::Skip,
                    Reason::SizeOutOfRange,
                    None,
                );
                continue;
            }
        }

        // Handle directories.
        if entry.kind == EntryKind::Dir {
            if rename_override.is_some() {
                return Err(EngineError::PathError(format!(
                    "{}: not a directory",
                    escape_display(&dest_name)
                )));
            }
            let mut created = false;
            let mut virtual_child = dir_virtual;
            if let Some(d) = existing {
                if d.kind != EntryKind::Dir {
                    if !ctx.options.dry_run
                        && let Some(ref fd) = dir_fd
                    {
                        if let Err(e) = unlink_at(fd.as_fd(), &d.name, false) {
                            record_dest_err(ctx, &rel_path, "unlink", e);
                            continue;
                        }
                        ctx.stats.disk_unlinks.fetch_add(1, Ordering::Relaxed);
                        if let Err(e) = mkdir_at(fd.as_fd(), &dest_name, entry.mode | 0o700) {
                            record_dest_err(ctx, &rel_path, "mkdir", e);
                            continue;
                        }
                        ctx.stats.disk_mkdirs.fetch_add(1, Ordering::Relaxed);
                    }
                    created = true;
                }
            } else {
                if !ctx.options.dry_run
                    && let Some(ref fd) = dir_fd
                {
                    if let Err(e) = mkdir_at(fd.as_fd(), &dest_name, entry.mode | 0o700) {
                        record_dest_err(ctx, &rel_path, "mkdir", e);
                        continue;
                    }
                    ctx.stats.disk_mkdirs.fetch_add(1, Ordering::Relaxed);
                } else {
                    virtual_child = true;
                }
                created = true;
            }

            let actual_name = existing
                .filter(|d| d.kind == EntryKind::Dir)
                .map(|d| d.name.clone())
                .unwrap_or_else(|| dest_name.clone());

            dir_table.insert_dir(
                fid,
                DirInfo {
                    parent: Some(dir_id),
                    name: actual_name,
                    rel_path: rel_path.clone(),
                    depth: dir_depth + 1,
                    meta: Some(entry.clone()),
                    virtual_absent: virtual_child,
                    protected: false,
                },
            );
            new_child_dirs.push(fid);

            if created {
                emit_decision(
                    ctx,
                    &rel_path,
                    EntryKind::Dir,
                    0,
                    Action::Mkdir,
                    Reason::New,
                    None,
                );
                ctx.events.emit(Event::Item(Box::new(Item {
                    path: rel_path,
                    kind: EntryKind::Dir,
                    change: ItemChange {
                        local_change: true,
                        new_entry: true,
                        ..Default::default()
                    },
                    link_target: None,
                    mode: None,
                    logical: 0,
                    matched: 0,
                    literal: 0,
                    elapsed_us: 0,
                    dry_run: ctx.options.dry_run,
                })));
            } else {
                emit_decision(
                    ctx,
                    &rel_path,
                    EntryKind::Dir,
                    0,
                    Action::UpToDate,
                    Reason::Same,
                    None,
                );
            }
            continue;
        }

        // Handle symlinks.
        if entry.kind == EntryKind::Symlink {
            let target = entry
                .extra
                .as_ref()
                .and_then(|ex| ex.link_target.as_deref())
                .unwrap_or(b"");
            let rejected = match ctx.receive_policy.symlinks {
                crate::SymlinkPolicy::Keep => false,
                crate::SymlinkPolicy::Safe => {
                    !ctx.receive_policy.symlink_is_safe(target, &rel_path)
                }
                crate::SymlinkPolicy::Refuse => true,
            };
            if rejected {
                ctx.stats.dec_skipped.fetch_add(1, Ordering::Relaxed);
                emit_decision(
                    ctx,
                    &rel_path,
                    EntryKind::Symlink,
                    0,
                    Action::Skip,
                    Reason::SymlinkSkipped,
                    None,
                );
                emit_policy_warning(
                    ctx,
                    Some(rel_path),
                    "symbolic link rejected by receiver policy",
                );
                continue;
            }
            if ctx.options.ignore_existing && existing.is_some() {
                ctx.stats.dec_skipped.fetch_add(1, Ordering::Relaxed);
                emit_decision(
                    ctx,
                    &rel_path,
                    EntryKind::Symlink,
                    0,
                    Action::Skip,
                    Reason::IgnoreExisting,
                    None,
                );
                continue;
            }
            if ctx.options.existing_only && existing.is_none() {
                ctx.stats.dec_skipped.fetch_add(1, Ordering::Relaxed);
                emit_decision(
                    ctx,
                    &rel_path,
                    EntryKind::Symlink,
                    0,
                    Action::Skip,
                    Reason::ExistingOnly,
                    None,
                );
                continue;
            }
            let same_link = existing
                .filter(|d| d.kind == EntryKind::Symlink)
                .and_then(|d| {
                    dir_fd
                        .as_ref()
                        .and_then(|fd| readlink_at(fd.as_fd(), &d.name).ok())
                })
                .map(|cur| cur.as_slice() == target)
                .unwrap_or(false);

            if same_link {
                if !ctx.options.dry_run
                    && ctx.options.preserve.times
                    && let Some(ref fd) = dir_fd
                    && let Some(d) = existing
                {
                    let _ = utimens_at_nofollow(fd.as_fd(), &d.name, entry.mtime);
                }
                emit_decision(
                    ctx,
                    &rel_path,
                    EntryKind::Symlink,
                    0,
                    Action::UpToDate,
                    Reason::Same,
                    None,
                );
                continue;
            }

            emit_decision(
                ctx,
                &rel_path,
                EntryKind::Symlink,
                0,
                Action::Symlink,
                if existing.is_some() {
                    Reason::KindDiffers
                } else {
                    Reason::New
                },
                None,
            );
            if !ctx.options.dry_run
                && let Some(ref fd) = dir_fd
            {
                if let Some(d) = existing
                    && d.kind == EntryKind::Dir
                {
                    if ctx.options.delete {
                        let root_dev = fstat(fd.as_fd()).map(|s| s.dev).unwrap_or(0);
                        let (mut df, mut dd) = (0, 0);
                        if let Err(e) =
                            remove_dir_tree(fd.as_fd(), &d.name, root_dev, &mut df, &mut dd)
                        {
                            record_dest_err(ctx, &rel_path, "rmdir", e);
                            continue;
                        }
                    } else if unlink_at(fd.as_fd(), &d.name, true).is_err() {
                        ctx.stats.record_error(format!(
                            "{}: cannot replace non-empty directory without --delete",
                            escape_display(&rel_path)
                        ));
                        ctx.events.counters.errors.fetch_add(1, Ordering::Relaxed);
                        ctx.events.emit(Event::Error {
                            path: Some(rel_path),
                            code: ErrorCode::NonEmptyDirWithoutDelete,
                            message: "cannot replace non-empty directory without --delete".into(),
                        });
                        continue;
                    }
                }
                let tmp = temp_name_for(&dest_name);
                if let Err(e) = symlink_at(target, fd.as_fd(), &tmp)
                    .and_then(|()| rename_at(fd.as_fd(), &tmp, fd.as_fd(), &dest_name))
                {
                    let _ = unlink_at(fd.as_fd(), &tmp, false);
                    record_dest_err(ctx, &rel_path, "symlink", e);
                    continue;
                }
                ctx.stats.disk_renames.fetch_add(1, Ordering::Relaxed);
                if ctx.options.preserve.times {
                    let _ = utimens_at_nofollow(fd.as_fd(), &dest_name, entry.mtime);
                }
                if ctx.receive_policy.force_uid.is_some()
                    || ctx.receive_policy.force_gid.is_some()
                    || ctx.options.preserve.owner
                    || ctx.options.preserve.group
                {
                    let uid = (ctx.receive_policy.force_uid.is_some()
                        || ctx.options.preserve.owner)
                        .then(|| id_map.resolve_uid(entry.uid, ctx.options.numeric_ids));
                    let gid = (ctx.receive_policy.force_gid.is_some()
                        || ctx.options.preserve.group)
                        .then(|| id_map.resolve_gid(entry.gid, ctx.options.numeric_ids));
                    let _ = lchown_at(fd.as_fd(), &dest_name, uid, gid);
                }
            }
            ctx.events.emit(Event::Item(Box::new(Item {
                path: rel_path,
                kind: EntryKind::Symlink,
                change: ItemChange {
                    local_change: true,
                    new_entry: existing.is_none(),
                    ..Default::default()
                },
                link_target: Some(target.to_vec()),
                mode: None,
                logical: 0,
                matched: 0,
                literal: 0,
                elapsed_us: 0,
                dry_run: ctx.options.dry_run,
            })));
            continue;
        }

        // Regular files: check modifiers first (§8.4).
        if ctx.options.ignore_existing && existing.is_some() {
            ctx.stats.dec_skipped.fetch_add(1, Ordering::Relaxed);
            emit_decision(
                ctx,
                &rel_path,
                EntryKind::File,
                entry.size,
                Action::Skip,
                Reason::IgnoreExisting,
                None,
            );
            continue;
        }
        if ctx.options.existing_only && existing.is_none() {
            ctx.stats.dec_skipped.fetch_add(1, Ordering::Relaxed);
            emit_decision(
                ctx,
                &rel_path,
                EntryKind::File,
                entry.size,
                Action::Skip,
                Reason::ExistingOnly,
                None,
            );
            continue;
        }
        if ctx.options.update_only
            && let Some(d) = existing
            && d.kind == EntryKind::File
            && d.mtime > entry.mtime
        {
            ctx.stats.dec_skipped.fetch_add(1, Ordering::Relaxed);
            emit_decision(
                ctx,
                &rel_path,
                EntryKind::File,
                entry.size,
                Action::Skip,
                Reason::NewerOnDest,
                None,
            );
            continue;
        }

        // Hard link?
        if ctx.options.preserve.hard_links
            && let Some(target_id) = entry.extra.as_ref().and_then(|ex| ex.hard_link_to)
        {
            emit_decision(
                ctx,
                &rel_path,
                EntryKind::File,
                entry.size,
                Action::HardLink,
                Reason::New,
                None,
            );
            pending_hard_links.push(PendingHardLink {
                dir_id,
                name: dest_name,
                rel_path,
                target_id,
                entry,
            });
            continue;
        }

        // Check for existing partial file.
        let part_candidate = partial_name_for(&dest_name);
        let has_partial = partials.remove(&part_candidate).is_some();

        // Replace non-file destination entry if needed.
        if let Some(d) = existing
            && d.kind == EntryKind::Dir
            && !ctx.options.dry_run
            && let Some(ref fd) = dir_fd
        {
            if ctx.options.delete {
                let root_dev = fstat(fd.as_fd()).map(|s| s.dev).unwrap_or(0);
                let (mut df, mut dd) = (0, 0);
                if let Err(e) = remove_dir_tree(fd.as_fd(), &d.name, root_dev, &mut df, &mut dd) {
                    record_dest_err(ctx, &rel_path, "rmdir", e);
                    continue;
                }
            } else if unlink_at(fd.as_fd(), &d.name, true).is_err() {
                ctx.stats.record_error(format!(
                    "{}: cannot replace non-empty directory without --delete",
                    escape_display(&rel_path)
                ));
                ctx.events.counters.errors.fetch_add(1, Ordering::Relaxed);
                ctx.events.emit(Event::Error {
                    path: Some(rel_path),
                    code: ErrorCode::NonEmptyDirWithoutDelete,
                    message: "cannot replace non-empty directory without --delete".into(),
                });
                continue;
            }
        }

        let existing_file = existing.filter(|d| d.kind == EntryKind::File);

        // Quick-check / size-only / checksum comparison.
        if let Some(d) = existing_file {
            let same_size = d.size == entry.size;
            let same_mtime = d.mtime.diff_ns(entry.mtime) <= effective_window_ns as u128;
            let up_to_date = match ctx.options.compare {
                CompareMode::QuickCheck => same_size && same_mtime,
                CompareMode::SizeOnly => same_size,
                CompareMode::Checksum => false,
            };

            if up_to_date {
                ctx.stats
                    .dec_up_to_date_files
                    .fetch_add(1, Ordering::Relaxed);
                ctx.stats
                    .dec_up_to_date_bytes
                    .fetch_add(entry.size, Ordering::Relaxed);
                ctx.events
                    .counters
                    .up_to_date_files
                    .fetch_add(1, Ordering::Relaxed);
                ctx.events
                    .counters
                    .up_to_date_bytes
                    .fetch_add(entry.size, Ordering::Relaxed);

                if let Ok(mut installed) = installed_map.lock() {
                    installed.insert(
                        fid,
                        InstalledEntry {
                            dir_id,
                            name: dest_name.clone(),
                        },
                    );
                }

                // Check metadata-only updates
                let change = check_and_apply_meta_only(
                    ctx,
                    dir_fd.as_ref().map(|f| f.as_fd()),
                    &d.name,
                    d,
                    &entry,
                    id_map,
                );
                if let Some(ch) = change {
                    ctx.stats.dec_meta_only.fetch_add(1, Ordering::Relaxed);
                    emit_decision(
                        ctx,
                        &rel_path,
                        EntryKind::File,
                        entry.size,
                        Action::MetaOnly,
                        Reason::MetaDiffers,
                        None,
                    );
                    ctx.events.emit(Event::Item(Box::new(Item {
                        path: rel_path,
                        kind: EntryKind::File,
                        change: ch,
                        link_target: None,
                        mode: None,
                        logical: entry.size,
                        matched: 0,
                        literal: 0,
                        elapsed_us: 0,
                        dry_run: ctx.options.dry_run,
                    })));
                } else {
                    emit_decision(
                        ctx,
                        &rel_path,
                        EntryKind::File,
                        entry.size,
                        Action::UpToDate,
                        Reason::Same,
                        None,
                    );
                }
                continue;
            }
        }

        // Needs transfer! Decide Batch vs Delta vs Whole (§8.4, §8.5).
        let is_new = existing_file.is_none();
        if is_new {
            ctx.stats.dec_new.fetch_add(1, Ordering::Relaxed);
        } else {
            ctx.stats.dec_changed.fetch_add(1, Ordering::Relaxed);
        }

        let has_basis = existing_file.is_some() || has_partial;
        let use_delta = has_basis
            && !ctx.options.whole_file
            && (entry.size >= DELTA_MIN_SIZE
                || has_partial
                || (ctx.options.compare == CompareMode::Checksum
                    && entry.size > SMALL_FILE_THRESHOLD));

        let (mode, checksum_have) = if entry.size <= SMALL_FILE_THRESHOLD && !has_partial {
            let have = if ctx.options.compare == CompareMode::Checksum
                && !ctx.options.dry_run
                && let Some(d) = existing_file
                && let Some(ref fd) = dir_fd
                && let Ok(mut f) = open_file_ro(fd.as_fd(), &d.name)
            {
                let mut buf = Vec::with_capacity(d.size as usize);
                if f.read_to_end(&mut buf).is_ok() {
                    Some(*blake3::hash(&buf).as_bytes())
                } else {
                    None
                }
            } else {
                None
            };
            (TransferMode::Batch, have)
        } else if use_delta {
            (TransferMode::Delta, None)
        } else {
            (TransferMode::Whole, None)
        };

        let reason = if is_new {
            if has_partial {
                Reason::PartialExists
            } else {
                Reason::New
            }
        } else if ctx.options.compare == CompareMode::Checksum {
            Reason::ChecksumRequested
        } else if existing_file.map(|d| d.size != entry.size).unwrap_or(false) {
            Reason::SizeDiffers
        } else {
            Reason::MtimeDiffers
        };
        let action = match mode {
            TransferMode::Batch => Action::Batch,
            TransferMode::Whole => Action::Whole,
            TransferMode::Delta => Action::Delta,
        };
        emit_decision(
            ctx,
            &rel_path,
            EntryKind::File,
            entry.size,
            action,
            reason,
            None,
        );

        if ctx.options.dry_run {
            ctx.stats.xfer_files.fetch_add(1, Ordering::Relaxed);
            ctx.stats
                .xfer_logical_bytes
                .fetch_add(entry.size, Ordering::Relaxed);
            ctx.stats
                .xfer_literal_bytes
                .fetch_add(entry.size, Ordering::Relaxed);
            ctx.events.emit(Event::Item(Box::new(Item {
                path: rel_path,
                kind: EntryKind::File,
                change: ItemChange {
                    sent: true,
                    received: true,
                    new_entry: is_new,
                    size: !is_new && existing_file.map(|d| d.size != entry.size).unwrap_or(true),
                    time: !is_new,
                    ..Default::default()
                },
                link_target: None,
                mode: Some(mode),
                logical: entry.size,
                matched: 0,
                literal: entry.size,
                elapsed_us: 0,
                dry_run: true,
            })));
            continue;
        }

        let target_name = existing_file.map(|d| d.name.clone()).unwrap_or(dest_name);

        let job = FileTransferJob {
            file_id: fid,
            dir_id,
            dest_name: target_name,
            rel_path,
            entry,
            is_new,
            existing_dest_name: existing_file.map(|d| d.name.clone()),
            partial_name: if has_partial {
                Some(part_candidate)
            } else {
                None
            },
            dest_size: existing_file.map(|d| d.size),
            dest_mtime: existing_file.map(|d| d.mtime),
            dest_mode: existing_file.map(|d| d.mode),
            mode,
            checksum_have,
        };
        job_tx.send(job).await.map_err(|_| EngineError::Canceled)?;
    }

    // Stale partial files whose source entry no longer exists (§8.9).
    for (pname, _) in partials {
        if ctx.options.delete {
            if !ctx.options.dry_run
                && let Some(ref fd) = dir_fd
            {
                let _ = unlink_at(fd.as_fd(), &pname, false);
                ctx.stats.disk_unlinks.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            ctx.stats.xfer_partials_left.fetch_add(1, Ordering::Relaxed);
        }
    }

    // Collect extraneous destination entries for `--delete` (skip when single-file rename mode!).
    if ctx.options.delete && !ctx.receive_policy.append_only && rename_override.is_none() {
        for (k, d) in dest_by_key {
            if matched_dest_keys.contains(&k) || is_reserved_name(&d.name) {
                continue;
            }
            let rel_path = dir_table.full_rel_path(dir_id, &d.name);
            let is_dir = d.kind == EntryKind::Dir;
            // Excluded entries are protected unless --delete-excluded (§8.10).
            if !ctx.options.delete_excluded && !filters.is_included(&rel_path, is_dir) {
                continue;
            }
            pending_deletes.push(PendingDelete {
                dir_id,
                name: d.name,
                rel_path,
                kind: d.kind,
            });
        }
    }

    Ok(new_child_dirs)
}

fn check_and_apply_meta_only(
    ctx: &SessionCtx,
    dir_fd: Option<BorrowedFd<'_>>,
    name: &[u8],
    dest: &RawEntry,
    src: &Entry,
    id_map: &RemoteIdMap,
) -> Option<ItemChange> {
    let mut ch = ItemChange::default();
    let mut need_perms = false;
    let mut need_owner = false;
    let mut need_group = false;
    let mut need_xattrs = false;

    if ctx.options.preserve.perms && dest.mode != src.mode {
        ch.perms = true;
        need_perms = true;
    }
    let want_uid = if ctx.receive_policy.force_uid.is_some() || ctx.options.preserve.owner {
        let u = id_map.resolve_uid(src.uid, ctx.options.numeric_ids);
        if u != dest.uid {
            ch.owner = true;
            need_owner = true;
        }
        Some(u)
    } else {
        None
    };
    let want_gid = if ctx.receive_policy.force_gid.is_some() || ctx.options.preserve.group {
        let g = id_map.resolve_gid(src.gid, ctx.options.numeric_ids);
        if g != dest.gid {
            ch.group = true;
            need_group = true;
        }
        Some(g)
    } else {
        None
    };
    let src_xattrs = src
        .extra
        .as_ref()
        .map(|e| e.xattrs.as_slice())
        .unwrap_or(&[]);
    if ctx.options.preserve.xattrs && !src_xattrs.is_empty() {
        ch.xattrs = true;
        need_xattrs = true;
    }

    if !need_perms && !need_owner && !need_group && !need_xattrs {
        return None;
    }

    if !ctx.options.dry_run
        && let Some(dfd) = dir_fd
        && let Ok(file) = open_file_ro(dfd, name)
    {
        if need_owner || need_group {
            let _ = fchown(
                file.as_fd(),
                if need_owner { want_uid } else { None },
                if need_group { want_gid } else { None },
            );
        }
        if need_perms {
            let _ = fchmod(file.as_fd(), src.mode);
        }
        if need_xattrs {
            let _ = ctx.fs.set_xattrs(file.as_fd(), src_xattrs);
        }
    }
    Some(ch)
}

enum TransferWorkUnit {
    Batch(Vec<FileTransferJob>),
    Single(Box<FileTransferJob>),
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_transfer_unit(
    ctx: &SessionCtx,
    dir_table: &Arc<DirTable>,
    id_map: &Arc<RemoteIdMap>,
    semaphore: &Arc<Semaphore>,
    join_set: &mut tokio::task::JoinSet<Result<(), EngineError>>,
    sig_meter: &Arc<StageMeter>,
    apply_meter: &Arc<StageMeter>,
    installed: &Arc<Mutex<HashMap<FileId, InstalledEntry>>>,
    re_request: &Arc<Mutex<Vec<FileTransferJob>>>,
    unit: TransferWorkUnit,
) -> Result<(), EngineError> {
    let permit = tokio::select! {
        biased;
        _ = ctx.cancel.cancelled() => return Err(EngineError::Canceled),
        permit = semaphore.clone().acquire_owned() => permit.map_err(|_| EngineError::Canceled)?,
    };
    let t_ctx = ctx.clone();
    let t_dirs = dir_table.clone();
    let t_ids = id_map.clone();
    let t_sig = sig_meter.clone();
    let t_apply = apply_meter.clone();
    let t_inst = installed.clone();
    let t_rereq = re_request.clone();
    join_set.spawn(async move {
        let _permit = permit;
        match unit {
            TransferWorkUnit::Batch(batch) => {
                t_ctx
                    .stats
                    .xfer_batch_streams
                    .fetch_add(1, Ordering::Relaxed);
                run_batch_transfer(t_ctx, t_dirs, t_ids, batch, t_apply, t_inst, t_rereq).await
            }
            TransferWorkUnit::Single(job) => {
                run_single_transfer(
                    t_ctx, t_dirs, t_ids, *job, t_sig, t_apply, t_inst, t_rereq, 0,
                )
                .await
            }
        }
    });
    Ok(())
}

fn check_transfer_result(
    result: Result<Result<(), EngineError>, tokio::task::JoinError>,
) -> Result<(), EngineError> {
    match result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(error),
        Err(error) => Err(EngineError::Protocol(format!(
            "transfer worker panic: {error}"
        ))),
    }
}

async fn execute_transfers_streaming(
    ctx: SessionCtx,
    dir_table: Arc<DirTable>,
    id_map: Arc<RemoteIdMap>,
    mut jobs: mpsc::Receiver<FileTransferJob>,
    sig_meter: Arc<StageMeter>,
    apply_meter: Arc<StageMeter>,
    installed: Arc<Mutex<HashMap<FileId, InstalledEntry>>>,
) -> Result<u64, EngineError> {
    let concurrency = (ctx.options.jobs.min(ctx.tuning.max_transfer_streams)).max(1) as usize;
    let semaphore = Arc::new(Semaphore::new(concurrency));
    let mut join_set = tokio::task::JoinSet::new();
    let re_request: Arc<Mutex<Vec<FileTransferJob>>> = Arc::new(Mutex::new(Vec::new()));
    let mut batch = Vec::new();
    let mut batch_bytes = 0u64;
    let mut batch_deadline: Option<tokio::time::Instant> = None;
    let mut channel_closed = false;
    let mut first_transfer: Option<Instant> = None;

    loop {
        if let Some(result) = join_set.try_join_next() {
            check_transfer_result(result)?;
            continue;
        }
        if channel_closed && batch.is_empty() {
            break;
        }

        let next = if batch.is_empty() || channel_closed {
            tokio::select! {
                biased;
                _ = ctx.cancel.cancelled() => return Err(EngineError::Canceled),
                result = join_set.join_next(), if !join_set.is_empty() => {
                    check_transfer_result(result.ok_or(EngineError::Canceled)?)?;
                    continue;
                }
                job = jobs.recv(), if !channel_closed => job,
                else => None,
            }
        } else {
            let flush_at = batch_deadline
                .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_millis(50));
            tokio::select! {
                biased;
                _ = ctx.cancel.cancelled() => return Err(EngineError::Canceled),
                result = join_set.join_next(), if !join_set.is_empty() => {
                    check_transfer_result(result.ok_or(EngineError::Canceled)?)?;
                    continue;
                }
                job = jobs.recv(), if !channel_closed => job,
                _ = tokio::time::sleep_until(flush_at) => {
                    let pending = std::mem::take(&mut batch);
                    batch_bytes = 0;
                    batch_deadline = None;
                    dispatch_transfer_unit(
                        &ctx, &dir_table, &id_map, &semaphore, &mut join_set,
                        &sig_meter, &apply_meter, &installed, &re_request,
                        TransferWorkUnit::Batch(pending),
                    ).await?;
                    continue;
                }
                else => None,
            }
        };

        let Some(job) = next else {
            if !channel_closed {
                channel_closed = true;
            }
            if !batch.is_empty() {
                let pending = std::mem::take(&mut batch);
                batch_bytes = 0;
                batch_deadline = None;
                dispatch_transfer_unit(
                    &ctx,
                    &dir_table,
                    &id_map,
                    &semaphore,
                    &mut join_set,
                    &sig_meter,
                    &apply_meter,
                    &installed,
                    &re_request,
                    TransferWorkUnit::Batch(pending),
                )
                .await?;
            }
            continue;
        };

        if first_transfer.is_none() {
            first_transfer = Some(Instant::now());
            if !ctx.events.counters.scan_done.load(Ordering::Relaxed) {
                ctx.events
                    .counters
                    .early_transfer_starts
                    .fetch_add(1, Ordering::Relaxed);
            }
            ctx.events.emit(Event::Phase(Phase::Transferring));
        }
        if job.mode == TransferMode::Batch {
            if !batch.is_empty()
                && (batch.len() >= BATCH_MAX_FILES
                    || batch_bytes.saturating_add(job.entry.size) > BATCH_MAX_BYTES)
            {
                let pending = std::mem::take(&mut batch);
                batch_bytes = 0;
                batch_deadline = None;
                dispatch_transfer_unit(
                    &ctx,
                    &dir_table,
                    &id_map,
                    &semaphore,
                    &mut join_set,
                    &sig_meter,
                    &apply_meter,
                    &installed,
                    &re_request,
                    TransferWorkUnit::Batch(pending),
                )
                .await?;
            }
            if batch.is_empty() {
                batch_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(50));
            }
            batch_bytes = batch_bytes.saturating_add(job.entry.size);
            batch.push(job);
            if batch.len() >= BATCH_MAX_FILES || batch_bytes >= BATCH_MAX_BYTES {
                let pending = std::mem::take(&mut batch);
                batch_bytes = 0;
                batch_deadline = None;
                dispatch_transfer_unit(
                    &ctx,
                    &dir_table,
                    &id_map,
                    &semaphore,
                    &mut join_set,
                    &sig_meter,
                    &apply_meter,
                    &installed,
                    &re_request,
                    TransferWorkUnit::Batch(pending),
                )
                .await?;
            }
        } else {
            if !batch.is_empty() {
                let pending = std::mem::take(&mut batch);
                batch_bytes = 0;
                batch_deadline = None;
                dispatch_transfer_unit(
                    &ctx,
                    &dir_table,
                    &id_map,
                    &semaphore,
                    &mut join_set,
                    &sig_meter,
                    &apply_meter,
                    &installed,
                    &re_request,
                    TransferWorkUnit::Batch(pending),
                )
                .await?;
            }
            dispatch_transfer_unit(
                &ctx,
                &dir_table,
                &id_map,
                &semaphore,
                &mut join_set,
                &sig_meter,
                &apply_meter,
                &installed,
                &re_request,
                TransferWorkUnit::Single(Box::new(job)),
            )
            .await?;
        }
    }

    while let Some(result) = join_set.join_next().await {
        check_transfer_result(result)?;
    }

    let mut retries = re_request
        .lock()
        .map(|mut guard| std::mem::take(&mut *guard))
        .unwrap_or_default();
    for mut job in retries.drain(..) {
        if ctx.cancel.is_cancelled() {
            return Err(EngineError::Canceled);
        }
        job.mode = TransferMode::Whole;
        run_single_transfer(
            ctx.clone(),
            dir_table.clone(),
            id_map.clone(),
            job,
            sig_meter.clone(),
            apply_meter.clone(),
            installed.clone(),
            Arc::new(Mutex::new(Vec::new())),
            1,
        )
        .await?;
    }

    Ok(first_transfer
        .map(|started| started.elapsed().as_micros() as u64)
        .unwrap_or_default())
}

#[allow(clippy::too_many_arguments)]
async fn run_batch_transfer(
    ctx: SessionCtx,
    dir_table: Arc<DirTable>,
    id_map: Arc<RemoteIdMap>,
    batch: Vec<FileTransferJob>,
    apply_meter: Arc<StageMeter>,
    installed: Arc<Mutex<HashMap<FileId, InstalledEntry>>>,
    re_request: Arc<Mutex<Vec<FileTransferJob>>>,
) -> Result<(), EngineError> {
    let total_size: u64 = batch.iter().map(|j| j.entry.size).sum();
    let count = batch.len() as u32;
    let active_guard = ctx.events.counters.start_active(
        format!("{count} small files").into_bytes(),
        total_size,
        TransferMode::Batch,
        count,
    );

    let (mut send_s, mut recv_s) = ctx.link.open_bi().await.map_err(EngineError::Link)?;
    send_s
        .write_all(&[stream_kind::TRANSFER])
        .await
        .map_err(EngineError::Link)?;
    let items: Vec<BatchItem> = batch
        .iter()
        .map(|j| BatchItem {
            file: j.file_id,
            have: j.checksum_have,
        })
        .collect();
    write_frame_async(&mut send_s, &RequestFrame::Batch { files: items })
        .await
        .map_err(EngineError::Link)?;
    write_frame_async(&mut send_s, &RequestFrame::RequestEnd)
        .await
        .map_err(EngineError::Link)?;
    send_s.shutdown().await.map_err(EngineError::Link)?;

    let mut codec_byte = [0u8; 1];
    recv_s
        .read_exact(&mut codec_byte)
        .await
        .map_err(EngineError::Link)?;
    let use_zstd = match codec_byte[0] {
        codec::NONE => false,
        codec::ZSTD => true,
        other => {
            return Err(EngineError::Protocol(format!(
                "unknown transfer codec 0x{other:02x}"
            )));
        }
    };

    let (slab_tx, slab_rx) = mpsc::channel(PUMP_QUEUE);
    let pump = tokio::spawn(async move {
        pump_in(&mut recv_s, slab_tx, PUMP_SLAB)
            .await
            .map_err(EngineError::Link)
    });

    let worker_res = tokio::task::spawn_blocking(move || -> Result<(), EngineError> {
        let cr = ChannelReader::new(slab_rx).with_meter(apply_meter.clone());
        let mut reader: Box<dyn Read> = if use_zstd {
            let mut decoder = zstd::stream::read::Decoder::new(cr)
                .map_err(|e| EngineError::Protocol(e.to_string()))?;
            decoder
                .window_log_max(24)
                .map_err(|e| EngineError::Protocol(e.to_string()))?;
            Box::new(decoder)
        } else {
            Box::new(cr)
        };
        let mut scratch = Vec::new();
        let mut done_bytes = 0u64;

        for job in batch {
            if ctx.cancel.is_cancelled() {
                return Err(EngineError::Canceled);
            }
            let t0 = Instant::now();
            match read_frame::<_, TransferFrame>(&mut reader, &mut scratch)
                .map_err(|e| EngineError::Protocol(e.to_string()))?
            {
                Some(TransferFrame::Unchanged { file }) if file == job.file_id => {
                    ctx.stats
                        .xfer_unchanged_after_check
                        .fetch_add(1, Ordering::Relaxed);
                    ctx.stats
                        .dec_up_to_date_files
                        .fetch_add(1, Ordering::Relaxed);
                    ctx.stats
                        .dec_up_to_date_bytes
                        .fetch_add(job.entry.size, Ordering::Relaxed);
                    ctx.events
                        .counters
                        .up_to_date_files
                        .fetch_add(1, Ordering::Relaxed);
                    ctx.events
                        .counters
                        .up_to_date_bytes
                        .fetch_add(job.entry.size, Ordering::Relaxed);
                    if let Ok(mut g) = installed.lock() {
                        g.insert(
                            job.file_id,
                            InstalledEntry {
                                dir_id: job.dir_id,
                                name: job.dest_name.clone(),
                            },
                        );
                    }
                    done_bytes += job.entry.size;
                    active_guard.set_done(done_bytes);
                }
                Some(TransferFrame::FileError { kind, message, .. }) => {
                    handle_source_file_error(&ctx, &job.rel_path, kind, message);
                }
                Some(TransferFrame::FileHeader { file, size, mtime }) if file == job.file_id => {
                    let res = apply_opened_file(
                        &ctx,
                        &dir_table,
                        &id_map,
                        &job,
                        size,
                        mtime,
                        &mut reader,
                        &mut scratch,
                        None,
                        &[],
                        None,
                    )?;
                    match res {
                        ApplyOutcome::Installed {
                            logical,
                            matched,
                            literal,
                            changed_during_read,
                        } => {
                            record_installed(
                                &ctx,
                                &job,
                                TransferMode::Batch,
                                logical,
                                matched,
                                literal,
                                t0.elapsed(),
                                &installed,
                            );
                            if changed_during_read && let Ok(mut g) = re_request.lock() {
                                g.push(job);
                            }
                            done_bytes += logical;
                            active_guard.set_done(done_bytes);
                        }
                        ApplyOutcome::Unchanged { .. } => {}
                        ApplyOutcome::VerifyFailed => {
                            ctx.stats
                                .xfer_verify_failures
                                .fetch_add(1, Ordering::Relaxed);
                            if let Ok(mut g) = re_request.lock() {
                                g.push(job);
                            }
                        }
                        ApplyOutcome::SourceError(kind, msg) => {
                            handle_source_file_error(&ctx, &job.rel_path, kind, msg);
                        }
                        ApplyOutcome::DestError(e) => {
                            record_dest_err(&ctx, &job.rel_path, "write", e);
                        }
                    }
                    apply_meter.inc_items(1);
                }
                Some(_) => {
                    return Err(EngineError::Protocol(
                        "unexpected frame in batch response".into(),
                    ));
                }
                None => {
                    return Err(EngineError::Protocol("truncated batch response".into()));
                }
            }
        }

        // Expect terminal StreamEnd
        match read_frame::<_, TransferFrame>(&mut reader, &mut scratch)
            .map_err(|e| EngineError::Protocol(e.to_string()))?
        {
            Some(TransferFrame::StreamEnd) => Ok(()),
            _ => Err(EngineError::Protocol(
                "missing StreamEnd after batch".into(),
            )),
        }
    })
    .await
    .map_err(|e| EngineError::Protocol(format!("batch worker panic: {e}")))?;

    let _ = pump.await;
    worker_res
}

#[allow(clippy::too_many_arguments)]
async fn run_single_transfer(
    ctx: SessionCtx,
    dir_table: Arc<DirTable>,
    id_map: Arc<RemoteIdMap>,
    mut job: FileTransferJob,
    sig_meter: Arc<StageMeter>,
    apply_meter: Arc<StageMeter>,
    installed: Arc<Mutex<HashMap<FileId, InstalledEntry>>>,
    re_request: Arc<Mutex<Vec<FileTransferJob>>>,
    changed_attempt: u8,
) -> Result<(), EngineError> {
    let mut verify_attempt = 0u8;
    loop {
        if ctx.cancel.is_cancelled() {
            return Err(EngineError::Canceled);
        }
        let active_guard = Arc::new(ctx.events.counters.start_active(
            job.rel_path.clone(),
            job.entry.size,
            job.mode,
            1,
        ));
        let t0 = Instant::now();

        if (job.mode == TransferMode::Whole
            || (job.mode == TransferMode::Delta && ctx.options.whole_file))
            && try_local_copy(
                ctx.clone(),
                dir_table.clone(),
                id_map.clone(),
                job.clone(),
                installed.clone(),
                active_guard.clone(),
            )
            .await?
        {
            drop(active_guard);
            return Ok(());
        }

        // Build basis signatures if Delta mode.
        let mut basis_files: Vec<File> = Vec::new();
        let mut basis_index = BasisIndex::default();
        let mut delta_sigs: Vec<(u8, Vec<srsync_proto::ChunkSig>)> = Vec::new();
        let mut delta_params: Option<ChunkParams> = None;

        if job.mode == TransferMode::Delta {
            let dt = dir_table.clone();
            let dir_id = job.dir_id;
            let dest_name = job.existing_dest_name.clone();
            let part_name = job.partial_name.clone();
            let src_size = job.entry.size;
            let fs = ctx.fs.clone();
            let stats = ctx.stats.clone();
            let event_counters = ctx.events.counters.clone();
            let sm = sig_meter.clone();
            let sig_cache = ctx.sig_cache.clone();

            let sig_res = tokio::task::spawn_blocking(move || {
                let params = ChunkParams::for_size(src_size);
                let mut files = Vec::new();
                let mut idx = BasisIndex::default();
                let mut sigs_out = Vec::new();
                if let Ok(dfd) = dt.open_dir_fd(dir_id) {
                    let candidates: Vec<(Vec<u8>, bool)> = dest_name
                        .into_iter()
                        .map(|n| (n, false))
                        .chain(part_name.into_iter().map(|n| (n, true)))
                        .collect();
                    for (name, is_partial) in candidates {
                        if let Ok(f) = open_file_ro(dfd.as_fd(), &name) {
                            fs.advise_sequential(f.as_fd());
                            let t_s = Instant::now();
                            let cached = sig_cache
                                .as_ref()
                                .and_then(|cache| cache.load(&f, params).ok().flatten());
                            let cache_hit = cached.is_some();
                            let signature_result = match cached {
                                Some(signatures) => Ok((0, signatures)),
                                None => build_signature(&f, params),
                            };
                            if let Ok((bytes, sigs)) = signature_result {
                                if cache_hit {
                                    event_counters
                                        .signature_cache_hits
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                stats.cpu_hash_bytes.fetch_add(bytes, Ordering::Relaxed);
                                stats
                                    .cpu_hash_us
                                    .fetch_add(t_s.elapsed().as_micros() as u64, Ordering::Relaxed);
                                stats.disk_read_bytes.fetch_add(bytes, Ordering::Relaxed);
                                if is_partial {
                                    stats.xfer_partials_used.fetch_add(1, Ordering::Relaxed);
                                }
                                let b = idx.add_basis_sigs(&sigs);
                                files.push(f);
                                sigs_out.push((b, sigs));
                            }
                        }
                    }
                }
                sm.inc_items(1);
                (params, files, idx, sigs_out)
            })
            .await
            .map_err(|e| EngineError::Protocol(format!("sig worker panic: {e}")))?;

            if sig_res.1.is_empty() {
                job.mode = TransferMode::Whole;
            } else {
                delta_params = Some(sig_res.0);
                basis_files = sig_res.1;
                basis_index = sig_res.2;
                delta_sigs = sig_res.3;
            }
        }

        let (mut send_s, mut recv_s) = ctx.link.open_bi().await.map_err(EngineError::Link)?;
        send_s
            .write_all(&[stream_kind::TRANSFER])
            .await
            .map_err(EngineError::Link)?;

        if let (TransferMode::Delta, Some(params)) = (job.mode, delta_params) {
            write_frame_async(
                &mut send_s,
                &RequestFrame::Delta {
                    file: job.file_id,
                    params,
                    bases: basis_files.len() as u8,
                },
            )
            .await
            .map_err(EngineError::Link)?;
            for (basis, sigs) in delta_sigs {
                for chunk in sigs.chunks(MAX_CHUNKS_PER_SIG_PART) {
                    write_frame_async(
                        &mut send_s,
                        &RequestFrame::SigPart {
                            basis,
                            chunks: chunk.to_vec(),
                        },
                    )
                    .await
                    .map_err(EngineError::Link)?;
                }
            }
        } else {
            write_frame_async(&mut send_s, &RequestFrame::Full { file: job.file_id })
                .await
                .map_err(EngineError::Link)?;
        }
        write_frame_async(&mut send_s, &RequestFrame::RequestEnd)
            .await
            .map_err(EngineError::Link)?;
        send_s.shutdown().await.map_err(EngineError::Link)?;

        let mut codec_byte = [0u8; 1];
        recv_s
            .read_exact(&mut codec_byte)
            .await
            .map_err(EngineError::Link)?;
        let use_zstd = match codec_byte[0] {
            codec::NONE => false,
            codec::ZSTD => true,
            other => {
                return Err(EngineError::Protocol(format!(
                    "unknown transfer codec 0x{other:02x}"
                )));
            }
        };

        let (slab_tx, slab_rx) = mpsc::channel(PUMP_QUEUE);
        let pump = tokio::spawn(async move {
            pump_in(&mut recv_s, slab_tx, PUMP_SLAB)
                .await
                .map_err(EngineError::Link)
        });

        let w_ctx = ctx.clone();
        let w_dirs = dir_table.clone();
        let w_ids = id_map.clone();
        let w_job = job.clone();
        let w_meter = apply_meter.clone();
        let w_active = active_guard.clone();

        let outcome = tokio::task::spawn_blocking(move || -> Result<ApplyOutcome, EngineError> {
            let cr = ChannelReader::new(slab_rx).with_meter(w_meter.clone());
            let mut reader: Box<dyn Read> = if use_zstd {
                let mut decoder = zstd::stream::read::Decoder::new(cr)
                    .map_err(|e| EngineError::Protocol(e.to_string()))?;
                decoder
                    .window_log_max(24)
                    .map_err(|e| EngineError::Protocol(e.to_string()))?;
                Box::new(decoder)
            } else {
                Box::new(cr)
            };
            let mut scratch = Vec::new();
            let first = read_frame::<_, TransferFrame>(&mut reader, &mut scratch)
                .map_err(|e| EngineError::Protocol(e.to_string()))?;
            let out = match first {
                Some(TransferFrame::FileError { kind, message, .. }) => {
                    ApplyOutcome::SourceError(kind, message)
                }
                Some(TransferFrame::FileHeader { file, size, mtime }) if file == w_job.file_id => {
                    apply_opened_file(
                        &w_ctx,
                        &w_dirs,
                        &w_ids,
                        &w_job,
                        size,
                        mtime,
                        &mut reader,
                        &mut scratch,
                        if w_job.mode == TransferMode::Delta {
                            Some(&basis_index)
                        } else {
                            None
                        },
                        &basis_files,
                        Some(&w_active),
                    )?
                }
                Some(_) => {
                    return Err(EngineError::Protocol(
                        "unexpected initial transfer frame".into(),
                    ));
                }
                None => return Err(EngineError::Protocol("empty transfer response".into())),
            };
            // Drain terminal StreamEnd (if not cancelled)
            if !w_ctx.cancel.is_cancelled() {
                match read_frame::<_, TransferFrame>(&mut reader, &mut scratch)
                    .map_err(|e| EngineError::Protocol(e.to_string()))?
                {
                    Some(TransferFrame::StreamEnd) => {}
                    _ => {
                        return Err(EngineError::Protocol("missing StreamEnd".into()));
                    }
                }
            }
            w_meter.inc_items(1);
            Ok(out)
        })
        .await
        .map_err(|e| EngineError::Protocol(format!("apply worker panic: {e}")))?;

        let _ = pump.await;
        let outcome = outcome?;

        match outcome {
            ApplyOutcome::Installed {
                logical,
                matched,
                literal,
                changed_during_read,
            } => {
                record_installed(
                    &ctx,
                    &job,
                    job.mode,
                    logical,
                    matched,
                    literal,
                    t0.elapsed(),
                    &installed,
                );
                if !changed_during_read {
                    cache_installed_signature(&ctx, &dir_table, &job).await;
                }
                if changed_during_read {
                    if changed_attempt == 0 {
                        if let Ok(mut g) = re_request.lock() {
                            g.push(job);
                        }
                    } else {
                        ctx.stats.warnings.fetch_add(1, Ordering::Relaxed);
                        ctx.events.counters.warnings.fetch_add(1, Ordering::Relaxed);
                        ctx.events.emit(Event::Warning {
                            path: Some(job.rel_path),
                            code: WarnCode::StillChanging,
                            message: "source file still changing during transfer".into(),
                        });
                    }
                }
                return Ok(());
            }
            ApplyOutcome::Unchanged { mtime } => {
                ctx.stats
                    .xfer_unchanged_after_check
                    .fetch_add(1, Ordering::Relaxed);
                ctx.stats
                    .dec_up_to_date_files
                    .fetch_add(1, Ordering::Relaxed);
                ctx.stats
                    .dec_up_to_date_bytes
                    .fetch_add(job.entry.size, Ordering::Relaxed);
                ctx.events
                    .counters
                    .up_to_date_files
                    .fetch_add(1, Ordering::Relaxed);
                ctx.events
                    .counters
                    .up_to_date_bytes
                    .fetch_add(job.entry.size, Ordering::Relaxed);
                // Fix up metadata on existing file without rewriting its content (§8.7).
                if let Ok(dfd) = dir_table.open_dir_fd(job.dir_id)
                    && let Ok(f) = open_file_ro(dfd.as_fd(), &job.dest_name)
                {
                    if ctx.options.preserve.times {
                        let _ = futimens(f.as_fd(), mtime);
                    }
                    if ctx.options.preserve.perms {
                        let _ = fchmod(f.as_fd(), job.entry.mode);
                    }
                }
                if let Ok(mut g) = installed.lock() {
                    g.insert(
                        job.file_id,
                        InstalledEntry {
                            dir_id: job.dir_id,
                            name: job.dest_name.clone(),
                        },
                    );
                }
                return Ok(());
            }
            ApplyOutcome::VerifyFailed => {
                ctx.stats
                    .xfer_verify_failures
                    .fetch_add(1, Ordering::Relaxed);
                if verify_attempt < MAX_VERIFY_RETRIES {
                    verify_attempt += 1;
                    ctx.stats.xfer_retries.fetch_add(1, Ordering::Relaxed);
                    job.mode = TransferMode::Whole;
                    continue;
                }
                let msg = format!(
                    "{}: BLAKE3 verification failed after retries",
                    escape_display(&job.rel_path)
                );
                ctx.stats.record_error(msg.clone());
                ctx.events.counters.errors.fetch_add(1, Ordering::Relaxed);
                ctx.events.emit(Event::Error {
                    path: Some(job.rel_path),
                    code: ErrorCode::VerifyFailed,
                    message: msg,
                });
                return Ok(());
            }
            ApplyOutcome::SourceError(kind, msg) => {
                handle_source_file_error(&ctx, &job.rel_path, kind, msg);
                return Ok(());
            }
            ApplyOutcome::DestError(e) => {
                if e.raw_os_error() == Some(28) {
                    // ENOSPC is fatal (§8.13).
                    return Err(EngineError::Io {
                        op: "write",
                        path: escape_display(&job.rel_path),
                        source: e,
                    });
                }
                record_dest_err(&ctx, &job.rel_path, "write", e);
                return Ok(());
            }
        }
    }
}

async fn try_local_copy(
    ctx: SessionCtx,
    dir_table: Arc<DirTable>,
    id_map: Arc<RemoteIdMap>,
    job: FileTransferJob,
    installed: Arc<Mutex<HashMap<FileId, InstalledEntry>>>,
    active: Arc<crate::events::ActiveGuard>,
) -> Result<bool, EngineError> {
    let Some(local) = ctx.local.clone() else {
        return Ok(false);
    };
    tokio::task::spawn_blocking(move || {
        let Some(source) = local.resolve(job.file_id) else {
            return Ok(false);
        };
        if source.kind != EntryKind::File || source.components.is_empty() {
            return Ok(false);
        }
        let leaf = source.components.last().cloned().unwrap_or_default();
        let parent_components: Vec<&[u8]> = source.components[..source.components.len() - 1]
            .iter()
            .map(Vec::as_slice)
            .collect();
        let source_dir = source
            .root
            .open_dir(&parent_components, None)
            .map_err(|error| EngineError::Io {
                op: "open local source directory",
                path: escape_display(&job.rel_path),
                source: error,
            })?;
        let source_file =
            open_file_ro(source_dir.as_fd(), &leaf).map_err(|error| EngineError::Io {
                op: "open local source",
                path: escape_display(&job.rel_path),
                source: error,
            })?;
        let before = fstat(source_file.as_fd()).map_err(|error| EngineError::Io {
            op: "stat local source",
            path: escape_display(&job.rel_path),
            source: error,
        })?;
        if !source_matches_entry(before, &job.entry) {
            return Ok(false);
        }
        let dir_fd = dir_table
            .open_dir_fd(job.dir_id)
            .map_err(|error| EngineError::Io {
                op: "open destination directory",
                path: escape_display(&job.rel_path),
                source: error,
            })?;
        let temp_name = temp_name_for(&job.dest_name);
        let cloned = ctx
            .fs
            .reflink(source_file.as_fd(), dir_fd.as_fd(), &temp_name)
            .unwrap_or(false);
        if job.mode == TransferMode::Delta && !cloned {
            return Ok(false);
        }
        let output = if cloned {
            open_file_rw(dir_fd.as_fd(), &temp_name)
        } else {
            open_file_temp(dir_fd.as_fd(), &temp_name)
        }
        .map_err(|error| EngineError::Io {
            op: "create local destination temporary file",
            path: escape_display(&job.rel_path),
            source: error,
        })?;
        if !cloned {
            let _ = ctx.fs.preallocate(output.as_fd(), job.entry.size);
            let mut offset = 0u64;
            while offset < job.entry.size {
                if ctx.cancel.is_cancelled() {
                    let _ = unlink_at(dir_fd.as_fd(), &temp_name, false);
                    return Err(EngineError::Canceled);
                }
                let copied = match ctx.fs.copy_range(
                    source_file.as_fd(),
                    offset,
                    output.as_fd(),
                    offset,
                    job.entry.size - offset,
                ) {
                    Ok(copied) => copied,
                    Err(source) => {
                        let _ = unlink_at(dir_fd.as_fd(), &temp_name, false);
                        return Err(EngineError::Io {
                            op: "copy local source",
                            path: escape_display(&job.rel_path),
                            source,
                        });
                    }
                };
                if copied == 0 {
                    let _ = unlink_at(dir_fd.as_fd(), &temp_name, false);
                    return Err(EngineError::Io {
                        op: "copy local source",
                        path: escape_display(&job.rel_path),
                        source: io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "source ended before the listed size",
                        ),
                    });
                }
                offset += copied;
                active.set_done(offset);
            }
            ctx.stats
                .disk_read_bytes
                .fetch_add(job.entry.size, Ordering::Relaxed);
            ctx.stats
                .disk_write_bytes
                .fetch_add(job.entry.size, Ordering::Relaxed);
            ctx.stats.disk_read_ops.fetch_add(1, Ordering::Relaxed);
            ctx.stats.disk_write_ops.fetch_add(1, Ordering::Relaxed);
        }
        if cloned {
            active.set_done(job.entry.size);
        }
        let after = match fstat(source_file.as_fd()) {
            Ok(stat) => stat,
            Err(source) => {
                drop(output);
                let _ = unlink_at(dir_fd.as_fd(), &temp_name, false);
                return Err(EngineError::Io {
                    op: "restat local source",
                    path: escape_display(&job.rel_path),
                    source,
                });
            }
        };
        if !source_matches_entry(after, &job.entry)
            || before.dev != after.dev
            || before.ino != after.ino
            || before.size != after.size
            || before.mtime.secs != after.mtime.secs
            || before.mtime.nanos != after.mtime.nanos
        {
            drop(output);
            let _ = unlink_at(dir_fd.as_fd(), &temp_name, false);
            return Ok(false);
        }
        if let Err(source) = output.set_len(job.entry.size) {
            let _ = unlink_at(dir_fd.as_fd(), &temp_name, false);
            return Err(EngineError::Io {
                op: "size local destination",
                path: escape_display(&job.rel_path),
                source,
            });
        }
        let started = Instant::now();
        install_temp_file(
            &ctx,
            &job,
            &id_map,
            dir_fd.as_fd(),
            &temp_name,
            output,
            job.entry.mtime,
        )
        .map_err(|error| EngineError::Io {
            op: "install local destination",
            path: escape_display(&job.rel_path),
            source: error,
        })?;
        if let Some(cache) = ctx.sig_cache.clone() {
            store_installed_signature(cache, ctx.fs.clone(), ctx.stats.clone(), &dir_table, &job);
        }
        ctx.events
            .counters
            .local_copy_files
            .fetch_add(1, Ordering::Relaxed);
        ctx.events
            .counters
            .transferred_bytes
            .fetch_add(job.entry.size, Ordering::Relaxed);
        record_installed(
            &ctx,
            &job,
            TransferMode::Whole,
            job.entry.size,
            0,
            job.entry.size,
            started.elapsed(),
            &installed,
        );
        Ok(true)
    })
    .await
    .map_err(|error| EngineError::Protocol(format!("local copy worker panic: {error}")))?
}

fn source_matches_entry(stat: srsync_fs::RawStat, entry: &Entry) -> bool {
    stat.kind == EntryKind::File
        && stat.size == entry.size
        && stat.mtime.secs == entry.mtime.secs
        && stat.mtime.nanos == entry.mtime.nanos
}

async fn cache_installed_signature(
    ctx: &SessionCtx,
    dir_table: &Arc<DirTable>,
    job: &FileTransferJob,
) {
    let Some(cache) = ctx.sig_cache.clone() else {
        return;
    };
    let fs = ctx.fs.clone();
    let stats = ctx.stats.clone();
    let dir_table = dir_table.clone();
    let job = job.clone();
    let path = escape_display(&job.rel_path);
    if tokio::task::spawn_blocking(move || {
        store_installed_signature(cache, fs, stats, &dir_table, &job)
    })
    .await
    .is_err()
    {
        tracing::debug!(path = %path, "signature cache worker failed");
    }
}

fn store_installed_signature(
    cache: Arc<crate::SigCache>,
    fs: Arc<dyn PlatformFs>,
    stats: Arc<crate::StatsCollector>,
    dir_table: &DirTable,
    job: &FileTransferJob,
) {
    if job.entry.size < DELTA_MIN_SIZE {
        return;
    }
    let Ok(dir_fd) = dir_table.open_dir_fd(job.dir_id) else {
        return;
    };
    let Ok(file) = open_file_ro(dir_fd.as_fd(), &job.dest_name) else {
        return;
    };
    fs.advise_sequential(file.as_fd());
    let params = ChunkParams::for_size(job.entry.size);
    let started = Instant::now();
    if let Ok((bytes, signatures)) = build_signature(&file, params) {
        stats.disk_read_bytes.fetch_add(bytes, Ordering::Relaxed);
        stats.disk_read_ops.fetch_add(1, Ordering::Relaxed);
        stats.cpu_hash_bytes.fetch_add(bytes, Ordering::Relaxed);
        stats
            .cpu_hash_us
            .fetch_add(started.elapsed().as_micros() as u64, Ordering::Relaxed);
        if let Err(error) = cache.store(&file, params, &signatures) {
            tracing::debug!(path = %escape_display(&job.rel_path), %error, "could not update signature cache");
        }
    }
}

enum ApplyOutcome {
    Installed {
        logical: u64,
        matched: u64,
        literal: u64,
        changed_during_read: bool,
    },
    Unchanged {
        mtime: Timestamp,
    },
    VerifyFailed,
    SourceError(FileErrorKind, String),
    DestError(io::Error),
}

struct LazyOutput<'a> {
    dir_fd: BorrowedFd<'a>,
    tmp_name: Vec<u8>,
    file: Option<File>,
    /// Bytes matched so far as pure identity from basis 0 starting at offset 0.
    identity_prefix: u64,
    written: u64,
    has_existing_basis0: bool,
    cloned_basis0: bool,
    expected_size: u64,
    fs: &'a dyn PlatformFs,
}

impl<'a> LazyOutput<'a> {
    fn new(
        dir_fd: BorrowedFd<'a>,
        dest_name: &[u8],
        expected_size: u64,
        has_existing_basis0: bool,
        fs: &'a dyn PlatformFs,
    ) -> Self {
        Self {
            dir_fd,
            tmp_name: temp_name_for(dest_name),
            file: None,
            identity_prefix: 0,
            written: 0,
            has_existing_basis0,
            cloned_basis0: false,
            expected_size,
            fs,
        }
    }

    fn is_identity_so_far(&self, basis: u8, off: u64) -> bool {
        self.file.is_none() && self.has_existing_basis0 && basis == 0 && off == self.identity_prefix
    }

    fn extend_identity(&mut self, len: u64) {
        self.identity_prefix += len;
    }

    fn is_pure_identity(&self, total_len: u64, basis0_size: Option<u64>) -> bool {
        self.file.is_none()
            && self.has_existing_basis0
            && self.identity_prefix == total_len
            && basis0_size == Some(total_len)
    }

    fn materialise(
        &mut self,
        basis0: Option<&File>,
        hasher: &mut blake3::Hasher,
    ) -> io::Result<()> {
        if self.file.is_some() {
            return Ok(());
        }
        let cloned = if let Some(basis) = basis0 {
            self.fs
                .reflink(basis.as_fd(), self.dir_fd, &self.tmp_name)?
        } else {
            false
        };
        let mut f = if cloned {
            open_file_rw(self.dir_fd, &self.tmp_name)?
        } else {
            open_file_temp(self.dir_fd, &self.tmp_name)?
        };
        if !cloned {
            let _ = self.fs.preallocate(f.as_fd(), self.expected_size);
        }
        if self.identity_prefix > 0 {
            let b0 =
                basis0.ok_or_else(|| io::Error::other("missing basis 0 during materialise"))?;
            if cloned {
                hash_basis_region(b0, 0, self.identity_prefix, hasher)?;
            } else {
                copy_from_basis_hashing(b0, 0, self.identity_prefix, &mut f, hasher)?;
            }
            self.written += self.identity_prefix;
            self.identity_prefix = 0;
        }
        self.cloned_basis0 = cloned;
        self.file = Some(f);
        Ok(())
    }

    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        let f = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("LazyOutput not materialised"))?;
        f.seek(SeekFrom::Start(self.written))?;
        f.write_all(data)?;
        self.written += data.len() as u64;
        Ok(())
    }

    fn discard(mut self) {
        if self.file.take().is_some() {
            let _ = unlink_at(self.dir_fd, &self.tmp_name, false);
        }
    }

    fn handle_interrupt(
        mut self,
        partial: bool,
        dest_name: &[u8],
        stats: &crate::stats::StatsCollector,
    ) {
        if self.file.take().is_some() {
            if partial && self.written >= PARTIAL_MIN_SIZE {
                let pname = partial_name_for(dest_name);
                if rename_at(self.dir_fd, &self.tmp_name, self.dir_fd, &pname).is_ok() {
                    stats.xfer_partials_left.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            }
            let _ = unlink_at(self.dir_fd, &self.tmp_name, false);
        }
    }
}

fn hash_basis_region(
    basis: &File,
    mut offset: u64,
    len: u64,
    hasher: &mut blake3::Hasher,
) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    let mut remaining = len;
    let mut buffer = vec![0u8; (len.min(1 << 20) as usize).max(1)];
    while remaining > 0 {
        let want = (remaining as usize).min(buffer.len());
        let read = basis.read_at(&mut buffer[..want], offset)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "basis file changed while hashing",
            ));
        }
        hasher.update(&buffer[..read]);
        offset += read as u64;
        remaining -= read as u64;
    }
    Ok(())
}

fn copy_from_basis_hashing(
    basis: &File,
    mut off: u64,
    mut remaining: u64,
    out: &mut File,
    hasher: &mut blake3::Hasher,
) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    let mut buf = vec![0u8; remaining.min(256 << 10) as usize];
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let n = basis.read_at(&mut buf[..want], off)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "basis truncated during copy",
            ));
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])?;
        off += n as u64;
        remaining -= n as u64;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_opened_file<R: Read>(
    ctx: &SessionCtx,
    dir_table: &DirTable,
    id_map: &RemoteIdMap,
    job: &FileTransferJob,
    expected_size: u64,
    mtime: Timestamp,
    reader: &mut R,
    scratch: &mut Vec<u8>,
    basis_index: Option<&BasisIndex>,
    basis_files: &[File],
    active: Option<&crate::events::ActiveGuard>,
) -> Result<ApplyOutcome, EngineError> {
    enforce_file_size_limit(ctx.receive_policy.max_file_size, expected_size)?;
    let dir_fd = match dir_table.open_dir_fd(job.dir_id) {
        Ok(fd) => fd,
        Err(e) => return Ok(ApplyOutcome::DestError(e)),
    };

    let has_existing_basis0 = job.existing_dest_name.is_some() && !basis_files.is_empty();
    let mut out = LazyOutput::new(
        dir_fd.as_fd(),
        &job.dest_name,
        expected_size,
        has_existing_basis0,
        ctx.fs.as_ref(),
    );
    let mut hasher = blake3::Hasher::new();
    let mut payload_buf = Vec::new();
    let mut matched = 0u64;
    let mut literal = 0u64;
    let mut progress_done = 0u64;

    loop {
        if ctx.cancel.is_cancelled() {
            out.handle_interrupt(ctx.options.partial, &job.dest_name, &ctx.stats);
            return Err(EngineError::Canceled);
        }
        let frame = match read_frame::<_, TransferFrame>(reader, scratch) {
            Ok(Some(f)) => f,
            Ok(None) => {
                out.handle_interrupt(ctx.options.partial, &job.dest_name, &ctx.stats);
                return Err(EngineError::Protocol("truncated file transfer".into()));
            }
            Err(e) => {
                out.handle_interrupt(ctx.options.partial, &job.dest_name, &ctx.stats);
                return Err(EngineError::Link(e));
            }
        };

        match frame {
            TransferFrame::Data { len } => {
                let len = len as usize;
                if len > MAX_DATA {
                    out.discard();
                    return Err(EngineError::Protocol("Data frame exceeds MAX_DATA".into()));
                }
                if let Err(error) = enforce_file_size_limit(
                    ctx.receive_policy.max_file_size,
                    progress_done.saturating_add(len as u64),
                ) {
                    out.discard();
                    return Err(error);
                }
                payload_buf.resize(len, 0);
                if let Err(e) = reader.read_exact(&mut payload_buf) {
                    out.handle_interrupt(ctx.options.partial, &job.dest_name, &ctx.stats);
                    return Err(EngineError::Link(e));
                }
                if let Err(e) = out.materialise(basis_files.first(), &mut hasher) {
                    out.discard();
                    return Ok(ApplyOutcome::DestError(e));
                }
                let t_h = Instant::now();
                hasher.update(&payload_buf);
                ctx.stats
                    .cpu_hash_bytes
                    .fetch_add(len as u64, Ordering::Relaxed);
                ctx.stats
                    .cpu_hash_us
                    .fetch_add(t_h.elapsed().as_micros() as u64, Ordering::Relaxed);

                let t_w = Instant::now();
                if let Err(e) = out.write_all(&payload_buf) {
                    out.handle_interrupt(ctx.options.partial, &job.dest_name, &ctx.stats);
                    return Ok(ApplyOutcome::DestError(e));
                }
                ctx.stats
                    .disk_write_bytes
                    .fetch_add(len as u64, Ordering::Relaxed);
                ctx.stats.disk_write_ops.fetch_add(1, Ordering::Relaxed);
                ctx.stats
                    .disk_write_us
                    .fetch_add(t_w.elapsed().as_micros() as u64, Ordering::Relaxed);

                literal += len as u64;
                progress_done += len as u64;
                ctx.events
                    .counters
                    .transferred_bytes
                    .fetch_add(len as u64, Ordering::Relaxed);
                if let Some(a) = active {
                    a.set_done(progress_done);
                }
            }
            TransferFrame::Copy {
                basis,
                first,
                count,
            } => {
                let Some(idx) = basis_index else {
                    out.discard();
                    return Err(EngineError::Protocol(
                        "Copy frame in non-delta transfer".into(),
                    ));
                };
                let (off, len) = idx
                    .range(basis, first, count)
                    .map_err(|e| EngineError::Protocol(e.to_string()))?;
                if let Err(error) = enforce_file_size_limit(
                    ctx.receive_policy.max_file_size,
                    progress_done.saturating_add(len),
                ) {
                    out.discard();
                    return Err(error);
                }
                if out.is_identity_so_far(basis, off) {
                    out.extend_identity(len);
                } else {
                    if let Err(e) = out.materialise(basis_files.first(), &mut hasher) {
                        out.discard();
                        return Ok(ApplyOutcome::DestError(e));
                    }
                    let Some(bf) = basis_files.get(basis as usize) else {
                        out.discard();
                        return Err(EngineError::Protocol("basis file missing".into()));
                    };
                    if out.cloned_basis0 && basis == 0 && off == progress_done {
                        if let Err(e) = hash_basis_region(bf, off, len, &mut hasher) {
                            out.handle_interrupt(ctx.options.partial, &job.dest_name, &ctx.stats);
                            return Ok(ApplyOutcome::DestError(e));
                        }
                        out.written += len;
                        ctx.stats.disk_read_bytes.fetch_add(len, Ordering::Relaxed);
                        matched += len;
                        progress_done += len;
                        ctx.events
                            .counters
                            .transferred_bytes
                            .fetch_add(len, Ordering::Relaxed);
                        if let Some(active) = active {
                            active.set_done(progress_done);
                        }
                        continue;
                    }
                    let Some(dst_f) = out.file.as_mut() else {
                        out.discard();
                        return Err(EngineError::Protocol("output not materialised".into()));
                    };
                    let t_w = Instant::now();
                    if let Err(e) = dst_f.seek(SeekFrom::Start(out.written)) {
                        out.handle_interrupt(ctx.options.partial, &job.dest_name, &ctx.stats);
                        return Ok(ApplyOutcome::DestError(e));
                    }
                    if let Err(e) = copy_from_basis_hashing(bf, off, len, dst_f, &mut hasher) {
                        out.handle_interrupt(ctx.options.partial, &job.dest_name, &ctx.stats);
                        return Ok(ApplyOutcome::DestError(e));
                    }
                    out.written += len;
                    ctx.stats.disk_write_bytes.fetch_add(len, Ordering::Relaxed);
                    ctx.stats
                        .disk_write_us
                        .fetch_add(t_w.elapsed().as_micros() as u64, Ordering::Relaxed);
                }
                matched += len;
                progress_done += len;
                ctx.events
                    .counters
                    .transferred_bytes
                    .fetch_add(len, Ordering::Relaxed);
                if let Some(a) = active {
                    a.set_done(progress_done);
                }
            }
            TransferFrame::FileEnd {
                len,
                hash,
                changed_during_read,
            } => {
                if let Err(error) = enforce_file_size_limit(ctx.receive_policy.max_file_size, len) {
                    out.discard();
                    return Err(error);
                }
                // Lazy materialisation: if pure identity matches basis 0 completely, verify its
                // BLAKE3 hash without rewriting the file (§8.7)!
                if out.is_pure_identity(len, job.dest_size)
                    && let Some(b0) = basis_files.first()
                {
                    let mut h = blake3::Hasher::new();
                    let mut buf = vec![0u8; 256 << 10];
                    let mut off = 0u64;
                    let mut ok = true;
                    while off < len {
                        use std::os::unix::fs::FileExt;
                        let want = ((len - off) as usize).min(buf.len());
                        match b0.read_at(&mut buf[..want], off) {
                            Ok(0) => {
                                ok = false;
                                break;
                            }
                            Ok(n) => {
                                h.update(&buf[..n]);
                                off += n as u64;
                            }
                            Err(_) => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    if ok && h.finalize().as_bytes() == &hash {
                        return Ok(ApplyOutcome::Unchanged { mtime });
                    }
                    // Otherwise fall through to verification failure so it retries as whole.
                    return Ok(ApplyOutcome::VerifyFailed);
                }

                if let Err(e) = out.materialise(basis_files.first(), &mut hasher) {
                    out.discard();
                    return Ok(ApplyOutcome::DestError(e));
                }
                if out.written != len || hasher.finalize().as_bytes() != &hash {
                    // Failed verification is ALWAYS removed (§8.9).
                    out.discard();
                    return Ok(ApplyOutcome::VerifyFailed);
                }
                if let Some(file) = out.file.as_mut()
                    && let Err(error) = file.set_len(len)
                {
                    out.discard();
                    return Ok(ApplyOutcome::DestError(error));
                }

                let Some(file) = out.file.take() else {
                    return Ok(ApplyOutcome::VerifyFailed);
                };
                if let Err(error) =
                    install_temp_file(ctx, job, id_map, dir_fd.as_fd(), &out.tmp_name, file, mtime)
                {
                    return Ok(ApplyOutcome::DestError(error));
                }

                return Ok(ApplyOutcome::Installed {
                    logical: len,
                    matched,
                    literal,
                    changed_during_read,
                });
            }
            TransferFrame::FileError { kind, message, .. } => {
                out.discard();
                return Ok(ApplyOutcome::SourceError(kind, message));
            }
            _ => {
                out.discard();
                return Err(EngineError::Protocol(
                    "unexpected frame in file body".into(),
                ));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn install_temp_file(
    ctx: &SessionCtx,
    job: &FileTransferJob,
    id_map: &RemoteIdMap,
    dir_fd: BorrowedFd<'_>,
    temp_name: &[u8],
    file: File,
    mtime: Timestamp,
) -> io::Result<()> {
    let result = (|| {
        if ctx.receive_policy.force_uid.is_some()
            || ctx.receive_policy.force_gid.is_some()
            || ctx.options.preserve.owner
            || ctx.options.preserve.group
        {
            let uid = (ctx.receive_policy.force_uid.is_some() || ctx.options.preserve.owner)
                .then(|| id_map.resolve_uid(job.entry.uid, ctx.options.numeric_ids));
            let gid = (ctx.receive_policy.force_gid.is_some() || ctx.options.preserve.group)
                .then(|| id_map.resolve_gid(job.entry.gid, ctx.options.numeric_ids));
            if let Err(error) = fchown(file.as_fd(), uid, gid)
                && error.kind() != io::ErrorKind::PermissionDenied
            {
                return Err(error);
            }
        }
        if ctx.options.preserve.perms {
            let _ = fchmod(file.as_fd(), job.entry.mode);
        } else {
            let _ = fchmod(file.as_fd(), job.entry.mode & 0o777);
        }
        if ctx.options.preserve.xattrs
            && let Some(extra) = &job.entry.extra
            && !extra.xattrs.is_empty()
        {
            let _ = ctx.fs.set_xattrs(file.as_fd(), &extra.xattrs);
        }
        if ctx.options.preserve.times {
            let _ = futimens(file.as_fd(), mtime);
        }
        if ctx.options.fsync {
            let started = Instant::now();
            ctx.fs.sync(file.as_fd())?;
            ctx.stats
                .disk_fsync_us
                .fetch_add(started.elapsed().as_micros() as u64, Ordering::Relaxed);
        }
        drop(file);
        rename_at(dir_fd, temp_name, dir_fd, &job.dest_name)?;
        ctx.stats.disk_renames.fetch_add(1, Ordering::Relaxed);
        if let Some(partial_name) = &job.partial_name {
            let _ = unlink_at(dir_fd, partial_name, false);
            ctx.stats.disk_unlinks.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = unlink_at(dir_fd, temp_name, false);
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn record_installed(
    ctx: &SessionCtx,
    job: &FileTransferJob,
    mode: TransferMode,
    logical: u64,
    matched: u64,
    literal: u64,
    elapsed: Duration,
    installed: &Arc<Mutex<HashMap<FileId, InstalledEntry>>>,
) {
    ctx.stats.xfer_files.fetch_add(1, Ordering::Relaxed);
    ctx.stats
        .xfer_logical_bytes
        .fetch_add(logical, Ordering::Relaxed);
    ctx.stats
        .xfer_matched_bytes
        .fetch_add(matched, Ordering::Relaxed);
    ctx.stats
        .xfer_literal_bytes
        .fetch_add(literal, Ordering::Relaxed);
    match mode {
        TransferMode::Batch => {
            ctx.stats.xfer_batch_files.fetch_add(1, Ordering::Relaxed);
            ctx.stats
                .xfer_batch_bytes
                .fetch_add(logical, Ordering::Relaxed);
        }
        TransferMode::Whole => {
            ctx.stats.xfer_whole_files.fetch_add(1, Ordering::Relaxed);
            ctx.stats
                .xfer_whole_bytes
                .fetch_add(logical, Ordering::Relaxed);
        }
        TransferMode::Delta => {
            ctx.stats.xfer_delta_files.fetch_add(1, Ordering::Relaxed);
            ctx.stats
                .xfer_delta_bytes
                .fetch_add(logical, Ordering::Relaxed);
        }
    }
    ctx.events
        .counters
        .transferred_files
        .fetch_add(1, Ordering::Relaxed);
    ctx.events
        .counters
        .matched_bytes
        .fetch_add(matched, Ordering::Relaxed);
    ctx.events
        .counters
        .literal_bytes
        .fetch_add(literal, Ordering::Relaxed);

    if let Ok(mut g) = installed.lock() {
        g.insert(
            job.file_id,
            InstalledEntry {
                dir_id: job.dir_id,
                name: job.dest_name.clone(),
            },
        );
    }

    let change = ItemChange {
        sent: true,
        received: true,
        new_entry: job.is_new,
        checksum: !job.is_new && ctx.options.compare == CompareMode::Checksum,
        size: !job.is_new && job.dest_size != Some(logical),
        time: !job.is_new && job.dest_mtime != Some(job.entry.mtime),
        perms: !job.is_new && ctx.options.preserve.perms && job.dest_mode != Some(job.entry.mode),
        ..Default::default()
    };
    ctx.events.emit(Event::Item(Box::new(Item {
        path: job.rel_path.clone(),
        kind: EntryKind::File,
        change,
        link_target: None,
        mode: Some(mode),
        logical,
        matched,
        literal,
        elapsed_us: elapsed.as_micros() as u64,
        dry_run: false,
    })));
}

fn run_deletions(
    ctx: &SessionCtx,
    dir_table: &DirTable,
    source_io_errors: u32,
    deletes: Vec<PendingDelete>,
) {
    if source_io_errors > 0 {
        ctx.stats.warnings.fetch_add(1, Ordering::Relaxed);
        ctx.events.counters.warnings.fetch_add(1, Ordering::Relaxed);
        ctx.events.emit(Event::Warning {
            path: None,
            code: WarnCode::DeleteSkippedDueToErrors,
            message: format!("IO error encountered ({source_io_errors}) -- skipping file deletion"),
        });
        return;
    }

    if let Some(max) = ctx.options.max_delete {
        // Count total entries that would be deleted (including contents of extraneous dirs).
        let total = count_delete_candidates(ctx.fs.as_ref(), dir_table, &deletes);
        if total > max {
            ctx.stats.max_delete_exceeded.store(true, Ordering::Relaxed);
            let msg = format!("refusing to delete {total} entries (--max-delete={max})");
            ctx.events.emit(Event::Error {
                path: None,
                code: ErrorCode::MaxDeleteExceeded,
                message: msg,
            });
            return;
        }
    }

    let root_dev = fstat(dir_table.root_fd.as_fd()).map(|s| s.dev).unwrap_or(0);

    for del in deletes {
        if ctx.cancel.is_cancelled() {
            break;
        }
        if ctx.options.dry_run {
            if del.kind == EntryKind::Dir {
                ctx.stats.deleted_dirs.fetch_add(1, Ordering::Relaxed);
            } else {
                ctx.stats.deleted_files.fetch_add(1, Ordering::Relaxed);
            }
            ctx.events.counters.deleted.fetch_add(1, Ordering::Relaxed);
            ctx.events.emit(Event::Deleted {
                path: del.rel_path,
                kind: del.kind,
            });
            continue;
        }

        let Ok(dfd) = dir_table.open_dir_fd(del.dir_id) else {
            continue;
        };
        let (mut df, mut dd) = (0u64, 0u64);
        match remove_dir_tree(dfd.as_fd(), &del.name, root_dev, &mut df, &mut dd) {
            Ok(()) => {
                ctx.stats.deleted_files.fetch_add(df, Ordering::Relaxed);
                ctx.stats.deleted_dirs.fetch_add(dd, Ordering::Relaxed);
                ctx.stats.disk_unlinks.fetch_add(df + dd, Ordering::Relaxed);
                ctx.events
                    .counters
                    .deleted
                    .fetch_add(df + dd, Ordering::Relaxed);
                ctx.events.emit(Event::Deleted {
                    path: del.rel_path,
                    kind: del.kind,
                });
            }
            Err(e) => {
                record_dest_err(ctx, &del.rel_path, "delete", e);
            }
        }
    }
}

fn count_delete_candidates(
    fs: &dyn PlatformFs,
    dir_table: &DirTable,
    deletes: &[PendingDelete],
) -> u64 {
    let mut total = 0u64;
    for d in deletes {
        if d.kind == EntryKind::Dir {
            if let Ok(dfd) = dir_table.open_dir_fd(d.dir_id) {
                total += count_tree_entries(fs, dfd.as_fd(), &d.name);
            } else {
                total += 1;
            }
        } else {
            total += 1;
        }
    }
    total
}

fn count_tree_entries(fs: &dyn PlatformFs, dir: BorrowedFd<'_>, name: &[u8]) -> u64 {
    let Ok(st) = lstat_at(dir, name) else {
        return 1;
    };
    if st.kind != EntryKind::Dir {
        return 1;
    }
    let mut count = 1u64;
    if let Ok(child) = open_dir_at(dir, name) {
        let mut ents = Vec::new();
        if fs.read_dir(child.as_fd(), &mut ents).is_ok() {
            for ent in ents {
                count += count_tree_entries(fs, child.as_fd(), &ent.name);
            }
        }
    }
    count
}

fn finalise_directories(
    ctx: &SessionCtx,
    dir_table: &DirTable,
    id_map: &RemoteIdMap,
    dir_order: &[FileId],
) {
    // Bottom-up order (deepest first).
    for &dir_id in dir_order.iter().rev() {
        let Some(info) = dir_table.dir_info(dir_id) else {
            continue;
        };
        if info.virtual_absent || info.protected {
            // Protected daemon module root is NEVER altered (§13.3).
            continue;
        }
        let Some(meta) = &info.meta else {
            continue;
        };
        let Ok(fd) = dir_table.open_dir_fd(dir_id) else {
            continue;
        };
        if ctx.receive_policy.force_uid.is_some()
            || ctx.receive_policy.force_gid.is_some()
            || ctx.options.preserve.owner
            || ctx.options.preserve.group
        {
            let uid = (ctx.receive_policy.force_uid.is_some() || ctx.options.preserve.owner)
                .then(|| id_map.resolve_uid(meta.uid, ctx.options.numeric_ids));
            let gid = (ctx.receive_policy.force_gid.is_some() || ctx.options.preserve.group)
                .then(|| id_map.resolve_gid(meta.gid, ctx.options.numeric_ids));
            let _ = fchown(fd.as_fd(), uid, gid);
        }
        if ctx.options.preserve.perms {
            let _ = fchmod(fd.as_fd(), meta.mode);
        }
        if ctx.options.preserve.times {
            let _ = futimens(fd.as_fd(), meta.mtime);
        }
        if ctx.options.fsync {
            let t_s = Instant::now();
            let _ = ctx.fs.sync(fd.as_fd());
            ctx.stats
                .disk_fsync_us
                .fetch_add(t_s.elapsed().as_micros() as u64, Ordering::Relaxed);
        }
    }
}

fn enforce_file_size_limit(maximum: Option<u64>, size: u64) -> Result<(), EngineError> {
    if maximum.is_some_and(|max| size > max) {
        return Err(EngineError::Protocol(
            "transfer exceeds the receiver's maximum file size".into(),
        ));
    }
    Ok(())
}

fn emit_policy_warning(ctx: &SessionCtx, path: Option<Vec<u8>>, message: &str) {
    ctx.stats.warnings.fetch_add(1, Ordering::Relaxed);
    ctx.events.counters.warnings.fetch_add(1, Ordering::Relaxed);
    ctx.events.emit(Event::Warning {
        path,
        code: WarnCode::General,
        message: message.to_string(),
    });
}

fn emit_decision(
    ctx: &SessionCtx,
    path: &[u8],
    kind: EntryKind,
    size: u64,
    action: Action,
    reason: Reason,
    detail: Option<String>,
) {
    if ctx.events.wants(EventLevel::Debug) {
        ctx.events.emit(Event::Decision(Box::new(Decision {
            path: path.to_vec(),
            kind,
            size,
            action,
            reason,
            detail,
        })));
    }
}

fn handle_source_file_error(
    ctx: &SessionCtx,
    rel_path: &[u8],
    kind: FileErrorKind,
    message: String,
) {
    if kind == FileErrorKind::Vanished {
        ctx.stats.vanished.fetch_add(1, Ordering::Relaxed);
        ctx.stats.warnings.fetch_add(1, Ordering::Relaxed);
        ctx.events.counters.warnings.fetch_add(1, Ordering::Relaxed);
        ctx.events.emit(Event::Warning {
            path: Some(rel_path.to_vec()),
            code: WarnCode::Vanished,
            message: format!("file has vanished: {message}"),
        });
    } else {
        ctx.stats
            .record_error(format!("{}: {message}", escape_display(rel_path)));
        ctx.events.counters.errors.fetch_add(1, Ordering::Relaxed);
        ctx.events.emit(Event::Error {
            path: Some(rel_path.to_vec()),
            code: ErrorCode::SourceIo,
            message,
        });
    }
}

fn record_dest_err(ctx: &SessionCtx, rel_path: &[u8], op: &str, err: io::Error) {
    let code = if err.raw_os_error() == Some(84) || err.raw_os_error() == Some(92) {
        ErrorCode::NameNotRepresentable
    } else {
        ErrorCode::DestIo
    };
    let msg = format!("{op} {}: {err}", escape_display(rel_path));
    ctx.stats.record_error(msg.clone());
    ctx.events.counters.errors.fetch_add(1, Ordering::Relaxed);
    ctx.events.emit(Event::Error {
        path: Some(rel_path.to_vec()),
        code,
        message: msg,
    });
}

#[cfg(test)]
mod policy_tests {
    use super::{EngineError, RemoteIdMap, enforce_file_size_limit};
    use crate::ReceivePolicy;

    #[test]
    fn maximum_file_size_enforces_boundary_for_declared_and_streamed_sizes() {
        assert!(enforce_file_size_limit(Some(4), 4).is_ok());
        assert!(enforce_file_size_limit(None, u64::MAX).is_ok());
        assert!(matches!(
            enforce_file_size_limit(Some(4), 5),
            Err(EngineError::Protocol(_))
        ));
    }

    #[test]
    fn forced_owner_mapping_overrides_peer_numeric_ids() {
        let policy = ReceivePolicy {
            force_uid: Some(1234),
            force_gid: Some(5678),
            ..ReceivePolicy::default()
        };
        let id_map = RemoteIdMap::new(&policy);
        assert_eq!(id_map.resolve_uid(42, true), 1234);
        assert_eq!(id_map.resolve_gid(84, true), 5678);
    }
}

#[cfg(test)]
mod receiver_helper_tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use srsync_proto::EntryExtra;
    use std::fs::{self, File};

    fn entry(name: &[u8], kind: EntryKind) -> Entry {
        Entry {
            name: name.to_vec(),
            kind,
            size: 0,
            mtime: Timestamp { secs: 1, nanos: 2 },
            mode: 0o644,
            uid: 1,
            gid: 2,
            extra: None,
        }
    }

    fn table(root: &std::path::Path) -> DirTable {
        let safe_root = srsync_fs::SafeRoot::open(root).unwrap();
        DirTable::new(safe_root.try_clone_root().unwrap(), false)
    }

    fn listing(entries: Vec<Entry>) -> DirListing {
        DirListing {
            dir: FileId(0),
            first: FileId(1),
            entries,
            last: true,
        }
    }

    fn assert_listing_rejected(dl: &DirListing, root: &std::path::Path) {
        let dir_table = table(root);
        let mut seen = HashSet::from([FileId(0)]);
        assert!(validate_listing(dl, &dir_table, &mut seen).is_err());
    }

    #[test]
    fn lru_fd_cache_refreshes_recency_and_evicts_oldest() {
        let tmp = tempfile::tempdir().unwrap();
        let fd: OwnedFd = File::open(tmp.path()).unwrap().into();
        let mut cache = LruFdCache::new(2);

        assert!(cache.get(FileId(99)).is_none());
        cache.insert(FileId(1), fd.try_clone().unwrap());
        cache.insert(FileId(2), fd.try_clone().unwrap());
        assert!(cache.get(FileId(1)).is_some());
        cache.insert(FileId(1), fd.try_clone().unwrap());
        cache.insert(FileId(3), fd);

        assert!(cache.get(FileId(2)).is_none());
        assert!(cache.get(FileId(1)).is_some());
        assert!(cache.get(FileId(3)).is_some());
    }

    #[test]
    fn directory_table_resolves_paths_and_caches_open_directories() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join("child")).unwrap();
        let dir_table = table(tmp.path());
        let root_meta = entry(b"", EntryKind::Dir);
        dir_table.set_root_meta(Some(root_meta.clone()));
        dir_table.set_root_virtual_absent();
        dir_table.insert_dir(
            FileId(1),
            DirInfo {
                parent: Some(FileId(0)),
                name: b"child".to_vec(),
                rel_path: b"child".to_vec(),
                depth: 1,
                meta: None,
                virtual_absent: false,
                protected: false,
            },
        );

        let root = dir_table.dir_info(FileId(0)).unwrap();
        assert_eq!(root.meta.unwrap().mode, root_meta.mode);
        assert!(root.virtual_absent);
        assert!(dir_table.dir_info(FileId(99)).is_none());
        assert_eq!(dir_table.full_rel_path(FileId(1), b"leaf"), b"child/leaf");
        assert_eq!(dir_table.full_rel_path(FileId(99), b"leaf"), b"leaf");
        assert!(dir_table.open_dir_fd(FileId(0)).is_ok());
        assert!(dir_table.open_dir_fd(FileId(1)).is_ok());
        assert!(dir_table.open_dir_fd(FileId(1)).is_ok());
        assert_eq!(
            dir_table.open_dir_fd(FileId(99)).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn listing_validation_rejects_malformed_peer_metadata() {
        let tmp = tempfile::tempdir().unwrap();

        let too_many = vec![entry(b"valid", EntryKind::File); MAX_ENTRIES_PER_LISTING + 1];
        assert_listing_rejected(&listing(too_many), tmp.path());

        let mut unknown_dir = listing(Vec::new());
        unknown_dir.dir = FileId(8);
        assert_listing_rejected(&unknown_dir, tmp.path());

        let deep_table = table(tmp.path());
        deep_table
            .dirs
            .write()
            .unwrap()
            .get_mut(&FileId(0))
            .unwrap()
            .depth = MAX_DEPTH;
        assert!(
            validate_listing(
                &listing(vec![entry(b"file", EntryKind::File)]),
                &deep_table,
                &mut HashSet::from([FileId(0)])
            )
            .is_err()
        );

        let mut reserved = listing(vec![entry(b"file", EntryKind::File)]);
        reserved.first = FileId(0);
        assert_listing_rejected(&reserved, tmp.path());

        let duplicate = listing(vec![entry(b"file", EntryKind::File)]);
        let mut seen = HashSet::from([FileId(0), FileId(1)]);
        assert!(validate_listing(&duplicate, &table(tmp.path()), &mut seen).is_err());

        assert_listing_rejected(&listing(vec![entry(b"..", EntryKind::File)]), tmp.path());

        let mut long_link = entry(b"link", EntryKind::Symlink);
        long_link.extra = Some(Box::new(EntryExtra {
            link_target: Some(vec![b'x'; MAX_SYMLINK_TARGET + 1]),
            ..Default::default()
        }));
        assert_listing_rejected(&listing(vec![long_link]), tmp.path());

        let mut too_many_xattrs = entry(b"file", EntryKind::File);
        too_many_xattrs.extra = Some(Box::new(EntryExtra {
            xattrs: vec![(b"user.key".to_vec(), Vec::new()); MAX_XATTR_NAMES + 1],
            ..Default::default()
        }));
        assert_listing_rejected(&listing(vec![too_many_xattrs]), tmp.path());

        let mut too_large_xattrs = entry(b"file", EntryKind::File);
        too_large_xattrs.extra = Some(Box::new(EntryExtra {
            xattrs: vec![(b"user.key".to_vec(), vec![b'x'; MAX_XATTRS_BYTES])],
            ..Default::default()
        }));
        assert_listing_rejected(&listing(vec![too_large_xattrs]), tmp.path());

        let mut unknown_hardlink = entry(b"file", EntryKind::File);
        unknown_hardlink.extra = Some(Box::new(EntryExtra {
            hard_link_to: Some(FileId(99)),
            ..Default::default()
        }));
        assert_listing_rejected(&listing(vec![unknown_hardlink]), tmp.path());

        let mut valid_hardlink = entry(b"second", EntryKind::File);
        valid_hardlink.extra = Some(Box::new(EntryExtra {
            hard_link_to: Some(FileId(1)),
            ..Default::default()
        }));
        let valid_entries = listing(vec![entry(b"first", EntryKind::File), valid_hardlink]);
        let mut seen = HashSet::from([FileId(0)]);
        assert!(validate_listing(&valid_entries, &table(tmp.path()), &mut seen).is_ok());
        assert!(validate_listing(&valid_entries, &table(tmp.path()), &mut seen).is_err());
    }

    #[test]
    fn basis_hash_helpers_copy_exact_ranges_and_report_truncation() {
        let tmp = tempfile::tempdir().unwrap();
        let basis_path = tmp.path().join("basis");
        fs::write(&basis_path, b"0123456789").unwrap();
        let basis = File::open(basis_path).unwrap();
        let mut hasher = blake3::Hasher::new();
        hash_basis_region(&basis, 2, 4, &mut hasher).unwrap();
        assert_eq!(hasher.finalize(), blake3::hash(b"2345"));

        let output_path = tmp.path().join("output");
        let mut output = File::create(&output_path).unwrap();
        let mut copy_hasher = blake3::Hasher::new();
        copy_from_basis_hashing(&basis, 4, 3, &mut output, &mut copy_hasher).unwrap();
        assert_eq!(fs::read(output_path).unwrap(), b"456");
        assert_eq!(copy_hasher.finalize(), blake3::hash(b"456"));

        assert_eq!(
            hash_basis_region(&basis, 9, 2, &mut blake3::Hasher::new())
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
        let mut output = File::create(tmp.path().join("truncated-output")).unwrap();
        assert_eq!(
            copy_from_basis_hashing(&basis, 9, 2, &mut output, &mut blake3::Hasher::new())
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn source_entry_match_checks_kind_size_and_timestamp() {
        let mut stat = srsync_fs::RawStat {
            kind: EntryKind::File,
            size: 5,
            mtime: Timestamp { secs: 4, nanos: 7 },
            mode: 0,
            uid: 0,
            gid: 0,
            dev: 0,
            ino: 0,
            nlink: 0,
        };
        let source = Entry {
            name: b"file".to_vec(),
            kind: EntryKind::File,
            size: 5,
            mtime: stat.mtime,
            mode: 0,
            uid: 0,
            gid: 0,
            extra: None,
        };
        assert!(source_matches_entry(stat, &source));
        stat.kind = EntryKind::Dir;
        assert!(!source_matches_entry(stat, &source));
        stat.kind = EntryKind::File;
        stat.size += 1;
        assert!(!source_matches_entry(stat, &source));
        stat.size = source.size;
        stat.mtime.nanos += 1;
        assert!(!source_matches_entry(stat, &source));
    }
}
