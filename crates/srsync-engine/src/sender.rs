use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crossbeam_channel as cb;
use rayon::prelude::*;
use srsync_delta::{BasisIndex, DeltaOpRef, compute_delta_borrowed};
use srsync_fs::{
    IdCache, Located, PlatformFs, RawEntry, SafeRoot, escape_display, fstat, is_reserved_name,
    lstat_at, open_dir_at, open_file_ro, readlink_at,
};
use srsync_proto::{
    BatchItem, ChunkParams, ChunkSig, DirListing, Entry, EntryExtra, EntryKind, Event,
    FileErrorKind, FileId, ListEnd, ListFrame, MAX_BASES, MAX_BATCH_FILES, MAX_CHUNKS_PER_BASIS,
    MAX_CHUNKS_PER_SIG_PART, MAX_DATA, MAX_DEPTH, MAX_ENTRIES_PER_LISTING, MAX_SYMLINK_TARGET,
    Phase, RequestFrame, Role, TransferFrame, WarnCode, caps, codec, read_frame_async,
    split_relative, stream_kind, validate_chunk_params, write_frame,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc};

use crate::bridge::{ChannelWriter, PUMP_QUEUE, PUMP_SLAB, RateLimiter, pump_out};
use crate::compress::should_compress_name;
use crate::error::EngineError;
use crate::filter::FilterSet;
use crate::metered::{MeteredSender, StageMeter};
use crate::{SessionCtx, SourceSpec};

const READ_SLAB: usize = 1 << 20;

/// Compact table mapping `FileId` back to `(source_root_idx, relative_components, EntryKind)` (§8.1).
pub struct FileTable {
    roots: Vec<Arc<SafeRoot>>,
    /// Base relative components of each source root inside its `SafeRoot`.
    root_bases: Vec<Vec<Vec<u8>>>,
    dirs: RwLock<HashMap<FileId, DirRecord>>,
    listings: RwLock<Vec<ListingRecord>>,
}

struct DirRecord {
    parent: Option<FileId>,
    name: Box<[u8]>,
}

struct ListingRecord {
    first: FileId,
    dir: FileId,
    source_root: u32,
    kinds: Box<[EntryKind]>,
    name_ends: Box<[u32]>,
    names: Box<[u8]>,
}

pub struct ResolvedSource {
    pub root: Arc<SafeRoot>,
    pub components: Vec<Vec<u8>>,
    pub kind: EntryKind,
}

impl FileTable {
    pub fn new(roots: Vec<Arc<SafeRoot>>, root_bases: Vec<Vec<Vec<u8>>>) -> Self {
        Self {
            roots,
            root_bases,
            dirs: RwLock::new(HashMap::new()),
            listings: RwLock::new(Vec::new()),
        }
    }

    pub fn register_dir(&self, id: FileId, parent: Option<FileId>, name: Vec<u8>) {
        if let Ok(mut g) = self.dirs.write() {
            g.insert(
                id,
                DirRecord {
                    parent,
                    name: name.into_boxed_slice(),
                },
            );
        }
    }

    pub fn register_listing(
        &self,
        first: FileId,
        dir: FileId,
        source_root: u32,
        entries: &[Entry],
    ) {
        if entries.is_empty() {
            return;
        }
        let mut kinds = Vec::with_capacity(entries.len());
        let mut name_ends = Vec::with_capacity(entries.len());
        let mut names = Vec::new();
        for e in entries {
            kinds.push(e.kind);
            names.extend_from_slice(&e.name);
            name_ends.push(names.len() as u32);
        }
        let rec = ListingRecord {
            first,
            dir,
            source_root,
            kinds: kinds.into_boxed_slice(),
            name_ends: name_ends.into_boxed_slice(),
            names: names.into_boxed_slice(),
        };
        if let Ok(mut g) = self.listings.write() {
            let pos = g.partition_point(|r| r.first < rec.first);
            g.insert(pos, rec);
        }
    }

    pub fn resolve(&self, id: FileId) -> Option<ResolvedSource> {
        let (dir_id, source_root, kind, leaf_name) = {
            let g = self.listings.read().ok()?;
            let idx = g.partition_point(|r| r.first <= id);
            if idx == 0 {
                return None;
            }
            let rec = &g[idx - 1];
            let offset = (id.0 - rec.first.0) as usize;
            if offset >= rec.kinds.len() {
                return None;
            }
            let start = if offset == 0 {
                0
            } else {
                rec.name_ends[offset - 1] as usize
            };
            let end = rec.name_ends[offset] as usize;
            (
                rec.dir,
                rec.source_root,
                rec.kinds[offset],
                rec.names[start..end].to_vec(),
            )
        };

        let mut rev_comps = vec![leaf_name];
        let mut cur = dir_id;
        {
            let dirs = self.dirs.read().ok()?;
            while cur != FileId(0) {
                let d = dirs.get(&cur)?;
                if !d.name.is_empty() {
                    rev_comps.push(d.name.to_vec());
                }
                match d.parent {
                    Some(p) => cur = p,
                    None => break,
                }
            }
        }
        rev_comps.reverse();

        let root = self.roots.get(source_root as usize)?.clone();
        let mut components = self.root_bases.get(source_root as usize)?.clone();
        components.extend(rev_comps);
        Some(ResolvedSource {
            root,
            components,
            kind,
        })
    }
}

struct WalkJob {
    dir_id: FileId,
    source_root: u32,
    components: Vec<Vec<u8>>,
    rel_prefix: Vec<u8>,
    depth: usize,
    root_dev: u64,
}

enum WalkReadError {
    DepthExceeded,
    Io(String),
}

#[derive(Default)]
struct SharedWalkState {
    next_id: AtomicU64,
    hard_links: Mutex<HashMap<(u64, u64), FileId>>,
    sent_uids: Mutex<HashSet<u32>>,
    sent_gids: Mutex<HashSet<u32>>,
    io_errors: AtomicU64,
}

impl SharedWalkState {
    fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            hard_links: Mutex::new(HashMap::new()),
            sent_uids: Mutex::new(HashSet::new()),
            sent_gids: Mutex::new(HashSet::new()),
            io_errors: AtomicU64::new(0),
        }
    }

    fn alloc_ids(&self, count: usize) -> FileId {
        FileId(self.next_id.fetch_add(count as u64, Ordering::Relaxed))
    }
}

pub async fn run_sender(
    ctx: SessionCtx,
    sources: Vec<SourceSpec>,
) -> Result<srsync_proto::SideStats, EngineError> {
    if sources.is_empty() {
        return Err(EngineError::PathError("no sources specified".into()));
    }
    let filters = Arc::new(
        FilterSet::compile(&ctx.options.filters)
            .map_err(|e| EngineError::Protocol(format!("invalid filter: {e}")))?,
    );

    let scan_meter = StageMeter::new("scan", ctx.tuning.io_threads as u32);
    let read_meter = StageMeter::new("read+delta", ctx.tuning.max_transfer_streams as u32);
    ctx.stats.register_meter(scan_meter.clone());
    ctx.stats.register_meter(read_meter.clone());

    let mut roots = Vec::with_capacity(sources.len());
    let mut root_bases = Vec::with_capacity(sources.len());
    for s in &sources {
        roots.push(s.root.clone());
        let mut base_comps: Vec<Vec<u8>> = split_relative(&s.path)
            .map_err(|e| EngineError::PathError(e.to_string()))?
            .into_iter()
            .map(|c| c.to_vec())
            .collect();
        if !s.trailing_slash && !base_comps.is_empty() {
            base_comps.pop();
        }
        root_bases.push(base_comps);
    }
    let file_table = Arc::new(FileTable::new(roots, root_bases));
    if let Some(local) = &ctx.local {
        local.set_file_table(file_table.clone());
    }

    // Open the unidirectional list stream first.
    let mut list_stream = ctx.link.open_uni().await.map_err(EngineError::Link)?;
    let use_list_zstd = (ctx.caps & caps::ZSTD) != 0;
    let list_codec = if use_list_zstd {
        codec::ZSTD
    } else {
        codec::NONE
    };
    list_stream
        .write_all(&[stream_kind::LIST, list_codec])
        .await
        .map_err(EngineError::Link)?;

    ctx.events.emit(Event::Phase(Phase::Scanning));

    // Start list pump + walk thread(s).
    let (list_slab_tx, list_slab_rx) = mpsc::channel(PUMP_QUEUE);
    let stats_list = ctx.stats.clone();
    let list_pump = tokio::spawn(async move {
        let res = pump_out(list_slab_rx, &mut list_stream, None).await;
        match res {
            Ok(bytes) => {
                stats_list
                    .xfer_list_bytes
                    .fetch_add(bytes, Ordering::Relaxed);
                let _ = list_stream.shutdown().await;
                Ok(())
            }
            Err(e) => {
                list_stream.reset(1);
                Err(EngineError::Link(e))
            }
        }
    });

    let walk_ctx = ctx.clone();
    let walk_table = file_table.clone();
    let walk_filters = filters.clone();
    let walk_meter = scan_meter.clone();
    let walk_root_bases = file_table.root_bases.clone();
    let walk_handle = tokio::task::spawn_blocking(move || {
        run_walk_and_encode(
            walk_ctx,
            sources,
            walk_root_bases,
            walk_table,
            walk_filters,
            walk_meter,
            list_slab_tx,
            use_list_zstd,
        )
    });

    // Concurrently accept transfer streams until finish or cancel.
    let limiter = ctx
        .options
        .bwlimit
        .filter(|&b| b > 0)
        .map(|b| Arc::new(RateLimiter::new(b)));
    let sem = Arc::new(Semaphore::new(
        ctx.tuning.max_transfer_streams.max(1) as usize
    ));
    let mut active_transfers = tokio::task::JoinSet::new();
    let mut transfer_started: Option<Instant> = None;

    loop {
        let accept = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => {
                break;
            }
            _ = ctx.finish.cancelled() => {
                break;
            }
            res = ctx.link.accept_bi() => res,
        };
        let (mut send_s, mut recv_s) = match accept {
            Ok(pair) => pair,
            Err(e) => {
                if ctx.finish.is_cancelled() {
                    break;
                }
                if ctx.cancel.is_cancelled() {
                    return Err(EngineError::Canceled);
                }
                // Check if walk failed first
                return Err(EngineError::Link(e));
            }
        };

        if transfer_started.is_none() {
            transfer_started = Some(Instant::now());
            ctx.events.emit(Event::Phase(Phase::Transferring));
        }

        let permit = match sem.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => break,
        };
        let t_ctx = ctx.clone();
        let t_table = file_table.clone();
        let t_limiter = limiter.clone();
        let t_meter = read_meter.clone();

        active_transfers.spawn(async move {
            let _permit = permit;
            let mut kind_byte = [0u8; 1];
            if let Err(e) = recv_s.read_exact(&mut kind_byte).await {
                send_s.reset(1);
                return Err(EngineError::Link(e));
            }
            if kind_byte[0] != stream_kind::TRANSFER {
                send_s.reset(2);
                return Err(EngineError::Protocol(format!(
                    "unexpected bidi stream kind: 0x{:02x}",
                    kind_byte[0]
                )));
            }
            serve_transfer_stream(t_ctx, t_table, t_limiter, t_meter, send_s, recv_s).await
        });
    }

    // Wait for active transfer tasks to drain.
    while let Some(res) = active_transfers.join_next().await {
        match res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                if !ctx.cancel.is_cancelled() && !ctx.finish.is_cancelled() {
                    return Err(e);
                }
            }
            Err(e) => {
                return Err(EngineError::Protocol(format!("transfer task panic: {e}")));
            }
        }
    }

    if let Some(t0) = transfer_started {
        ctx.stats
            .phase_transfer_us
            .store(t0.elapsed().as_micros() as u64, Ordering::Relaxed);
    }

    // Join walk and list pump.
    match walk_handle.await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            if !ctx.cancel.is_cancelled() {
                return Err(e);
            }
        }
        Err(e) => return Err(EngineError::Protocol(format!("walk task panic: {e}"))),
    }

    match list_pump.await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            if !ctx.cancel.is_cancelled() && !ctx.finish.is_cancelled() {
                return Err(e);
            }
        }
        Err(e) => return Err(EngineError::Protocol(format!("list pump panic: {e}"))),
    }

    if ctx.cancel.is_cancelled() {
        return Err(EngineError::Canceled);
    }

    Ok(ctx
        .stats
        .build_side_stats(Role::Sender, &ctx.location, ctx.link.net_stats()))
}

enum ListOutItem {
    Frame(ListFrame),
}

#[allow(clippy::too_many_arguments)]
fn run_walk_and_encode(
    ctx: SessionCtx,
    sources: Vec<SourceSpec>,
    root_bases: Vec<Vec<Vec<u8>>>,
    file_table: Arc<FileTable>,
    filters: Arc<FilterSet>,
    scan_meter: Arc<StageMeter>,
    list_slab_tx: mpsc::Sender<bytes::Bytes>,
    use_zstd: bool,
) -> Result<(), EngineError> {
    let scan_t0 = Instant::now();
    let (frame_tx, frame_rx) = cb::bounded::<ListOutItem>(64);
    let metered_tx = MeteredSender::new(frame_tx, scan_meter.clone());

    let cancel_enc = ctx.cancel.flag();
    let enc_handle = std::thread::Builder::new()
        .name("srsync-list-enc".into())
        .spawn(move || -> io::Result<()> {
            let cw = ChannelWriter::new(list_slab_tx, PUMP_SLAB);
            const FLUSH_INTERVAL: Duration = Duration::from_millis(10);
            if use_zstd {
                let mut enc = zstd::stream::write::Encoder::new(cw, 1)?;
                let mut last_flush = Instant::now();
                for item in &frame_rx {
                    if cancel_enc.load(Ordering::Relaxed) {
                        break;
                    }
                    let ListOutItem::Frame(frame) = item;
                    write_frame(&mut enc, &frame)?;
                    if last_flush.elapsed() >= FLUSH_INTERVAL {
                        enc.flush()?;
                        last_flush = Instant::now();
                    }
                }
                enc.finish()?.flush()?;
            } else {
                let mut w = cw;
                let mut last_flush = Instant::now();
                for item in &frame_rx {
                    if cancel_enc.load(Ordering::Relaxed) {
                        break;
                    }
                    let ListOutItem::Frame(frame) = item;
                    write_frame(&mut w, &frame)?;
                    if last_flush.elapsed() >= FLUSH_INTERVAL {
                        w.flush()?;
                        last_flush = Instant::now();
                    }
                }
                w.flush()?;
            }
            Ok(())
        })
        .map_err(|e| EngineError::Io {
            op: "spawn",
            path: "list-enc".into(),
            source: e,
        })?;

    let state = Arc::new(SharedWalkState::new());
    let id_cache = Arc::new(IdCache::new());

    // Resolve all sources at the virtual root FileId(0).
    let single_source = sources.len() == 1;
    let mut root_entry_meta: Option<Entry> = None;
    let mut root_entries_by_name: HashMap<Vec<u8>, (u32, Entry, bool, u64)> = HashMap::new();
    let mut sub_jobs: Vec<WalkJob> = Vec::new();

    for (src_idx, spec) in sources.iter().enumerate() {
        if ctx.cancel.is_cancelled() {
            return Err(EngineError::Canceled);
        }
        let loc = spec.root.locate(&spec.path, None).map_err(|e| {
            let msg = format_walk_err(spec, &e);
            EngineError::PathError(msg)
        })?;

        match loc {
            Located::Root => {
                let fd = spec.root.try_clone_root().map_err(|e| EngineError::Io {
                    op: "dup",
                    path: String::new(),
                    source: e,
                })?;
                let st = fstat(fd.as_fd()).map_err(|e| EngineError::Io {
                    op: "fstat",
                    path: String::new(),
                    source: e,
                })?;
                if single_source {
                    root_entry_meta = Some(Entry {
                        name: Vec::new(),
                        kind: EntryKind::Dir,
                        size: 0,
                        mtime: st.mtime,
                        mode: st.mode,
                        uid: st.uid,
                        gid: st.gid,
                        extra: None,
                    });
                }
                collect_dir_into_root(
                    &ctx,
                    src_idx as u32,
                    fd.as_fd(),
                    st.dev,
                    &filters,
                    &state,
                    &mut root_entries_by_name,
                )?;
            }
            Located::Entry { parent, name, kind } => {
                let Some(kind) = kind else {
                    return Err(EngineError::PathError(format!(
                        "{}: no such file or directory",
                        escape_display(&spec.path)
                    )));
                };
                match kind {
                    EntryKind::Dir if spec.trailing_slash => {
                        let fd = open_dir_at(parent.as_fd(), &name).map_err(|e| {
                            EngineError::PathError(format!("{}: {e}", escape_display(&spec.path)))
                        })?;
                        let st = fstat(fd.as_fd()).map_err(|e| EngineError::Io {
                            op: "fstat",
                            path: escape_display(&spec.path),
                            source: e,
                        })?;
                        if single_source {
                            root_entry_meta = Some(Entry {
                                name: Vec::new(),
                                kind: EntryKind::Dir,
                                size: 0,
                                mtime: st.mtime,
                                mode: st.mode,
                                uid: st.uid,
                                gid: st.gid,
                                extra: None,
                            });
                        }
                        collect_dir_into_root(
                            &ctx,
                            src_idx as u32,
                            fd.as_fd(),
                            st.dev,
                            &filters,
                            &state,
                            &mut root_entries_by_name,
                        )?;
                    }
                    EntryKind::Dir => {
                        // Directory without trailing slash: emit the directory itself at root.
                        let st = lstat_at(parent.as_fd(), &name).map_err(|e| EngineError::Io {
                            op: "lstat",
                            path: escape_display(&spec.path),
                            source: e,
                        })?;
                        if !filters.is_included(&name, true) {
                            ctx.stats.scan_excluded.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let can_recurse = ctx.options.recursive;
                        let entry = Entry {
                            name: name.clone(),
                            kind: EntryKind::Dir,
                            size: 0,
                            mtime: st.mtime,
                            mode: st.mode,
                            uid: st.uid,
                            gid: st.gid,
                            extra: None,
                        };
                        insert_root_entry(
                            &ctx,
                            &mut root_entries_by_name,
                            name,
                            src_idx as u32,
                            entry,
                            can_recurse,
                            st.dev,
                        );
                    }
                    EntryKind::File | EntryKind::Symlink | EntryKind::Special => {
                        if spec.trailing_slash {
                            let suffix = if kind == EntryKind::Symlink {
                                " (symbolic links are not followed)"
                            } else {
                                ""
                            };
                            return Err(EngineError::PathError(format!(
                                "{}: not a directory{suffix}",
                                escape_display(&spec.path)
                            )));
                        }
                        if kind == EntryKind::Symlink && !ctx.options.preserve.links {
                            continue;
                        }
                        let st = lstat_at(parent.as_fd(), &name).map_err(|e| EngineError::Io {
                            op: "lstat",
                            path: escape_display(&spec.path),
                            source: e,
                        })?;
                        if !filters.is_included(&name, false) {
                            ctx.stats.scan_excluded.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let extra = build_entry_extra(
                            &ctx,
                            parent.as_fd(),
                            &name,
                            kind,
                            st.dev,
                            st.ino,
                            st.nlink,
                            None,
                            &state,
                        );
                        let entry = Entry {
                            name: name.clone(),
                            kind,
                            size: if kind == EntryKind::File { st.size } else { 0 },
                            mtime: st.mtime,
                            mode: st.mode,
                            uid: st.uid,
                            gid: st.gid,
                            extra,
                        };
                        insert_root_entry(
                            &ctx,
                            &mut root_entries_by_name,
                            name,
                            src_idx as u32,
                            entry,
                            false,
                            st.dev,
                        );
                    }
                }
            }
        }
    }

    // Emit Begin FIRST (§7.4), then IdMap for root entry if needed.
    let root_id_slice = root_entry_meta.clone();
    metered_tx
        .send(ListOutItem::Frame(ListFrame::Begin {
            root: root_entry_meta,
        }))
        .map_err(|_| EngineError::Canceled)?;
    if let Some(ref root_e) = root_id_slice {
        emit_id_map_if_needed(
            &ctx,
            &id_cache,
            &state,
            &metered_tx,
            std::slice::from_ref(root_e),
        )?;
    }

    // Sort root entries by name bytes and emit root DirListing(s).
    type RootItem = (Vec<u8>, u32, Entry, bool, u64);
    let mut sorted_root: Vec<RootItem> = root_entries_by_name
        .into_iter()
        .map(|(k, (sidx, e, recurse, dev))| (k, sidx, e, recurse, dev))
        .collect();
    sorted_root.sort_by(|a, b| a.0.cmp(&b.0));

    // Group root listing chunks (preserving order; register each entry's source_root!).
    // Since multiple sources may contribute to FileId(0), register per-source contiguous slices
    // in FileTable while keeping one sorted DirListing stream.
    let total_root = sorted_root.len();
    if total_root == 0 {
        metered_tx
            .send(ListOutItem::Frame(ListFrame::Dir(DirListing {
                dir: FileId(0),
                first: FileId(1),
                entries: Vec::new(),
                last: true,
            })))
            .map_err(|_| EngineError::Canceled)?;
    } else {
        let mut idx = 0usize;
        while idx < total_root {
            let end = (idx + MAX_ENTRIES_PER_LISTING).min(total_root);
            let is_last = end == total_root;
            let chunk_len = end - idx;
            let first_id = state.alloc_ids(chunk_len);
            let mut entries = Vec::with_capacity(chunk_len);

            for (offset, (_, sidx, entry, recurse, root_dev)) in
                sorted_root[idx..end].iter_mut().enumerate()
            {
                let fid = FileId(first_id.0 + offset as u64);
                tracing::trace!(target: "srsync::scan", id = fid.0, "root entry");
                count_scanned(&ctx, entry);
                scan_meter.inc_items(1);
                if entry.kind == EntryKind::Dir {
                    file_table.register_dir(fid, Some(FileId(0)), entry.name.clone());
                    if ctx.options.recursive && *recurse {
                        let mut components = root_bases[*sidx as usize].clone();
                        components.push(entry.name.clone());
                        sub_jobs.push(WalkJob {
                            dir_id: fid,
                            source_root: *sidx,
                            components,
                            rel_prefix: entry.name.clone(),
                            depth: 1,
                            root_dev: *root_dev,
                        });
                    }
                }
                entries.push(entry.clone());
            }

            // Register each entry in FileTable (grouping contiguous runs with same source_root)
            let mut run_start = 0usize;
            while run_start < chunk_len {
                let sidx = sorted_root[idx + run_start].1;
                let mut run_end = run_start + 1;
                while run_end < chunk_len && sorted_root[idx + run_end].1 == sidx {
                    run_end += 1;
                }
                file_table.register_listing(
                    FileId(first_id.0 + run_start as u64),
                    FileId(0),
                    sidx,
                    &entries[run_start..run_end],
                );
                run_start = run_end;
            }

            emit_id_map_if_needed(&ctx, &id_cache, &state, &metered_tx, &entries)?;
            metered_tx
                .send(ListOutItem::Frame(ListFrame::Dir(DirListing {
                    dir: FileId(0),
                    first: first_id,
                    entries,
                    last: is_last,
                })))
                .map_err(|_| EngineError::Canceled)?;
            idx = end;
        }
    }

    // BFS/DFS walk of subdirectories. Push parent listing BEFORE enqueuing children (§7.4 rule 2).
    if ctx.options.recursive && !sub_jobs.is_empty() {
        let mut queue = std::collections::VecDeque::from(sub_jobs);
        let worker_count = ctx.tuning.io_threads.max(1);
        let walk_pool = rayon::ThreadPoolBuilder::new()
            .num_threads(worker_count)
            .build()
            .map_err(|error| {
                EngineError::Protocol(format!("could not create directory scan workers: {error}"))
            })?;
        while !queue.is_empty() {
            if ctx.cancel.is_cancelled() {
                break;
            }
            let wave_size = queue.len().min(worker_count);
            let wave: Vec<WalkJob> = queue.drain(..wave_size).collect();
            let wave_results: Vec<_> = walk_pool.install(|| {
                wave.into_par_iter()
                    .map(|job| {
                        if job.depth > MAX_DEPTH {
                            return (job, Err(WalkReadError::DepthExceeded));
                        }
                        let components: Vec<&[u8]> =
                            job.components.iter().map(Vec::as_slice).collect();
                        let result = sources[job.source_root as usize]
                            .root
                            .open_dir(&components, None)
                            .map_err(|error| WalkReadError::Io(error.to_string()))
                            .and_then(|dir_fd| {
                                let mut entries = Vec::new();
                                ctx.fs
                                    .read_dir(dir_fd.as_fd(), &mut entries)
                                    .map_err(|error| WalkReadError::Io(error.to_string()))?;
                                entries.sort_by(|a, b| a.name.cmp(&b.name));
                                let mut excluded = 0u64;
                                entries.retain(|raw| {
                                    if is_reserved_name(&raw.name)
                                        || (raw.kind == EntryKind::Symlink
                                            && !ctx.options.preserve.links)
                                    {
                                        return false;
                                    }
                                    let mut rel = Vec::with_capacity(
                                        job.rel_prefix.len() + 1 + raw.name.len(),
                                    );
                                    if !job.rel_prefix.is_empty() {
                                        rel.extend_from_slice(&job.rel_prefix);
                                        rel.push(b'/');
                                    }
                                    rel.extend_from_slice(&raw.name);
                                    let included =
                                        filters.is_included(&rel, raw.kind == EntryKind::Dir);
                                    if !included {
                                        excluded = excluded.saturating_add(1);
                                    }
                                    included
                                });
                                Ok((dir_fd, entries, excluded))
                            });
                        (job, result)
                    })
                    .collect()
            });

            for (job, result) in wave_results {
                if ctx.cancel.is_cancelled() {
                    break;
                }
                let (dir_fd, mut raw_buf, excluded) = match result {
                    Ok(value) => value,
                    Err(WalkReadError::DepthExceeded) => {
                        state.io_errors.fetch_add(1, Ordering::Relaxed);
                        let _ = metered_tx.send(ListOutItem::Frame(ListFrame::SourceError {
                            dir: job.dir_id,
                            name: Vec::new(),
                            message: "directory depth exceeds 1024".into(),
                        }));
                        continue;
                    }
                    Err(WalkReadError::Io(message)) => {
                        state.io_errors.fetch_add(1, Ordering::Relaxed);
                        ctx.stats.scan_io_errors.fetch_add(1, Ordering::Relaxed);
                        let _ = metered_tx.send(ListOutItem::Frame(ListFrame::SourceError {
                            dir: job.dir_id,
                            name: Vec::new(),
                            message,
                        }));
                        let _ = metered_tx.send(ListOutItem::Frame(ListFrame::Dir(DirListing {
                            dir: job.dir_id,
                            first: state.alloc_ids(0),
                            entries: Vec::new(),
                            last: true,
                        })));
                        continue;
                    }
                };
                if excluded > 0 {
                    ctx.stats
                        .scan_excluded
                        .fetch_add(excluded, Ordering::Relaxed);
                }

                let mut entries = Vec::with_capacity(raw_buf.len());
                let mut raw_kept: Vec<RawEntry> = Vec::with_capacity(raw_buf.len());

                for raw in raw_buf.drain(..) {
                    raw_kept.push(raw);
                }

                let first_id = state.alloc_ids(raw_kept.len());
                let mut next_children: Vec<WalkJob> = Vec::new();
                let mut empty_child_dirs: Vec<FileId> = Vec::new();

                for (i, raw) in raw_kept.into_iter().enumerate() {
                    let fid = FileId(first_id.0 + i as u64);
                    let extra = build_entry_extra(
                        &ctx,
                        dir_fd.as_fd(),
                        &raw.name,
                        raw.kind,
                        raw.dev,
                        raw.ino,
                        raw.nlink,
                        Some(fid),
                        &state,
                    );
                    let entry = Entry {
                        name: raw.name.clone(),
                        kind: raw.kind,
                        size: if raw.kind == EntryKind::File {
                            raw.size
                        } else {
                            0
                        },
                        mtime: raw.mtime,
                        mode: raw.mode,
                        uid: raw.uid,
                        gid: raw.gid,
                        extra,
                    };
                    count_scanned(&ctx, &entry);
                    scan_meter.inc_items(1);

                    if raw.kind == EntryKind::Dir {
                        file_table.register_dir(fid, Some(job.dir_id), raw.name.clone());
                        let same_fs = !ctx.options.one_file_system || raw.dev == job.root_dev;
                        if same_fs {
                            let mut child_comps = job.components.clone();
                            child_comps.push(raw.name.clone());
                            let mut child_rel =
                                Vec::with_capacity(job.rel_prefix.len() + 1 + raw.name.len());
                            if !job.rel_prefix.is_empty() {
                                child_rel.extend_from_slice(&job.rel_prefix);
                                child_rel.push(b'/');
                            }
                            child_rel.extend_from_slice(&raw.name);
                            next_children.push(WalkJob {
                                dir_id: fid,
                                source_root: job.source_root,
                                components: child_comps,
                                rel_prefix: child_rel,
                                depth: job.depth + 1,
                                root_dev: job.root_dev,
                            });
                        } else {
                            // Different filesystem under -x: emit empty listing AFTER parent listing
                            empty_child_dirs.push(fid);
                        }
                    }
                    entries.push(entry);
                }
                drop(dir_fd);

                file_table.register_listing(first_id, job.dir_id, job.source_root, &entries);

                // Emit DirListing in chunks of <= MAX_ENTRIES_PER_LISTING
                if entries.is_empty() {
                    metered_tx
                        .send(ListOutItem::Frame(ListFrame::Dir(DirListing {
                            dir: job.dir_id,
                            first: first_id,
                            entries: Vec::new(),
                            last: true,
                        })))
                        .map_err(|_| EngineError::Canceled)?;
                } else {
                    let mut offset = 0usize;
                    while offset < entries.len() {
                        let end = (offset + MAX_ENTRIES_PER_LISTING).min(entries.len());
                        let is_last = end == entries.len();
                        let slice = entries[offset..end].to_vec();
                        emit_id_map_if_needed(&ctx, &id_cache, &state, &metered_tx, &slice)?;
                        metered_tx
                            .send(ListOutItem::Frame(ListFrame::Dir(DirListing {
                                dir: job.dir_id,
                                first: FileId(first_id.0 + offset as u64),
                                entries: slice,
                                last: is_last,
                            })))
                            .map_err(|_| EngineError::Canceled)?;
                        offset = end;
                    }
                }

                // Emit empty listings for -x cross-filesystem child dirs AFTER parent listing.
                for child_fid in empty_child_dirs {
                    let _ = metered_tx.send(ListOutItem::Frame(ListFrame::Dir(DirListing {
                        dir: child_fid,
                        first: state.alloc_ids(0),
                        entries: Vec::new(),
                        last: true,
                    })));
                }

                // Enqueue children ONLY AFTER parent DirListing has been sent!
                for child in next_children {
                    queue.push_back(child);
                }
            }
        }
    }

    // Emit ListEnd
    let list_end = ListEnd {
        dirs: ctx.stats.scan_dirs.load(Ordering::Relaxed),
        files: ctx.stats.scan_files.load(Ordering::Relaxed),
        bytes: ctx.stats.scan_bytes.load(Ordering::Relaxed),
        io_errors: state.io_errors.load(Ordering::Relaxed) as u32,
    };
    let _ = metered_tx.send(ListOutItem::Frame(ListFrame::End(list_end)));
    drop(metered_tx);

    ctx.events.counters.scan_done.store(true, Ordering::Relaxed);
    ctx.stats
        .phase_scan_us
        .store(scan_t0.elapsed().as_micros() as u64, Ordering::Relaxed);

    match enc_handle.join() {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(EngineError::Link(e)),
        Err(_) => Err(EngineError::Protocol("list encoder thread panicked".into())),
    }
}

fn collect_dir_into_root(
    ctx: &SessionCtx,
    src_idx: u32,
    dir_fd: std::os::fd::BorrowedFd<'_>,
    root_dev: u64,
    filters: &FilterSet,
    state: &SharedWalkState,
    out: &mut HashMap<Vec<u8>, (u32, Entry, bool, u64)>,
) -> Result<(), EngineError> {
    let mut raw_entries = Vec::new();
    ctx.fs
        .read_dir(dir_fd, &mut raw_entries)
        .map_err(|e| EngineError::Io {
            op: "readdir",
            path: String::new(),
            source: e,
        })?;
    raw_entries.sort_by(|a, b| a.name.cmp(&b.name));
    for raw in raw_entries {
        if is_reserved_name(&raw.name) {
            continue;
        }
        let is_dir = raw.kind == EntryKind::Dir;
        if !filters.is_included(&raw.name, is_dir) {
            ctx.stats.scan_excluded.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        if raw.kind == EntryKind::Symlink && !ctx.options.preserve.links {
            continue;
        }
        let extra = build_entry_extra(
            ctx, dir_fd, &raw.name, raw.kind, raw.dev, raw.ino, raw.nlink, None, state,
        );
        let recurse = raw.kind == EntryKind::Dir
            && ctx.options.recursive
            && (!ctx.options.one_file_system || raw.dev == root_dev);
        let entry = Entry {
            name: raw.name.clone(),
            kind: raw.kind,
            size: if raw.kind == EntryKind::File {
                raw.size
            } else {
                0
            },
            mtime: raw.mtime,
            mode: raw.mode,
            uid: raw.uid,
            gid: raw.gid,
            extra,
        };
        insert_root_entry(ctx, out, raw.name, src_idx, entry, recurse, root_dev);
    }
    Ok(())
}

fn insert_root_entry(
    ctx: &SessionCtx,
    out: &mut HashMap<Vec<u8>, (u32, Entry, bool, u64)>,
    name: Vec<u8>,
    src_idx: u32,
    entry: Entry,
    recurse: bool,
    root_dev: u64,
) {
    if out.contains_key(&name) {
        ctx.stats.warnings.fetch_add(1, Ordering::Relaxed);
        ctx.events.counters.warnings.fetch_add(1, Ordering::Relaxed);
        ctx.events.emit(Event::Warning {
            path: Some(name.clone()),
            code: WarnCode::DuplicateRootEntry,
            message: format!(
                "duplicate root entry {}; later source wins",
                escape_display(&name)
            ),
        });
    }
    out.insert(name, (src_idx, entry, recurse, root_dev));
}

#[allow(clippy::too_many_arguments)]
fn build_entry_extra(
    ctx: &SessionCtx,
    dir_fd: std::os::fd::BorrowedFd<'_>,
    name: &[u8],
    kind: EntryKind,
    dev: u64,
    ino: u64,
    nlink: u64,
    this_id: Option<FileId>,
    state: &SharedWalkState,
) -> Option<Box<EntryExtra>> {
    let mut extra = EntryExtra::default();
    let mut any = false;

    if kind == EntryKind::Symlink
        && let Ok(target) = readlink_at(dir_fd, name)
        && target.len() <= MAX_SYMLINK_TARGET
    {
        extra.link_target = Some(target);
        any = true;
    }

    if ctx.options.preserve.hard_links
        && (ctx.caps & caps::HARD_LINKS) != 0
        && kind == EntryKind::File
        && nlink > 1
        && let Some(fid) = this_id
        && let Ok(mut hl) = state.hard_links.lock()
    {
        if let Some(&first_id) = hl.get(&(dev, ino)) {
            extra.hard_link_to = Some(first_id);
            any = true;
        } else {
            hl.insert((dev, ino), fid);
        }
    }

    if ctx.options.preserve.xattrs
        && (ctx.caps & caps::XATTRS) != 0
        && kind == EntryKind::File
        && let Ok(file) = open_file_ro(dir_fd, name)
        && let Ok(xattrs) = ctx.fs.list_xattrs(file.as_fd())
        && !xattrs.is_empty()
    {
        extra.xattrs = xattrs;
        any = true;
    }

    if any { Some(Box::new(extra)) } else { None }
}

fn emit_id_map_if_needed(
    ctx: &SessionCtx,
    id_cache: &IdCache,
    state: &SharedWalkState,
    tx: &MeteredSender<ListOutItem>,
    entries: &[Entry],
) -> Result<(), EngineError> {
    if ctx.options.numeric_ids
        || (ctx.caps & caps::ID_NAMES) == 0
        || (!ctx.options.preserve.owner && !ctx.options.preserve.group)
    {
        return Ok(());
    }
    let mut new_users = Vec::new();
    let mut new_groups = Vec::new();
    for e in entries {
        if ctx.options.preserve.owner
            && let Ok(mut su) = state.sent_uids.lock()
            && su.insert(e.uid)
            && let Some(name) = id_cache.user_name(e.uid)
        {
            new_users.push((e.uid, name));
        }
        if ctx.options.preserve.group
            && let Ok(mut sg) = state.sent_gids.lock()
            && sg.insert(e.gid)
            && let Some(name) = id_cache.group_name(e.gid)
        {
            new_groups.push((e.gid, name));
        }
    }
    if !new_users.is_empty() || !new_groups.is_empty() {
        tx.send(ListOutItem::Frame(ListFrame::IdMap {
            users: new_users,
            groups: new_groups,
        }))
        .map_err(|_| EngineError::Canceled)?;
    }
    Ok(())
}

fn count_scanned(ctx: &SessionCtx, entry: &Entry) {
    ctx.events
        .counters
        .scanned_entries
        .fetch_add(1, Ordering::Relaxed);
    match entry.kind {
        EntryKind::File => {
            ctx.stats.scan_files.fetch_add(1, Ordering::Relaxed);
            ctx.stats
                .scan_bytes
                .fetch_add(entry.size, Ordering::Relaxed);
            ctx.events
                .counters
                .scanned_bytes
                .fetch_add(entry.size, Ordering::Relaxed);
        }
        EntryKind::Dir => {
            ctx.stats.scan_dirs.fetch_add(1, Ordering::Relaxed);
        }
        EntryKind::Symlink => {
            ctx.stats.scan_symlinks.fetch_add(1, Ordering::Relaxed);
        }
        EntryKind::Special => {
            ctx.stats.scan_specials.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn format_walk_err(spec: &SourceSpec, err: &io::Error) -> String {
    if let Some((sub, is_link, inner)) = spec.root.diagnose_walk(&spec.path) {
        if is_link {
            return format!(
                "{}: not a directory (symbolic links are not followed)",
                escape_display(&sub)
            );
        }
        return format!("{}: {inner}", escape_display(&sub));
    }
    format!("{}: {err}", escape_display(&spec.path))
}

enum ParsedRequest {
    Full(FileId),
    Batch(Vec<BatchItem>),
    Delta {
        file: FileId,
        params: ChunkParams,
        sigs: Vec<Vec<ChunkSig>>,
    },
}

async fn serve_transfer_stream(
    ctx: SessionCtx,
    table: Arc<FileTable>,
    limiter: Option<Arc<RateLimiter>>,
    read_meter: Arc<StageMeter>,
    mut send_s: srsync_proto::BoxWrite,
    mut recv_s: srsync_proto::BoxRead,
) -> Result<(), EngineError> {
    let mut scratch = Vec::new();
    let first: RequestFrame = read_frame_async(&mut recv_s, &mut scratch)
        .await
        .map_err(EngineError::Link)?
        .ok_or_else(|| EngineError::Protocol("unexpected EOF reading transfer request".into()))?;

    let req = match first {
        RequestFrame::Full { file } => {
            expect_request_end(&mut recv_s, &mut scratch).await?;
            ParsedRequest::Full(file)
        }
        RequestFrame::Batch { files } => {
            if files.len() > MAX_BATCH_FILES {
                send_s.reset(2);
                return Err(EngineError::Protocol(
                    "batch exceeds MAX_BATCH_FILES".into(),
                ));
            }
            expect_request_end(&mut recv_s, &mut scratch).await?;
            ParsedRequest::Batch(files)
        }
        RequestFrame::Delta {
            file,
            params,
            bases,
        } => {
            if bases == 0 || bases > MAX_BASES {
                send_s.reset(2);
                return Err(EngineError::Protocol("invalid basis count".into()));
            }
            validate_chunk_params(params).map_err(|e| EngineError::Protocol(e.to_string()))?;
            let mut sigs: Vec<Vec<ChunkSig>> = vec![Vec::new(); bases as usize];
            let mut sig_bytes = 0u64;
            loop {
                let f: RequestFrame = read_frame_async(&mut recv_s, &mut scratch)
                    .await
                    .map_err(EngineError::Link)?
                    .ok_or_else(|| {
                        EngineError::Protocol("unexpected EOF reading delta signatures".into())
                    })?;
                sig_bytes += scratch.len() as u64;
                match f {
                    RequestFrame::SigPart { basis, chunks } => {
                        if basis >= bases || chunks.len() > MAX_CHUNKS_PER_SIG_PART {
                            send_s.reset(2);
                            return Err(EngineError::Protocol("invalid SigPart".into()));
                        }
                        let dst = &mut sigs[basis as usize];
                        if dst.len() + chunks.len() > MAX_CHUNKS_PER_BASIS {
                            send_s.reset(2);
                            return Err(EngineError::Protocol("basis chunks exceed limit".into()));
                        }
                        dst.extend(chunks);
                    }
                    RequestFrame::RequestEnd => break,
                    _ => {
                        send_s.reset(2);
                        return Err(EngineError::Protocol(
                            "unexpected frame in delta request".into(),
                        ));
                    }
                }
            }
            ctx.stats
                .xfer_signature_bytes
                .fetch_add(sig_bytes, Ordering::Relaxed);
            ParsedRequest::Delta { file, params, sigs }
        }
        _ => {
            send_s.reset(2);
            return Err(EngineError::Protocol(
                "unexpected initial request frame".into(),
            ));
        }
    };

    // Determine compression for this response stream.
    let compress_level = ctx
        .options
        .compress_level
        .filter(|_| (ctx.caps & caps::ZSTD) != 0);
    let use_zstd = match (&req, compress_level) {
        (_, None) => false,
        (ParsedRequest::Batch(_), Some(_)) => true,
        (ParsedRequest::Full(fid) | ParsedRequest::Delta { file: fid, .. }, Some(_)) => table
            .resolve(*fid)
            .and_then(|r| {
                r.components
                    .last()
                    .map(|n| should_compress_name(n, &ctx.options.skip_compress))
            })
            .unwrap_or(true),
    };
    let resp_codec = if use_zstd { codec::ZSTD } else { codec::NONE };
    send_s
        .write_all(&[resp_codec])
        .await
        .map_err(EngineError::Link)?;

    let (tx, rx) = mpsc::channel(PUMP_QUEUE);
    let stats_c = ctx.stats.clone();
    let worker_meter = read_meter.clone();
    let worker_ctx = ctx.clone();
    let zstd_lvl = compress_level.unwrap_or(3) as i32;

    let worker = tokio::task::spawn_blocking(move || -> io::Result<()> {
        let cw = ChannelWriter::new(tx, PUMP_SLAB).with_meter(worker_meter.clone());
        if use_zstd {
            let mut enc = zstd::stream::write::Encoder::new(cw, zstd_lvl)?;
            serve_request_sync(&worker_ctx, &table, req, &mut enc, true, &worker_meter)?;
            write_frame(&mut enc, &TransferFrame::StreamEnd)?;
            enc.finish()?.flush()?;
        } else {
            let mut w = cw;
            serve_request_sync(&worker_ctx, &table, req, &mut w, false, &worker_meter)?;
            write_frame(&mut w, &TransferFrame::StreamEnd)?;
            w.flush()?;
        }
        Ok(())
    });

    let pump_res = pump_out(rx, &mut send_s, limiter.as_deref()).await;
    let worker_res = worker.await;

    match (worker_res, pump_res) {
        (Ok(Ok(())), Ok(bytes)) => {
            stats_c
                .xfer_compressed_bytes
                .fetch_add(bytes, Ordering::Relaxed);
            let _ = send_s.shutdown().await;
            Ok(())
        }
        (_, Err(e)) => {
            send_s.reset(1);
            Err(EngineError::Link(e))
        }
        (Ok(Err(e)), _) => {
            send_s.reset(1);
            Err(EngineError::Link(e))
        }
        (Err(e), _) => {
            send_s.reset(1);
            Err(EngineError::Protocol(format!("sender worker panic: {e}")))
        }
    }
}

async fn expect_request_end(
    recv_s: &mut srsync_proto::BoxRead,
    scratch: &mut Vec<u8>,
) -> Result<(), EngineError> {
    match read_frame_async::<_, RequestFrame>(recv_s, scratch)
        .await
        .map_err(EngineError::Link)?
    {
        Some(RequestFrame::RequestEnd) => Ok(()),
        _ => Err(EngineError::Protocol("expected RequestEnd".into())),
    }
}

fn serve_request_sync<W: Write>(
    ctx: &SessionCtx,
    table: &FileTable,
    req: ParsedRequest,
    w: &mut W,
    flush_per_file: bool,
    meter: &StageMeter,
) -> io::Result<()> {
    match req {
        ParsedRequest::Full(fid) => {
            send_whole_file(ctx, table, fid, None, w)?;
            meter.inc_items(1);
        }
        ParsedRequest::Batch(items) => {
            for item in items {
                if ctx.cancel.is_cancelled() {
                    break;
                }
                send_whole_file(ctx, table, item.file, item.have, w)?;
                if flush_per_file {
                    w.flush()?;
                }
                meter.inc_items(1);
            }
        }
        ParsedRequest::Delta { file, params, sigs } => {
            send_delta_file(ctx, table, file, params, sigs, w)?;
            meter.inc_items(1);
        }
    }
    Ok(())
}

fn open_source_file(
    table: &FileTable,
    fid: FileId,
    fs: &dyn PlatformFs,
) -> Result<(File, srsync_fs::RawStat), (FileErrorKind, String)> {
    let Some(resolved) = table.resolve(fid) else {
        return Err((
            FileErrorKind::NotAFile,
            format!("unknown FileId({})", fid.0),
        ));
    };
    if resolved.kind != EntryKind::File {
        return Err((FileErrorKind::NotAFile, "not a regular file".into()));
    }
    let Some((leaf, parents)) = resolved.components.split_last() else {
        return Err((FileErrorKind::NotAFile, "empty source path".into()));
    };
    let parent_refs: Vec<&[u8]> = parents.iter().map(Vec::as_slice).collect();
    let dir_fd = resolved
        .root
        .open_dir(&parent_refs, None)
        .map_err(classify_fs_err)?;
    let file = open_file_ro(dir_fd.as_fd(), leaf).map_err(classify_fs_err)?;
    let st = fstat(file.as_fd()).map_err(classify_fs_err)?;
    if st.kind != EntryKind::File {
        return Err((FileErrorKind::NotAFile, "not a regular file".into()));
    }
    fs.advise_sequential(file.as_fd());
    Ok((file, st))
}

fn classify_fs_err(e: io::Error) -> (FileErrorKind, String) {
    let kind = match e.kind() {
        io::ErrorKind::NotFound => FileErrorKind::Vanished,
        io::ErrorKind::PermissionDenied => FileErrorKind::PermissionDenied,
        _ => FileErrorKind::Io,
    };
    (kind, e.to_string())
}

fn send_whole_file<W: Write>(
    ctx: &SessionCtx,
    table: &FileTable,
    fid: FileId,
    have_hash: Option<[u8; 32]>,
    w: &mut W,
) -> io::Result<()> {
    let (mut file, st_before) = match open_source_file(table, fid, ctx.fs.as_ref()) {
        Ok(x) => x,
        Err((kind, message)) => {
            return write_frame(
                w,
                &TransferFrame::FileError {
                    file: fid,
                    kind,
                    message,
                },
            );
        }
    };

    // For batch --checksum: read into buffer (small file <= 64 KiB) and compare hash first!
    if let Some(have) = have_hash {
        let mut buf = Vec::with_capacity(st_before.size.min(READ_SLAB as u64) as usize);
        let t_read = Instant::now();
        if let Err(e) = file.read_to_end(&mut buf) {
            let (kind, message) = classify_fs_err(e);
            return write_frame(
                w,
                &TransferFrame::FileError {
                    file: fid,
                    kind,
                    message,
                },
            );
        }
        ctx.stats
            .disk_read_bytes
            .fetch_add(buf.len() as u64, Ordering::Relaxed);
        ctx.stats.disk_read_ops.fetch_add(1, Ordering::Relaxed);
        ctx.stats
            .disk_read_us
            .fetch_add(t_read.elapsed().as_micros() as u64, Ordering::Relaxed);

        let t_hash = Instant::now();
        let hash = blake3::hash(&buf);
        ctx.stats
            .cpu_hash_bytes
            .fetch_add(buf.len() as u64, Ordering::Relaxed);
        ctx.stats
            .cpu_hash_us
            .fetch_add(t_hash.elapsed().as_micros() as u64, Ordering::Relaxed);
        if hash.as_bytes() == &have {
            return write_frame(w, &TransferFrame::Unchanged { file: fid });
        }

        let st_after = fstat(file.as_fd()).unwrap_or(st_before);
        let changed_during_read =
            st_after.size != st_before.size || st_after.mtime != st_before.mtime;
        write_frame(
            w,
            &TransferFrame::FileHeader {
                file: fid,
                size: buf.len() as u64,
                mtime: st_before.mtime,
            },
        )?;
        for chunk in buf.chunks(MAX_DATA) {
            write_frame(
                w,
                &TransferFrame::Data {
                    len: chunk.len() as u32,
                },
            )?;
            w.write_all(chunk)?;
        }
        return write_frame(
            w,
            &TransferFrame::FileEnd {
                len: buf.len() as u64,
                hash: *hash.as_bytes(),
                changed_during_read,
            },
        );
    }

    write_frame(
        w,
        &TransferFrame::FileHeader {
            file: fid,
            size: st_before.size,
            mtime: st_before.mtime,
        },
    )?;

    let mut buf = vec![0u8; READ_SLAB.min(MAX_DATA)];
    let mut hasher = blake3::Hasher::new();
    let mut total = 0u64;
    loop {
        if ctx.cancel.is_cancelled() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        let t_read = Instant::now();
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                let (kind, message) = classify_fs_err(e);
                return write_frame(
                    w,
                    &TransferFrame::FileError {
                        file: fid,
                        kind,
                        message,
                    },
                );
            }
        };
        ctx.stats
            .disk_read_bytes
            .fetch_add(n as u64, Ordering::Relaxed);
        ctx.stats.disk_read_ops.fetch_add(1, Ordering::Relaxed);
        ctx.stats
            .disk_read_us
            .fetch_add(t_read.elapsed().as_micros() as u64, Ordering::Relaxed);

        let t_hash = Instant::now();
        if n >= (1 << 20) {
            hasher.update_rayon(&buf[..n]);
        } else {
            hasher.update(&buf[..n]);
        }
        ctx.stats
            .cpu_hash_bytes
            .fetch_add(n as u64, Ordering::Relaxed);
        ctx.stats
            .cpu_hash_us
            .fetch_add(t_hash.elapsed().as_micros() as u64, Ordering::Relaxed);

        write_frame(w, &TransferFrame::Data { len: n as u32 })?;
        w.write_all(&buf[..n])?;
        total += n as u64;
    }

    let st_after = fstat(file.as_fd()).unwrap_or(st_before);
    let changed_during_read = st_after.size != st_before.size
        || st_after.mtime != st_before.mtime
        || total != st_before.size;
    let hash = hasher.finalize();
    write_frame(
        w,
        &TransferFrame::FileEnd {
            len: total,
            hash: *hash.as_bytes(),
            changed_during_read,
        },
    )
}

fn send_delta_file<W: Write>(
    ctx: &SessionCtx,
    table: &FileTable,
    fid: FileId,
    params: ChunkParams,
    sigs: Vec<Vec<ChunkSig>>,
    w: &mut W,
) -> io::Result<()> {
    let (file, st_before) = match open_source_file(table, fid, ctx.fs.as_ref()) {
        Ok(x) => x,
        Err((kind, message)) => {
            return write_frame(
                w,
                &TransferFrame::FileError {
                    file: fid,
                    kind,
                    message,
                },
            );
        }
    };

    let mut index = BasisIndex::default();
    for s in &sigs {
        index.add_basis_sigs(s);
    }

    write_frame(
        w,
        &TransferFrame::FileHeader {
            file: fid,
            size: st_before.size,
            mtime: st_before.mtime,
        },
    )?;

    let t_chunk = Instant::now();
    let sum = compute_delta_borrowed(&file, params, &index, |op| match op {
        DeltaOpRef::Copy {
            basis,
            first,
            count,
        } => write_frame(
            w,
            &TransferFrame::Copy {
                basis,
                first,
                count,
            },
        ),
        DeltaOpRef::Data(slice) => {
            for part in slice.chunks(MAX_DATA) {
                write_frame(
                    w,
                    &TransferFrame::Data {
                        len: part.len() as u32,
                    },
                )?;
                w.write_all(part)?;
            }
            Ok(())
        }
    })?;

    ctx.stats
        .disk_read_bytes
        .fetch_add(sum.len, Ordering::Relaxed);
    ctx.stats
        .cpu_chunk_bytes
        .fetch_add(sum.len, Ordering::Relaxed);
    ctx.stats
        .cpu_chunk_us
        .fetch_add(t_chunk.elapsed().as_micros() as u64, Ordering::Relaxed);
    ctx.stats
        .cpu_hash_bytes
        .fetch_add(sum.len, Ordering::Relaxed);

    let st_after = fstat(file.as_fd()).unwrap_or(st_before);
    let changed_during_read = st_after.size != st_before.size
        || st_after.mtime != st_before.mtime
        || sum.len != st_before.size;

    write_frame(
        w,
        &TransferFrame::FileEnd {
            len: sum.len,
            hash: *sum.hash.as_bytes(),
            changed_during_read,
        },
    )
}

#[cfg(test)]
mod file_table_tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    fn entry(name: &[u8], kind: EntryKind) -> Entry {
        Entry {
            name: name.to_vec(),
            kind,
            size: 0,
            mtime: srsync_proto::Timestamp { secs: 0, nanos: 0 },
            mode: 0,
            uid: 0,
            gid: 0,
            extra: None,
        }
    }

    #[test]
    fn file_table_resolves_sorted_listings_and_handles_invalid_ids() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Arc::new(SafeRoot::open(tmp.path()).unwrap());
        let table = FileTable::new(vec![root.clone()], vec![vec![b"base".to_vec()]]);
        table.register_dir(FileId(1), Some(FileId(0)), b"parent".to_vec());
        table.register_dir(FileId(3), Some(FileId(1)), b"child".to_vec());
        table.register_listing(
            FileId(20),
            FileId(3),
            0,
            &[
                entry(b"second", EntryKind::File),
                entry(b"third", EntryKind::Symlink),
            ],
        );
        table.register_listing(
            FileId(10),
            FileId(1),
            0,
            &[
                entry(b"first", EntryKind::File),
                entry(b"nested", EntryKind::Dir),
            ],
        );
        table.register_listing(FileId(30), FileId(1), 0, &[]);

        let first = table.resolve(FileId(10)).unwrap();
        assert!(Arc::ptr_eq(&first.root, &root));
        assert_eq!(
            first.components,
            vec![b"base".to_vec(), b"parent".to_vec(), b"first".to_vec()]
        );
        assert_eq!(first.kind, EntryKind::File);

        let nested = table.resolve(FileId(11)).unwrap();
        assert_eq!(
            nested.components,
            vec![b"base".to_vec(), b"parent".to_vec(), b"nested".to_vec()]
        );
        assert_eq!(nested.kind, EntryKind::Dir);
        let child = table.resolve(FileId(20)).unwrap();
        assert_eq!(
            child.components,
            vec![
                b"base".to_vec(),
                b"parent".to_vec(),
                b"child".to_vec(),
                b"second".to_vec()
            ]
        );
        assert_eq!(table.resolve(FileId(21)).unwrap().kind, EntryKind::Symlink);
        assert!(table.resolve(FileId(9)).is_none());
        assert!(table.resolve(FileId(12)).is_none());

        table.register_listing(
            FileId(40),
            FileId(999),
            0,
            &[entry(b"bad-parent", EntryKind::File)],
        );
        assert!(table.resolve(FileId(40)).is_none());
        table.register_listing(
            FileId(50),
            FileId(0),
            1,
            &[entry(b"bad-root", EntryKind::File)],
        );
        assert!(table.resolve(FileId(50)).is_none());

        let no_base = FileTable::new(vec![root], Vec::new());
        no_base.register_listing(FileId(1), FileId(0), 0, &[entry(b"file", EntryKind::File)]);
        assert!(no_base.resolve(FileId(1)).is_none());

        let missing_parent = FileTable::new(
            vec![Arc::new(SafeRoot::open(tmp.path()).unwrap())],
            vec![Vec::new()],
        );
        missing_parent.register_dir(FileId(4), Some(FileId(999)), b"orphan".to_vec());
        missing_parent.register_listing(
            FileId(1),
            FileId(4),
            0,
            &[entry(b"file", EntryKind::File)],
        );
        assert!(missing_parent.resolve(FileId(1)).is_none());
    }

    #[tokio::test]
    async fn sender_rejects_an_empty_source_list_before_opening_streams() {
        let (link, _peer) = crate::MemLink::pair();
        let (events, _event_rx) = crate::EventSink::new(srsync_proto::EventLevel::Debug);
        let ctx = SessionCtx {
            link,
            options: Arc::new(srsync_proto::SessionOptions::default()),
            receive_policy: Arc::new(crate::ReceivePolicy::default()),
            sig_cache: None,
            local: None,
            caps: 0,
            fs: srsync_fs::platform(),
            events,
            stats: crate::StatsCollector::new(),
            cancel: crate::CancellationToken::new(),
            finish: crate::CancellationToken::new(),
            tuning: crate::EngineTuning::default(),
            location: "test".into(),
        };

        assert!(matches!(
            run_sender(ctx, Vec::new()).await,
            Err(EngineError::PathError(_))
        ));
    }
}
