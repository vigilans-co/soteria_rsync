use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use srsync_proto::{ActiveTransfer, Event, EventLevel, ProgressSnapshot, TransferMode};
use tokio::sync::mpsc;

pub const EVENT_HUB_CAPACITY: usize = 8192;

#[derive(Default)]
pub struct Counters {
    pub scan_done: AtomicBool,
    pub scanned_entries: AtomicU64,
    pub scanned_bytes: AtomicU64,
    pub examined_entries: AtomicU64,
    pub up_to_date_files: AtomicU64,
    pub up_to_date_bytes: AtomicU64,
    pub transferred_files: AtomicU64,
    pub transferred_bytes: AtomicU64,
    pub local_copy_files: AtomicU64,
    pub early_transfer_starts: AtomicU64,
    pub signature_cache_hits: AtomicU64,
    pub matched_bytes: AtomicU64,
    pub literal_bytes: AtomicU64,
    pub deleted: AtomicU64,
    pub warnings: AtomicU64,
    pub errors: AtomicU64,
    pub dropped_events: AtomicU64,
    active: Mutex<HashMap<u64, ActiveTransfer>>,
    remote_active: Mutex<Vec<ActiveTransfer>>,
    next_active_id: AtomicU64,
}

impl Counters {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn start_active(
        self: &Arc<Self>,
        path: Vec<u8>,
        size: u64,
        mode: TransferMode,
        files: u32,
    ) -> ActiveGuard {
        let id = self.next_active_id.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut g) = self.active.lock() {
            g.insert(
                id,
                ActiveTransfer {
                    path,
                    size,
                    done: 0,
                    mode,
                    files,
                },
            );
        }
        ActiveGuard {
            counters: self.clone(),
            id,
        }
    }

    pub fn update_active(&self, id: u64, done: u64) {
        if let Ok(mut g) = self.active.lock()
            && let Some(a) = g.get_mut(&id)
        {
            a.done = done;
        }
    }

    /// Merge a remote `ProgressSnapshot` received over the daemon `EVENTS` stream (§11.1).
    ///
    /// - When `remote_is_receiver` is true (Push), the remote side owns receiver-role counters
    ///   and active transfer tracking while the local side owns scan counters.
    /// - When `remote_is_receiver` is false (Pull), the remote side owns scan counters while
    ///   the local side owns receiver-role counters and active transfers.
    pub fn merge_remote_progress(&self, snap: ProgressSnapshot, remote_is_receiver: bool) {
        if remote_is_receiver {
            self.examined_entries
                .fetch_max(snap.examined_entries, Ordering::Relaxed);
            self.up_to_date_files
                .fetch_max(snap.up_to_date_files, Ordering::Relaxed);
            self.up_to_date_bytes
                .fetch_max(snap.up_to_date_bytes, Ordering::Relaxed);
            self.transferred_files
                .fetch_max(snap.transferred_files, Ordering::Relaxed);
            self.transferred_bytes
                .fetch_max(snap.transferred_bytes, Ordering::Relaxed);
            self.matched_bytes
                .fetch_max(snap.matched_bytes, Ordering::Relaxed);
            self.literal_bytes
                .fetch_max(snap.literal_bytes, Ordering::Relaxed);
            self.deleted.fetch_max(snap.deleted, Ordering::Relaxed);
            self.warnings.fetch_max(snap.warnings, Ordering::Relaxed);
            self.errors.fetch_max(snap.errors, Ordering::Relaxed);
            if let Ok(mut g) = self.remote_active.lock() {
                *g = snap.active;
            }
        } else {
            self.scanned_entries
                .fetch_max(snap.scanned_entries, Ordering::Relaxed);
            self.scanned_bytes
                .fetch_max(snap.scanned_bytes, Ordering::Relaxed);
            self.warnings.fetch_max(snap.warnings, Ordering::Relaxed);
            self.errors.fetch_max(snap.errors, Ordering::Relaxed);
        }
    }

    pub fn snapshot(&self) -> ProgressSnapshot {
        let mut active: Vec<ActiveTransfer> = self
            .active
            .lock()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default();
        if let Ok(rg) = self.remote_active.lock() {
            active.extend(rg.iter().cloned());
        }
        active.sort_by_key(|a| std::cmp::Reverse(a.size));
        active.truncate(4);
        ProgressSnapshot {
            scan_done: self.scan_done.load(Ordering::Relaxed),
            scanned_entries: self.scanned_entries.load(Ordering::Relaxed),
            scanned_bytes: self.scanned_bytes.load(Ordering::Relaxed),
            examined_entries: self.examined_entries.load(Ordering::Relaxed),
            up_to_date_files: self.up_to_date_files.load(Ordering::Relaxed),
            up_to_date_bytes: self.up_to_date_bytes.load(Ordering::Relaxed),
            transferred_files: self.transferred_files.load(Ordering::Relaxed),
            transferred_bytes: self.transferred_bytes.load(Ordering::Relaxed),
            matched_bytes: self.matched_bytes.load(Ordering::Relaxed),
            literal_bytes: self.literal_bytes.load(Ordering::Relaxed),
            deleted: self.deleted.load(Ordering::Relaxed),
            warnings: self.warnings.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            active,
        }
    }
}

pub struct ActiveGuard {
    counters: Arc<Counters>,
    id: u64,
}

impl ActiveGuard {
    pub fn set_done(&self, done: u64) {
        self.counters.update_active(self.id, done);
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = self.counters.active.lock() {
            g.remove(&self.id);
        }
    }
}

#[derive(Clone)]
pub struct EventSink {
    level: EventLevel,
    tx: mpsc::Sender<Event>,
    pub counters: Arc<Counters>,
}

impl EventSink {
    pub fn new(level: EventLevel) -> (Self, mpsc::Receiver<Event>) {
        let (tx, rx) = mpsc::channel(EVENT_HUB_CAPACITY);
        (
            Self {
                level,
                tx,
                counters: Counters::new(),
            },
            rx,
        )
    }

    pub fn with_shared(
        level: EventLevel,
        tx: mpsc::Sender<Event>,
        counters: Arc<Counters>,
    ) -> Self {
        Self {
            level,
            tx,
            counters,
        }
    }

    pub fn level(&self) -> EventLevel {
        self.level
    }

    /// Hot paths call this before building an event, so `-vv` costs nothing when off (§11.1).
    pub fn wants(&self, level: EventLevel) -> bool {
        level <= self.level
    }

    pub fn emit(&self, event: Event) {
        let is_error = matches!(event, Event::Error { .. } | Event::Warning { .. });
        match self.tx.try_send(event) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(ev)) => {
                if is_error {
                    let _ = self.tx.try_send(ev);
                } else {
                    self.counters.dropped_events.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }
}
