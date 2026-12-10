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
    pub matched_bytes: AtomicU64,
    pub literal_bytes: AtomicU64,
    pub deleted: AtomicU64,
    pub warnings: AtomicU64,
    pub errors: AtomicU64,
    pub dropped_events: AtomicU64,
    active: Mutex<HashMap<u64, ActiveTransfer>>,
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

    pub fn snapshot(&self) -> ProgressSnapshot {
        let mut active: Vec<ActiveTransfer> = self
            .active
            .lock()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default();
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

    pub fn with_shared(level: EventLevel, tx: mpsc::Sender<Event>, counters: Arc<Counters>) -> Self {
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
