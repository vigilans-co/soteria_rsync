use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, Sender, TryRecvError, TrySendError};
use srsync_proto::StageStats;

/// Per-stage instrumentation for bottleneck attribution (§11.5).
pub struct StageMeter {
    pub name: &'static str,
    pub items: AtomicU64,
    pub wait_in_ns: AtomicU64,
    pub wait_out_ns: AtomicU64,
    pub started: Instant,
    pub workers: u32,
}

impl StageMeter {
    pub fn new(name: &'static str, workers: u32) -> Arc<Self> {
        Arc::new(Self {
            name,
            items: AtomicU64::new(0),
            wait_in_ns: AtomicU64::new(0),
            wait_out_ns: AtomicU64::new(0),
            started: Instant::now(),
            workers: workers.max(1),
        })
    }

    pub fn inc_items(&self, n: u64) {
        self.items.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_wait_in(&self, d: Duration) {
        self.wait_in_ns
            .fetch_add(d.as_nanos() as u64, Ordering::Relaxed);
    }

    pub fn add_wait_out(&self, d: Duration) {
        self.wait_out_ns
            .fetch_add(d.as_nanos() as u64, Ordering::Relaxed);
    }

    pub fn snapshot(&self, location: &str, wall_ns: u64) -> StageStats {
        let items = self.items.load(Ordering::Relaxed);
        let denom = (self.workers as u64).saturating_mul(wall_ns.max(1)) as f64;
        let wait_in = self.wait_in_ns.load(Ordering::Relaxed) as f64;
        let wait_out = self.wait_out_ns.load(Ordering::Relaxed) as f64;
        let wait_in_pct = ((wait_in / denom) * 100.0).clamp(0.0, 100.0);
        let wait_out_pct = ((wait_out / denom) * 100.0).clamp(0.0, 100.0);
        let busy_pct = (100.0 - wait_in_pct - wait_out_pct).clamp(0.0, 100.0);
        StageStats {
            name: self.name.to_string(),
            location: location.to_string(),
            busy_pct,
            wait_in_pct,
            wait_out_pct,
            items,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Closed;

pub struct MeteredSender<T> {
    inner: Sender<T>,
    meter: Arc<StageMeter>,
}

impl<T> Clone for MeteredSender<T> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            meter: self.meter.clone(),
        }
    }
}

impl<T> MeteredSender<T> {
    pub fn new(inner: Sender<T>, meter: Arc<StageMeter>) -> Self {
        Self { inner, meter }
    }

    pub fn send(&self, item: T) -> Result<(), Closed> {
        match self.inner.try_send(item) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(item)) => {
                let t = Instant::now();
                let r = self.inner.send(item);
                self.meter.add_wait_out(t.elapsed());
                r.map_err(|_| Closed)
            }
            Err(TrySendError::Disconnected(_)) => Err(Closed),
        }
    }
}

pub struct MeteredReceiver<T> {
    inner: Receiver<T>,
    meter: Arc<StageMeter>,
}

impl<T> Clone for MeteredReceiver<T> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            meter: self.meter.clone(),
        }
    }
}

impl<T> MeteredReceiver<T> {
    pub fn new(inner: Receiver<T>, meter: Arc<StageMeter>) -> Self {
        Self { inner, meter }
    }

    pub fn recv(&self) -> Result<T, Closed> {
        match self.inner.try_recv() {
            Ok(item) => Ok(item),
            Err(TryRecvError::Empty) => {
                let t = Instant::now();
                let r = self.inner.recv();
                self.meter.add_wait_in(t.elapsed());
                r.map_err(|_| Closed)
            }
            Err(TryRecvError::Disconnected) => Err(Closed),
        }
    }
}
