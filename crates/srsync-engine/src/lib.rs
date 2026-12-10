pub mod bridge;
pub mod cancel;
pub mod compress;
pub mod error;
pub mod events;
pub mod filter;
pub mod mem_link;
pub mod metered;
pub mod receiver;
pub mod sender;
pub mod stats;

use std::sync::Arc;

use srsync_fs::{PlatformFs, SafeRoot};
use srsync_proto::{Link, SessionOptions, SideStats};

pub use cancel::CancellationToken;
pub use error::{EngineError, Severity};
pub use events::{ActiveGuard, Counters, EventSink};
pub use filter::{FilterSet, parse_filter_file};
pub use mem_link::MemLink;
pub use receiver::run_receiver;
pub use sender::run_sender;
pub use stats::{BottleneckVerdict, StatsCollector, attribute_bottleneck};

#[derive(Clone, Debug)]
pub struct EngineTuning {
    pub io_threads: usize,
    pub max_transfer_streams: u16,
}

impl Default for EngineTuning {
    fn default() -> Self {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);
        Self {
            io_threads: (cores * 2).min(16),
            max_transfer_streams: 64,
        }
    }
}

#[derive(Clone)]
pub struct SessionCtx {
    pub link: Arc<dyn Link>,
    pub options: Arc<SessionOptions>,
    pub caps: u64,
    pub fs: Arc<dyn PlatformFs>,
    pub events: EventSink,
    pub stats: Arc<StatsCollector>,
    pub cancel: CancellationToken,
    /// Signalled cleanly on the sender once the receiver has finished all work.
    pub finish: CancellationToken,
    pub tuning: EngineTuning,
    pub location: String,
}

/// One source of a transfer. `path` empty = the root directory itself (§9.2).
pub struct SourceSpec {
    pub root: Arc<SafeRoot>,
    pub path: Vec<u8>,
    pub trailing_slash: bool,
}

/// The destination of a transfer (§9.2).
pub struct DestSpec {
    pub root: Arc<SafeRoot>,
    pub path: Vec<u8>,
    pub trailing_slash: bool,
    /// True on a daemon. The directory behind `root` (the module root) never has its mode, owner
    /// or times set, even when it is the destination directory itself (`path` empty). §13.3
    pub protect_root: bool,
}

/// Run a local sync (sender + receiver in one process over `MemLink`, §3.1).
pub async fn run_local_sync(
    sources: Vec<SourceSpec>,
    dest: DestSpec,
    options: Arc<SessionOptions>,
    fs: Arc<dyn PlatformFs>,
    events: EventSink,
    cancel: CancellationToken,
    tuning: EngineTuning,
) -> Result<(SideStats, SideStats), EngineError> {
    let (link_sender, link_receiver) = MemLink::pair();
    let finish = CancellationToken::new();

    let sender_ctx = SessionCtx {
        link: link_sender,
        options: options.clone(),
        caps: srsync_proto::caps::ALL_V1,
        fs: fs.clone(),
        events: events.clone(),
        stats: StatsCollector::new(),
        cancel: cancel.clone(),
        finish: finish.clone(),
        tuning: tuning.clone(),
        location: "local".into(),
    };
    let receiver_ctx = SessionCtx {
        link: link_receiver,
        options,
        caps: srsync_proto::caps::ALL_V1,
        fs,
        events,
        stats: StatsCollector::new(),
        cancel: cancel.clone(),
        finish: CancellationToken::new(),
        tuning,
        location: "local".into(),
    };

    let sender_task = tokio::spawn(run_sender(sender_ctx, sources));
    let recv_res = run_receiver(receiver_ctx, dest).await;
    finish.cancel();

    match recv_res {
        Ok(recv_stats) => {
            let send_stats = sender_task
                .await
                .map_err(|e| EngineError::Protocol(format!("sender join error: {e}")))??;
            Ok((send_stats, recv_stats))
        }
        Err(e) => {
            cancel.cancel();
            let _ = sender_task.await;
            Err(e)
        }
    }
}
