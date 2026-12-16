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
pub mod signature_cache;
pub mod stats;

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use srsync_fs::{PlatformFs, SafeRoot};
use srsync_proto::{Link, SessionOptions, SideStats};

pub use cancel::CancellationToken;
pub use error::{EngineError, Severity};
pub use events::{ActiveGuard, Counters, EventSink};
pub use filter::{FilterSet, parse_filter_file};
pub use mem_link::MemLink;
pub use receiver::run_receiver;
pub use sender::run_sender;
pub use signature_cache::SigCache;
pub use stats::{BottleneckVerdict, StatsCollector, attribute_bottleneck};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SymlinkPolicy {
    #[default]
    Keep,
    Safe,
    Refuse,
}

#[derive(Clone, Debug)]
pub struct ReceivePolicy {
    pub allow_suid: bool,
    pub xattr_namespaces: Option<Vec<String>>,
    pub force_uid: Option<u32>,
    pub force_gid: Option<u32>,
    pub symlinks: SymlinkPolicy,
    pub append_only: bool,
    pub max_file_size: Option<u64>,
    pub max_partial_age: Option<Duration>,
}

impl Default for ReceivePolicy {
    fn default() -> Self {
        Self {
            allow_suid: false,
            xattr_namespaces: Some(vec!["user".into()]),
            force_uid: None,
            force_gid: None,
            symlinks: SymlinkPolicy::Keep,
            append_only: false,
            max_file_size: None,
            max_partial_age: None,
        }
    }
}

impl ReceivePolicy {
    pub fn sanitize_entry(&self, entry: &mut srsync_proto::Entry) -> bool {
        let mut changed = false;
        if !self.allow_suid && entry.mode & 0o6000 != 0 {
            entry.mode &= !0o6000;
            changed = true;
        }
        if let Some(extra) = &mut entry.extra {
            let before = extra.xattrs.len();
            extra.xattrs.retain(|(name, _)| self.xattr_allowed(name));
            changed |= before != extra.xattrs.len();
        }
        changed
    }

    pub fn xattr_allowed(&self, name: &[u8]) -> bool {
        let Some(namespaces) = &self.xattr_namespaces else {
            return true;
        };
        #[cfg(target_os = "macos")]
        if namespaces.iter().any(|ns| ns == "user") {
            return true;
        }
        namespaces.iter().any(|namespace| {
            name.starts_with(namespace.as_bytes()) && name.get(namespace.len()) == Some(&b'.')
        })
    }

    pub fn symlink_is_safe(&self, target: &[u8], link_path: &[u8]) -> bool {
        if target.first() == Some(&b'/') {
            return false;
        }
        let mut depth = link_path
            .split(|byte| *byte == b'/')
            .count()
            .saturating_sub(1);
        for component in target.split(|byte| *byte == b'/') {
            match component {
                b"" | b"." => {}
                b".." if depth == 0 => return false,
                b".." => depth -= 1,
                _ => depth += 1,
            }
        }
        true
    }
}

#[derive(Clone, Debug)]
pub struct EngineTuning {
    pub io_threads: usize,
    pub max_transfer_streams: u16,
    pub local_copy_enabled: bool,
}

impl Default for EngineTuning {
    fn default() -> Self {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);
        Self {
            io_threads: (cores * 2).min(16),
            max_transfer_streams: 64,
            local_copy_enabled: true,
        }
    }
}

#[derive(Clone)]
pub struct SessionCtx {
    pub link: Arc<dyn Link>,
    pub options: Arc<SessionOptions>,
    pub receive_policy: Arc<ReceivePolicy>,
    pub sig_cache: Option<Arc<SigCache>>,
    pub local: Option<Arc<LocalBridge>>,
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

/// Shared local-only route from receiver file IDs to the sender's confined source paths.
#[derive(Default)]
pub struct LocalBridge {
    file_table: OnceLock<Arc<sender::FileTable>>,
}

impl LocalBridge {
    pub(crate) fn set_file_table(&self, table: Arc<sender::FileTable>) {
        let _ = self.file_table.set(table);
    }

    pub fn resolve(&self, id: srsync_proto::FileId) -> Option<sender::ResolvedSource> {
        self.file_table.get()?.resolve(id)
    }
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
    run_local_sync_with_policy(
        sources,
        dest,
        options,
        fs,
        events,
        cancel,
        tuning,
        Arc::new(ReceivePolicy::default()),
    )
    .await
}

/// Run a local sync with an explicit destination receiver policy.
#[allow(clippy::too_many_arguments)]
pub async fn run_local_sync_with_policy(
    sources: Vec<SourceSpec>,
    dest: DestSpec,
    options: Arc<SessionOptions>,
    fs: Arc<dyn PlatformFs>,
    events: EventSink,
    cancel: CancellationToken,
    tuning: EngineTuning,
    receive_policy: Arc<ReceivePolicy>,
) -> Result<(SideStats, SideStats), EngineError> {
    run_local_sync_with_policy_and_cache(
        sources,
        dest,
        options,
        fs,
        events,
        cancel,
        tuning,
        receive_policy,
        None,
    )
    .await
}

/// Run a local sync with receiver policy and a persistent signature cache.
#[allow(clippy::too_many_arguments)]
pub async fn run_local_sync_with_policy_and_cache(
    sources: Vec<SourceSpec>,
    dest: DestSpec,
    options: Arc<SessionOptions>,
    fs: Arc<dyn PlatformFs>,
    events: EventSink,
    cancel: CancellationToken,
    tuning: EngineTuning,
    receive_policy: Arc<ReceivePolicy>,
    sig_cache: Option<Arc<SigCache>>,
) -> Result<(SideStats, SideStats), EngineError> {
    let (link_sender, link_receiver) = MemLink::pair();
    let finish = CancellationToken::new();
    let local_bridge = tuning
        .local_copy_enabled
        .then(|| Arc::new(LocalBridge::default()));

    let sender_ctx = SessionCtx {
        link: link_sender,
        options: options.clone(),
        receive_policy: receive_policy.clone(),
        sig_cache: None,
        local: local_bridge.clone(),
        caps: srsync_proto::caps::ALL_V1,
        fs: fs.clone(),
        events: events.clone(),
        stats: StatsCollector::new(),
        cancel: cancel.clone(),
        finish: finish.clone(),
        tuning: tuning.clone(),
        location: "local".into(),
    };
    // Keep the receiver's half of the link alive until `finish` is signaled. Otherwise the
    // receiver dropping its `MemLink` races the sender's accept loop, which would then see
    // "peer closed" before it observes `finish` and fail an otherwise successful sync.
    let receiver_link_guard = link_receiver.clone();
    let receiver_ctx = SessionCtx {
        link: link_receiver,
        options,
        receive_policy,
        sig_cache,
        local: local_bridge,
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
    drop(receiver_link_guard);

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
