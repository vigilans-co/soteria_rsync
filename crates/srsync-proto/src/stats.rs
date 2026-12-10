use serde::{Deserialize, Serialize};

use crate::types::Role;

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct SideStats {
    pub role: Option<Role>,
    pub host: HostInfo,
    pub phases: PhaseTimes,
    pub scan: ScanStats,
    pub decisions: DecisionStats,
    pub transfer: TransferStats,
    pub disk: DiskStats,
    pub cpu: CpuStats,
    pub net: Option<NetStats>,
    pub pipeline: Vec<StageStats>,
    pub deleted_files: u64,
    pub deleted_dirs: u64,
    pub warnings: u64,
    pub errors: u64,
    #[serde(default)]
    pub vanished: u64,
    #[serde(default)]
    pub max_delete_exceeded: bool,
    pub first_errors: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct HostInfo {
    pub version: String,
    pub os: String,
    pub arch: String,
    pub cpus: u32,
}

impl HostInfo {
    pub fn current() -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION").to_string(),
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            cpus: std::thread::available_parallelism()
                .map(|n| n.get() as u32)
                .unwrap_or(1),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct PhaseTimes {
    pub connect_us: u64,
    pub handshake_us: u64,
    pub scan_us: u64,
    pub compare_us: u64,
    pub transfer_us: u64,
    pub delete_us: u64,
    pub finalise_us: u64,
    pub total_us: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct ScanStats {
    pub dirs: u64,
    pub files: u64,
    pub symlinks: u64,
    pub specials: u64,
    pub bytes: u64,
    pub excluded: u64,
    pub io_errors: u32,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct DecisionStats {
    pub new_files: u64,
    pub changed_files: u64,
    pub up_to_date_files: u64,
    pub up_to_date_bytes: u64,
    pub meta_only: u64,
    pub skipped: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct TransferStats {
    pub files: u64,
    pub batch_files: u64,
    pub batch_bytes: u64,
    pub batch_streams: u64,
    pub whole_files: u64,
    pub whole_bytes: u64,
    pub delta_files: u64,
    pub delta_bytes: u64,
    pub unchanged_after_check: u64,
    pub logical_bytes: u64,
    pub matched_bytes: u64,
    pub literal_bytes: u64,
    pub compressed_bytes: u64,
    pub signature_bytes: u64,
    pub list_bytes: u64,
    pub retries: u64,
    pub verify_failures: u64,
    pub partials_used: u64,
    pub partials_left: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct DiskStats {
    pub read_bytes: u64,
    pub read_ops: u64,
    pub read_us: u64,
    pub write_bytes: u64,
    pub write_ops: u64,
    pub write_us: u64,
    pub fsync_us: u64,
    pub mkdirs: u64,
    pub renames: u64,
    pub unlinks: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct CpuStats {
    pub user_us: u64,
    pub sys_us: u64,
    pub peak_rss_bytes: u64,
    pub hash_bytes: u64,
    pub hash_us: u64,
    pub chunk_bytes: u64,
    pub chunk_us: u64,
    pub compress_bytes: u64,
    pub compress_us: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct NetStats {
    pub handshake_us: u64,
    pub rtt_us: u64,
    pub min_rtt_us: u64,
    pub cwnd: u64,
    pub mtu: u16,
    pub udp_tx_datagrams: u64,
    pub udp_tx_bytes: u64,
    pub udp_rx_datagrams: u64,
    pub udp_rx_bytes: u64,
    pub udp_tx_ios: u64,
    pub udp_rx_ios: u64,
    pub sent_packets: u64,
    pub lost_packets: u64,
    pub lost_bytes: u64,
    pub congestion_events: u64,
    pub black_holes_detected: u64,
    pub flow_blocked_frames: u64,
    pub streams_opened: u64,
    pub max_concurrent_streams: u32,
    pub congestion: String,
    pub identity_local: String,
    pub identity_peer: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct StageStats {
    pub name: String,
    pub location: String,
    pub busy_pct: f64,
    pub wait_in_pct: f64,
    pub wait_out_pct: f64,
    pub items: u64,
}

/// Normative derived statistics (§11.4).
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct DerivedStats {
    pub total_size: u64,
    pub wire_bytes: u64,
    pub speedup: f64,
    pub transfer_speedup: f64,
    pub delta_ratio: f64,
    pub compression_ratio: f64,
    pub wire_rate_bps: f64,
    pub effective_rate_bps: f64,
    pub naive_time_s: Option<f64>,
    pub time_saved_s: Option<f64>,
    pub loss_rate: f64,
    pub overhead: f64,
}

pub fn compute_derived(
    sender: &SideStats,
    receiver: &SideStats,
    client_net: Option<&NetStats>,
    total_us: u64,
) -> DerivedStats {
    let total_size = sender.scan.bytes;
    let logical_bytes = receiver.transfer.logical_bytes;
    let matched_bytes = receiver.transfer.matched_bytes;
    let literal_bytes = receiver.transfer.literal_bytes;
    let compressed_bytes = if sender.transfer.compressed_bytes > 0 {
        sender.transfer.compressed_bytes
    } else {
        literal_bytes
    };

    let wire_bytes = match client_net {
        Some(n) => n.udp_tx_bytes.saturating_add(n.udp_rx_bytes),
        None => receiver.disk.write_bytes,
    };

    let speedup = if wire_bytes > 0 {
        total_size as f64 / wire_bytes as f64
    } else if total_size > 0 {
        total_size as f64
    } else {
        1.0
    };

    let transfer_speedup = if wire_bytes > 0 {
        logical_bytes as f64 / wire_bytes as f64
    } else if logical_bytes > 0 {
        logical_bytes as f64
    } else {
        1.0
    };

    let delta_denom = matched_bytes.saturating_add(literal_bytes);
    let delta_ratio = if delta_denom > 0 {
        matched_bytes as f64 / delta_denom as f64
    } else {
        0.0
    };

    let compression_ratio = if compressed_bytes > 0 {
        literal_bytes as f64 / compressed_bytes as f64
    } else {
        1.0
    };

    let transfer_us = receiver.phases.transfer_us.max(sender.phases.transfer_us);
    let transfer_s = transfer_us as f64 / 1_000_000.0;
    let total_s = total_us as f64 / 1_000_000.0;

    let wire_rate_bps = if transfer_s > 0.0 {
        wire_bytes as f64 / transfer_s
    } else {
        0.0
    };

    let effective_rate_bps = if total_s > 0.0 {
        total_size as f64 / total_s
    } else {
        0.0
    };

    let (naive_time_s, time_saved_s) =
        if transfer_us >= 1_000_000 && wire_bytes >= (1 << 20) && wire_rate_bps > 0.0 {
            let naive = total_size as f64 / wire_rate_bps;
            let saved = (naive - total_s).max(0.0);
            (Some(naive), Some(saved))
        } else {
            (None, None)
        };

    let loss_rate = match client_net {
        Some(n) if n.sent_packets > 0 => n.lost_packets as f64 / n.sent_packets as f64,
        _ => 0.0,
    };

    let overhead = if wire_bytes > 0 && wire_bytes >= compressed_bytes {
        (wire_bytes - compressed_bytes) as f64 / wire_bytes as f64
    } else {
        0.0
    };

    DerivedStats {
        total_size,
        wire_bytes,
        speedup,
        transfer_speedup,
        delta_ratio,
        compression_ratio,
        wire_rate_bps,
        effective_rate_bps,
        naive_time_s,
        time_saved_s,
        loss_rate,
        overhead,
    }
}
