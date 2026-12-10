use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use srsync_fs::rusage_stats;
use srsync_proto::{
    CpuStats, DecisionStats, DiskStats, HostInfo, NetStats, PhaseTimes, Role, ScanStats, SideStats,
    TransferStats,
};

use crate::metered::StageMeter;

pub struct StatsCollector {
    pub started: Instant,
    // Scan
    pub scan_dirs: AtomicU64,
    pub scan_files: AtomicU64,
    pub scan_symlinks: AtomicU64,
    pub scan_specials: AtomicU64,
    pub scan_bytes: AtomicU64,
    pub scan_excluded: AtomicU64,
    pub scan_io_errors: AtomicU64,
    // Decisions
    pub dec_new: AtomicU64,
    pub dec_changed: AtomicU64,
    pub dec_up_to_date_files: AtomicU64,
    pub dec_up_to_date_bytes: AtomicU64,
    pub dec_meta_only: AtomicU64,
    pub dec_skipped: AtomicU64,
    // Transfer
    pub xfer_files: AtomicU64,
    pub xfer_batch_files: AtomicU64,
    pub xfer_batch_bytes: AtomicU64,
    pub xfer_batch_streams: AtomicU64,
    pub xfer_whole_files: AtomicU64,
    pub xfer_whole_bytes: AtomicU64,
    pub xfer_delta_files: AtomicU64,
    pub xfer_delta_bytes: AtomicU64,
    pub xfer_unchanged_after_check: AtomicU64,
    pub xfer_logical_bytes: AtomicU64,
    pub xfer_matched_bytes: AtomicU64,
    pub xfer_literal_bytes: AtomicU64,
    pub xfer_compressed_bytes: AtomicU64,
    pub xfer_signature_bytes: AtomicU64,
    pub xfer_list_bytes: AtomicU64,
    pub xfer_retries: AtomicU64,
    pub xfer_verify_failures: AtomicU64,
    pub xfer_partials_used: AtomicU64,
    pub xfer_partials_left: AtomicU64,
    // Disk
    pub disk_read_bytes: AtomicU64,
    pub disk_read_ops: AtomicU64,
    pub disk_read_us: AtomicU64,
    pub disk_write_bytes: AtomicU64,
    pub disk_write_ops: AtomicU64,
    pub disk_write_us: AtomicU64,
    pub disk_fsync_us: AtomicU64,
    pub disk_mkdirs: AtomicU64,
    pub disk_renames: AtomicU64,
    pub disk_unlinks: AtomicU64,
    // CPU sub-timers
    pub cpu_hash_bytes: AtomicU64,
    pub cpu_hash_us: AtomicU64,
    pub cpu_chunk_bytes: AtomicU64,
    pub cpu_chunk_us: AtomicU64,
    pub cpu_compress_bytes: AtomicU64,
    pub cpu_compress_us: AtomicU64,
    // Phases
    pub phase_scan_us: AtomicU64,
    pub phase_compare_us: AtomicU64,
    pub phase_transfer_us: AtomicU64,
    pub phase_delete_us: AtomicU64,
    pub phase_finalise_us: AtomicU64,
    // Deletes / issues
    pub deleted_files: AtomicU64,
    pub deleted_dirs: AtomicU64,
    pub warnings: AtomicU64,
    pub errors: AtomicU64,
    pub vanished: AtomicU64,
    pub max_delete_exceeded: AtomicBool,
    first_errors: Mutex<Vec<String>>,
    meters: Mutex<Vec<Arc<StageMeter>>>,
    start_rusage: (u64, u64, u64),
}

impl StatsCollector {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            started: Instant::now(),
            scan_dirs: AtomicU64::new(0),
            scan_files: AtomicU64::new(0),
            scan_symlinks: AtomicU64::new(0),
            scan_specials: AtomicU64::new(0),
            scan_bytes: AtomicU64::new(0),
            scan_excluded: AtomicU64::new(0),
            scan_io_errors: AtomicU64::new(0),
            dec_new: AtomicU64::new(0),
            dec_changed: AtomicU64::new(0),
            dec_up_to_date_files: AtomicU64::new(0),
            dec_up_to_date_bytes: AtomicU64::new(0),
            dec_meta_only: AtomicU64::new(0),
            dec_skipped: AtomicU64::new(0),
            xfer_files: AtomicU64::new(0),
            xfer_batch_files: AtomicU64::new(0),
            xfer_batch_bytes: AtomicU64::new(0),
            xfer_batch_streams: AtomicU64::new(0),
            xfer_whole_files: AtomicU64::new(0),
            xfer_whole_bytes: AtomicU64::new(0),
            xfer_delta_files: AtomicU64::new(0),
            xfer_delta_bytes: AtomicU64::new(0),
            xfer_unchanged_after_check: AtomicU64::new(0),
            xfer_logical_bytes: AtomicU64::new(0),
            xfer_matched_bytes: AtomicU64::new(0),
            xfer_literal_bytes: AtomicU64::new(0),
            xfer_compressed_bytes: AtomicU64::new(0),
            xfer_signature_bytes: AtomicU64::new(0),
            xfer_list_bytes: AtomicU64::new(0),
            xfer_retries: AtomicU64::new(0),
            xfer_verify_failures: AtomicU64::new(0),
            xfer_partials_used: AtomicU64::new(0),
            xfer_partials_left: AtomicU64::new(0),
            disk_read_bytes: AtomicU64::new(0),
            disk_read_ops: AtomicU64::new(0),
            disk_read_us: AtomicU64::new(0),
            disk_write_bytes: AtomicU64::new(0),
            disk_write_ops: AtomicU64::new(0),
            disk_write_us: AtomicU64::new(0),
            disk_fsync_us: AtomicU64::new(0),
            disk_mkdirs: AtomicU64::new(0),
            disk_renames: AtomicU64::new(0),
            disk_unlinks: AtomicU64::new(0),
            cpu_hash_bytes: AtomicU64::new(0),
            cpu_hash_us: AtomicU64::new(0),
            cpu_chunk_bytes: AtomicU64::new(0),
            cpu_chunk_us: AtomicU64::new(0),
            cpu_compress_bytes: AtomicU64::new(0),
            cpu_compress_us: AtomicU64::new(0),
            phase_scan_us: AtomicU64::new(0),
            phase_compare_us: AtomicU64::new(0),
            phase_transfer_us: AtomicU64::new(0),
            phase_delete_us: AtomicU64::new(0),
            phase_finalise_us: AtomicU64::new(0),
            deleted_files: AtomicU64::new(0),
            deleted_dirs: AtomicU64::new(0),
            warnings: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            vanished: AtomicU64::new(0),
            max_delete_exceeded: AtomicBool::new(false),
            first_errors: Mutex::new(Vec::new()),
            meters: Mutex::new(Vec::new()),
            start_rusage: rusage_stats(),
        })
    }

    pub fn register_meter(&self, meter: Arc<StageMeter>) {
        if let Ok(mut g) = self.meters.lock() {
            g.push(meter);
        }
    }

    pub fn record_error(&self, msg: String) {
        self.errors.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut g) = self.first_errors.lock()
            && g.len() < 20
        {
            g.push(msg);
        }
    }

    pub fn build_side_stats(
        &self,
        role: Role,
        location: &str,
        net: Option<NetStats>,
    ) -> SideStats {
        let wall = self.started.elapsed();
        let wall_ns = wall.as_nanos() as u64;
        let (end_u, end_s, peak_rss) = rusage_stats();
        let user_us = end_u.saturating_sub(self.start_rusage.0);
        let sys_us = end_s.saturating_sub(self.start_rusage.1);
        let pipeline = self
            .meters
            .lock()
            .map(|g| {
                g.iter()
                    .map(|m| m.snapshot(location, wall_ns))
                    .collect()
            })
            .unwrap_or_default();
        let first_errors = self
            .first_errors
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        SideStats {
            role: Some(role),
            host: HostInfo::current(),
            phases: PhaseTimes {
                connect_us: 0,
                handshake_us: net.as_ref().map(|n| n.handshake_us).unwrap_or(0),
                scan_us: self.phase_scan_us.load(Ordering::Relaxed),
                compare_us: self.phase_compare_us.load(Ordering::Relaxed),
                transfer_us: self.phase_transfer_us.load(Ordering::Relaxed),
                delete_us: self.phase_delete_us.load(Ordering::Relaxed),
                finalise_us: self.phase_finalise_us.load(Ordering::Relaxed),
                total_us: wall.as_micros() as u64,
            },
            scan: ScanStats {
                dirs: self.scan_dirs.load(Ordering::Relaxed),
                files: self.scan_files.load(Ordering::Relaxed),
                symlinks: self.scan_symlinks.load(Ordering::Relaxed),
                specials: self.scan_specials.load(Ordering::Relaxed),
                bytes: self.scan_bytes.load(Ordering::Relaxed),
                excluded: self.scan_excluded.load(Ordering::Relaxed),
                io_errors: self.scan_io_errors.load(Ordering::Relaxed) as u32,
            },
            decisions: DecisionStats {
                new_files: self.dec_new.load(Ordering::Relaxed),
                changed_files: self.dec_changed.load(Ordering::Relaxed),
                up_to_date_files: self.dec_up_to_date_files.load(Ordering::Relaxed),
                up_to_date_bytes: self.dec_up_to_date_bytes.load(Ordering::Relaxed),
                meta_only: self.dec_meta_only.load(Ordering::Relaxed),
                skipped: self.dec_skipped.load(Ordering::Relaxed),
            },
            transfer: TransferStats {
                files: self.xfer_files.load(Ordering::Relaxed),
                batch_files: self.xfer_batch_files.load(Ordering::Relaxed),
                batch_bytes: self.xfer_batch_bytes.load(Ordering::Relaxed),
                batch_streams: self.xfer_batch_streams.load(Ordering::Relaxed),
                whole_files: self.xfer_whole_files.load(Ordering::Relaxed),
                whole_bytes: self.xfer_whole_bytes.load(Ordering::Relaxed),
                delta_files: self.xfer_delta_files.load(Ordering::Relaxed),
                delta_bytes: self.xfer_delta_bytes.load(Ordering::Relaxed),
                unchanged_after_check: self.xfer_unchanged_after_check.load(Ordering::Relaxed),
                logical_bytes: self.xfer_logical_bytes.load(Ordering::Relaxed),
                matched_bytes: self.xfer_matched_bytes.load(Ordering::Relaxed),
                literal_bytes: self.xfer_literal_bytes.load(Ordering::Relaxed),
                compressed_bytes: self.xfer_compressed_bytes.load(Ordering::Relaxed),
                signature_bytes: self.xfer_signature_bytes.load(Ordering::Relaxed),
                list_bytes: self.xfer_list_bytes.load(Ordering::Relaxed),
                retries: self.xfer_retries.load(Ordering::Relaxed),
                verify_failures: self.xfer_verify_failures.load(Ordering::Relaxed),
                partials_used: self.xfer_partials_used.load(Ordering::Relaxed),
                partials_left: self.xfer_partials_left.load(Ordering::Relaxed),
            },
            disk: DiskStats {
                read_bytes: self.disk_read_bytes.load(Ordering::Relaxed),
                read_ops: self.disk_read_ops.load(Ordering::Relaxed),
                read_us: self.disk_read_us.load(Ordering::Relaxed),
                write_bytes: self.disk_write_bytes.load(Ordering::Relaxed),
                write_ops: self.disk_write_ops.load(Ordering::Relaxed),
                write_us: self.disk_write_us.load(Ordering::Relaxed),
                fsync_us: self.disk_fsync_us.load(Ordering::Relaxed),
                mkdirs: self.disk_mkdirs.load(Ordering::Relaxed),
                renames: self.disk_renames.load(Ordering::Relaxed),
                unlinks: self.disk_unlinks.load(Ordering::Relaxed),
            },
            cpu: CpuStats {
                user_us,
                sys_us,
                peak_rss_bytes: peak_rss,
                hash_bytes: self.cpu_hash_bytes.load(Ordering::Relaxed),
                hash_us: self.cpu_hash_us.load(Ordering::Relaxed),
                chunk_bytes: self.cpu_chunk_bytes.load(Ordering::Relaxed),
                chunk_us: self.cpu_chunk_us.load(Ordering::Relaxed),
                compress_bytes: self.cpu_compress_bytes.load(Ordering::Relaxed),
                compress_us: self.cpu_compress_us.load(Ordering::Relaxed),
            },
            net,
            pipeline,
            deleted_files: self.deleted_files.load(Ordering::Relaxed),
            deleted_dirs: self.deleted_dirs.load(Ordering::Relaxed),
            warnings: self.warnings.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            vanished: self.vanished.load(Ordering::Relaxed),
            max_delete_exceeded: self.max_delete_exceeded.load(Ordering::Relaxed),
            first_errors,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BottleneckVerdict {
    pub label: &'static str,
    pub detail: String,
    pub suggestion: String,
}

/// Normative bottleneck attribution table (§11.5).
pub fn attribute_bottleneck(
    sender: &SideStats,
    receiver: &SideStats,
    net: Option<&NetStats>,
    jobs: u16,
) -> BottleneckVerdict {
    fn find<'a>(stats: &'a SideStats, name: &str) -> Option<&'a srsync_proto::StageStats> {
        stats.pipeline.iter().find(|s| s.name == name)
    }
    let read_stage = find(sender, "read+delta");
    let scan_stage = find(sender, "scan");
    let apply_stage = find(receiver, "apply");
    let compare_stage = find(receiver, "compare");

    let read_wait_out = read_stage.map(|s| s.wait_out_pct).unwrap_or(0.0);
    let read_busy = read_stage.map(|s| s.busy_pct).unwrap_or(0.0);
    let apply_wait_in = apply_stage.map(|s| s.wait_in_pct).unwrap_or(0.0);
    let apply_busy = apply_stage.map(|s| s.busy_pct).unwrap_or(0.0);
    let compare_busy = compare_stage.map(|s| s.busy_pct).unwrap_or(0.0);
    let scan_busy = scan_stage.map(|s| s.busy_pct).unwrap_or(0.0);

    let loss_rate = net
        .filter(|n| n.sent_packets > 0)
        .map(|n| n.lost_packets as f64 / n.sent_packets as f64)
        .unwrap_or(0.0);
    let flow_blocked = net.map(|n| n.flow_blocked_frames).unwrap_or(0);

    if read_wait_out >= 50.0 && apply_wait_in >= 50.0 {
        if loss_rate >= 0.01 {
            return BottleneckVerdict {
                label: "LOSSY NETWORK",
                detail: format!(
                    "sender blocked {:.0}% on link, receiver idle {:.0}%, packet loss {:.2}%.",
                    read_wait_out,
                    apply_wait_in,
                    loss_rate * 100.0
                ),
                suggestion: "Try: --congestion bbr; check the network path.".into(),
            };
        }
        if flow_blocked >= 100 {
            return BottleneckVerdict {
                label: "FLOW-CONTROL WINDOW",
                detail: format!(
                    "sender blocked {:.0}% on link with {flow_blocked} flow-control blocked frames.",
                    read_wait_out
                ),
                suggestion: "Try: raise stream_window / connection_window.".into(),
            };
        }
        return BottleneckVerdict {
            label: "NETWORK",
            detail: format!(
                "senders spent {:.0}% of the transfer blocked on the link while the receiver was idle {:.0}% of the time. Loss is low ({:.2}%), so the path itself is the limit.",
                read_wait_out,
                apply_wait_in,
                loss_rate * 100.0
            ),
            suggestion: "Try: -z (if not already), --congestion bbr.".into(),
        };
    }

    if read_wait_out >= 50.0 && apply_busy >= 70.0 {
        let kind = if receiver.disk.write_us > receiver.cpu.hash_us {
            "disk"
        } else {
            "CPU (hash, decompress)"
        };
        return BottleneckVerdict {
            label: "RECEIVER",
            detail: format!(
                "receiver apply stage {:.0}% busy ({kind}) while sender waited {:.0}% on output.",
                apply_busy, read_wait_out
            ),
            suggestion: "Try: faster destination storage, lower --compress-level, or more --jobs."
                .into(),
        };
    }

    if apply_wait_in >= 50.0 && read_busy >= 70.0 {
        let kind = if sender.disk.read_us > sender.cpu.hash_us + sender.cpu.compress_us {
            "disk"
        } else {
            "CPU (chunk, hash, compress)"
        };
        return BottleneckVerdict {
            label: "SENDER",
            detail: format!(
                "sender read+delta stage {:.0}% busy ({kind}) while receiver waited {:.0}% for data.",
                read_busy, apply_wait_in
            ),
            suggestion: "Try: lower --compress-level, --whole-file on fast links, or more --jobs."
                .into(),
        };
    }

    if apply_wait_in >= 50.0 && compare_busy >= 70.0 {
        return BottleneckVerdict {
            label: "DESTINATION METADATA",
            detail: format!(
                "compare stage {:.0}% busy (stat/readdir) while transfer stages waited.",
                compare_busy
            ),
            suggestion: "Try: more --io-threads.".into(),
        };
    }

    if apply_wait_in >= 50.0 && scan_busy >= 70.0 {
        return BottleneckVerdict {
            label: "SOURCE SCAN",
            detail: format!(
                "source scan stage {:.0}% busy while downstream stages waited.",
                scan_busy
            ),
            suggestion: "Try: more --io-threads on the source side.".into(),
        };
    }

    if receiver.transfer.batch_files > 0
        && receiver.transfer.batch_files * 2 >= receiver.transfer.files
        && read_busy < 50.0
        && apply_busy < 50.0
        && net
            .map(|n| n.max_concurrent_streams >= jobs as u32)
            .unwrap_or(false)
    {
        return BottleneckVerdict {
            label: "REQUEST LATENCY",
            detail: "small-file batches dominate and concurrency hit --jobs while workers were idle."
                .into(),
            suggestion: "Try: more --jobs.".into(),
        };
    }

    BottleneckVerdict {
        label: "BALANCED",
        detail: "no single stage dominated the transfer.".into(),
        suggestion: String::new(),
    }
}
