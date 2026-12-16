use serde::Serialize;
use srsync_engine::{BottleneckVerdict, attribute_bottleneck};
use srsync_proto::{DerivedStats, NetStats, SideStats, compute_derived};

use crate::report::format::{fmt_bytes, fmt_count, fmt_duration_secs, fmt_duration_us, fmt_rate};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum StatsFormat {
    #[default]
    Text,
    Json,
}

impl StatsFormat {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            _ => Err(format!(
                "invalid --stats-format {s:?}: expected 'text' or 'json'"
            )),
        }
    }
}

#[derive(Serialize, Debug)]
pub struct StatsReportJson<'a> {
    pub schema: u32,
    pub sender: &'a SideStats,
    pub receiver: &'a SideStats,
    pub derived: &'a DerivedStats,
    pub bottleneck: BottleneckJson<'a>,
    pub local_udp: Option<LocalUdpJson>,
    pub local_copy_files: u64,
    pub signature_cache_hits: u64,
}

#[derive(Serialize, Debug)]
pub struct LocalUdpJson {
    pub local_port: u16,
    pub requested_receive_bytes: usize,
    pub granted_receive_bytes: usize,
    pub requested_send_bytes: usize,
    pub granted_send_bytes: usize,
    pub kernel_drops: Option<u64>,
}

#[derive(Serialize, Debug)]
pub struct BottleneckJson<'a> {
    pub label: &'static str,
    pub detail: &'a str,
    pub suggestion: &'a str,
}

/// Default two-line summary printed on stderr at end of a normal run (§11.2).
pub fn format_two_line_summary(
    sender: &SideStats,
    receiver: &SideStats,
    client_net: Option<&NetStats>,
    total_us: u64,
    dry_run: bool,
) -> String {
    let d = compute_derived(sender, receiver, client_net, total_us);
    let total_files = sender.scan.files;
    let transferred = receiver.transfer.files;
    let up_to_date = receiver.decisions.up_to_date_files;
    let deleted = receiver.deleted_files + receiver.deleted_dirs;
    let dry_tag = if dry_run { " (dry run)" } else { "" };

    let line1 = format!(
        "transferred {} of {} ({} files; {} up to date, {} deleted) in {}{dry_tag}",
        fmt_bytes(receiver.transfer.logical_bytes),
        fmt_bytes(d.total_size),
        fmt_count(transferred),
        fmt_count(up_to_date),
        fmt_count(deleted),
        fmt_duration_us(total_us),
    );
    let line2 = format!(
        "sent/recv {} on wire ({}, effective {}, speedup {:.2}x; {} total files)",
        fmt_bytes(d.wire_bytes),
        fmt_rate(d.wire_rate_bps),
        fmt_rate(d.effective_rate_bps),
        d.speedup,
        fmt_count(total_files),
    );
    format!("{line1}\n{line2}\n")
}

/// Full `--stats` text report (§11.4).
#[allow(clippy::too_many_arguments)]
pub fn format_stats_text(
    sender: &SideStats,
    receiver: &SideStats,
    client_net: Option<&NetStats>,
    total_us: u64,
    jobs: u16,
    dry_run: bool,
    local_copy_files: u64,
    signature_cache_hits: u64,
) -> String {
    let d = compute_derived(sender, receiver, client_net, total_us);
    let verdict = attribute_bottleneck(sender, receiver, client_net, jobs);
    format_stats_text_with(
        sender,
        receiver,
        client_net,
        total_us,
        &d,
        &verdict,
        dry_run,
        local_copy_files,
        signature_cache_hits,
    )
}

#[allow(clippy::too_many_arguments)]
fn format_stats_text_with(
    sender: &SideStats,
    receiver: &SideStats,
    client_net: Option<&NetStats>,
    total_us: u64,
    d: &DerivedStats,
    verdict: &BottleneckVerdict,
    dry_run: bool,
    local_copy_files: u64,
    signature_cache_hits: u64,
) -> String {
    let mut out = String::new();
    let dry_tag = if dry_run { " (DRY RUN)" } else { "" };
    out.push_str(&format!("=== srsync statistics{dry_tag} ===\n\n"));

    // 1. Summary
    out.push_str("Summary\n");
    out.push_str(&format!(
        "  Total file size:       {}\n",
        fmt_bytes(d.total_size)
    ));
    out.push_str(&format!(
        "  Logical transferred:   {}\n",
        fmt_bytes(receiver.transfer.logical_bytes)
    ));
    out.push_str(&format!(
        "  Wire bytes:            {}\n",
        fmt_bytes(d.wire_bytes)
    ));
    out.push_str(&format!(
        "  Speedup:               {:.2}x (transfer speedup {:.2}x)\n",
        d.speedup, d.transfer_speedup
    ));
    out.push_str(&format!(
        "  Wire rate:             {}\n",
        fmt_rate(d.wire_rate_bps)
    ));
    out.push_str(&format!(
        "  Effective rate:        {}\n",
        fmt_rate(d.effective_rate_bps)
    ));
    if let (Some(naive), Some(saved)) = (d.naive_time_s, d.time_saved_s) {
        out.push_str(&format!(
            "  Estimated time saved:  {} (naive copy ~{})\n",
            fmt_duration_secs(saved),
            fmt_duration_secs(naive)
        ));
    }

    // 2. Files
    out.push_str("\nFiles\n");
    out.push_str(&format!(
        "  Scanned:               {} files, {} dirs, {} symlinks, {} specials ({} excluded)\n",
        fmt_count(sender.scan.files),
        fmt_count(sender.scan.dirs),
        fmt_count(sender.scan.symlinks),
        fmt_count(sender.scan.specials),
        fmt_count(sender.scan.excluded),
    ));
    out.push_str(&format!(
        "  Decisions:             {} new, {} changed, {} up to date, {} meta-only, {} skipped\n",
        fmt_count(receiver.decisions.new_files),
        fmt_count(receiver.decisions.changed_files),
        fmt_count(receiver.decisions.up_to_date_files),
        fmt_count(receiver.decisions.meta_only),
        fmt_count(receiver.decisions.skipped),
    ));
    out.push_str(&format!(
        "  Transferred:           {} total ({} batch in {} streams, {} whole, {} delta, {} unchanged after check)\n",
        fmt_count(receiver.transfer.files),
        fmt_count(receiver.transfer.batch_files),
        fmt_count(receiver.transfer.batch_streams),
        fmt_count(receiver.transfer.whole_files),
        fmt_count(receiver.transfer.delta_files),
        fmt_count(receiver.transfer.unchanged_after_check),
    ));
    if local_copy_files > 0 {
        out.push_str(&format!(
            "  Local fast copies:     {} files (bypassed transfer streams)\n",
            fmt_count(local_copy_files),
        ));
    }
    out.push_str(&format!(
        "  Deleted:               {} files, {} dirs\n",
        fmt_count(receiver.deleted_files),
        fmt_count(receiver.deleted_dirs),
    ));

    // 3. Delta & compression
    out.push_str("\nDelta & compression\n");
    out.push_str(&format!(
        "  Matched from basis:    {} ({:.1}%)\n",
        fmt_bytes(receiver.transfer.matched_bytes),
        d.delta_ratio * 100.0,
    ));
    out.push_str(&format!(
        "  Literal data:          {}\n",
        fmt_bytes(receiver.transfer.literal_bytes),
    ));
    out.push_str(&format!(
        "  Compression ratio:     {:.2}x (compressed {}, overhead {:.1}%)\n",
        d.compression_ratio,
        fmt_bytes(sender.transfer.compressed_bytes),
        d.overhead * 100.0,
    ));
    out.push_str(&format!(
        "  Metadata traffic:      list {}, signatures {}\n",
        fmt_bytes(receiver.transfer.list_bytes),
        fmt_bytes(sender.transfer.signature_bytes),
    ));
    if signature_cache_hits > 0 {
        out.push_str(&format!(
            "  Signature cache hits:  {}\n",
            fmt_count(signature_cache_hits),
        ));
    }
    if receiver.transfer.partials_used > 0
        || receiver.transfer.partials_left > 0
        || receiver.transfer.retries > 0
        || receiver.transfer.verify_failures > 0
    {
        out.push_str(&format!(
            "  Recovery:              partials used {}, left {}; retries {}, verify failures {}\n",
            receiver.transfer.partials_used,
            receiver.transfer.partials_left,
            receiver.transfer.retries,
            receiver.transfer.verify_failures,
        ));
    }

    // 4. Timing & CPU/Disk
    out.push_str("\nTiming & resources\n");
    out.push_str(&format!(
        "  Wall clock:            {} (scan {}, compare {}, transfer {}, delete {}, finalize {})\n",
        fmt_duration_us(total_us),
        fmt_duration_us(sender.phases.scan_us),
        fmt_duration_us(receiver.phases.compare_us),
        fmt_duration_us(receiver.phases.transfer_us.max(sender.phases.transfer_us)),
        fmt_duration_us(receiver.phases.delete_us),
        fmt_duration_us(receiver.phases.finalise_us),
    ));
    out.push_str(&format!(
        "  Sender disk/CPU:       read {} ({} ops), user {}, sys {}, peak RSS {}\n",
        fmt_bytes(sender.disk.read_bytes),
        fmt_count(sender.disk.read_ops),
        fmt_duration_us(sender.cpu.user_us),
        fmt_duration_us(sender.cpu.sys_us),
        fmt_bytes(sender.cpu.peak_rss_bytes),
    ));
    out.push_str(&format!(
        "  Receiver disk/CPU:     write {} ({} ops, {} renames, {} mkdirs), user {}, sys {}, peak RSS {}\n",
        fmt_bytes(receiver.disk.write_bytes),
        fmt_count(receiver.disk.write_ops),
        fmt_count(receiver.disk.renames),
        fmt_count(receiver.disk.mkdirs),
        fmt_duration_us(receiver.cpu.user_us),
        fmt_duration_us(receiver.cpu.sys_us),
        fmt_bytes(receiver.cpu.peak_rss_bytes),
    ));

    // 5. Network (QUIC)
    if let Some(net) = client_net {
        out.push_str("\nNetwork (QUIC)\n");
        out.push_str(&format!(
            "  Handshake:             {}  RTT: {} (min {})  MTU: {}  CC: {}\n",
            fmt_duration_us(net.handshake_us),
            fmt_duration_us(net.rtt_us),
            fmt_duration_us(net.min_rtt_us),
            net.mtu,
            net.congestion,
        ));
        if let Some(buffers) = srsync_net::last_udp_buffer_info() {
            out.push_str(&format!(
                "  UDP buffers:           rx {} of {}, tx {} of {} requested\n",
                fmt_bytes(buffers.granted_receive_bytes as u64),
                fmt_bytes(buffers.requested_receive_bytes as u64),
                fmt_bytes(buffers.granted_send_bytes as u64),
                fmt_bytes(buffers.requested_send_bytes as u64),
            ));
            if let Some(drops) = srsync_net::udp_kernel_drops() {
                out.push_str(&format!("  Kernel UDP drops:      {}\n", fmt_count(drops)));
            }
        }
        out.push_str(&format!(
            "  UDP traffic:           tx {} ({} dgrams), rx {} ({} dgrams)\n",
            fmt_bytes(net.udp_tx_bytes),
            fmt_count(net.udp_tx_datagrams),
            fmt_bytes(net.udp_rx_bytes),
            fmt_count(net.udp_rx_datagrams),
        ));
        out.push_str(&format!(
            "  Loss & congestion:     sent {} pkts, lost {} ({:.2}%), cwnd {}, CC events {}, flow blocked {}\n",
            fmt_count(net.sent_packets),
            fmt_count(net.lost_packets),
            d.loss_rate * 100.0,
            fmt_bytes(net.cwnd),
            net.congestion_events,
            net.flow_blocked_frames,
        ));
    }

    // 6. Pipeline & Bottleneck
    if !sender.pipeline.is_empty() || !receiver.pipeline.is_empty() {
        out.push_str("\nPipeline & bottleneck\n");
        out.push_str(&format!(
            "  {:<14} {:<8} {:>7} {:>8} {:>9} {:>10}\n",
            "Stage", "Where", "Busy%", "WaitIn%", "WaitOut%", "Items"
        ));
        for s in sender.pipeline.iter().chain(receiver.pipeline.iter()) {
            out.push_str(&format!(
                "  {:<14} {:<8} {:>6.1}% {:>7.1}% {:>8.1}% {:>10}\n",
                s.name,
                s.location,
                s.busy_pct,
                s.wait_in_pct,
                s.wait_out_pct,
                fmt_count(s.items),
            ));
        }
    }
    out.push_str(&format!(
        "\nBottleneck: {}\n  {}\n",
        verdict.label, verdict.detail
    ));
    if !verdict.suggestion.is_empty() {
        out.push_str(&format!("  {}\n", verdict.suggestion));
    }

    // 7. Warnings & Errors
    let total_warnings = sender.warnings + receiver.warnings;
    let total_errors = sender.errors + receiver.errors;
    if total_warnings > 0 || total_errors > 0 {
        out.push_str(&format!(
            "\nIssues: {total_warnings} warning(s), {total_errors} error(s)\n"
        ));
        for e in sender
            .first_errors
            .iter()
            .chain(receiver.first_errors.iter())
            .take(20)
        {
            out.push_str(&format!("  - {e}\n"));
        }
    }

    out
}

pub fn format_stats_json(
    sender: &SideStats,
    receiver: &SideStats,
    client_net: Option<&NetStats>,
    total_us: u64,
    jobs: u16,
    local_copy_files: u64,
    signature_cache_hits: u64,
) -> Result<String, serde_json::Error> {
    let derived = compute_derived(sender, receiver, client_net, total_us);
    let verdict = attribute_bottleneck(sender, receiver, client_net, jobs);
    let doc = StatsReportJson {
        schema: 1,
        sender,
        receiver,
        derived: &derived,
        bottleneck: BottleneckJson {
            label: verdict.label,
            detail: &verdict.detail,
            suggestion: &verdict.suggestion,
        },
        local_udp: srsync_net::last_udp_buffer_info().map(|buffers| LocalUdpJson {
            local_port: buffers.local_port,
            requested_receive_bytes: buffers.requested_receive_bytes,
            granted_receive_bytes: buffers.granted_receive_bytes,
            requested_send_bytes: buffers.requested_send_bytes,
            granted_send_bytes: buffers.granted_send_bytes,
            kernel_drops: srsync_net::udp_kernel_drops(),
        }),
        local_copy_files,
        signature_cache_hits,
    };
    serde_json::to_string_pretty(&doc)
}
