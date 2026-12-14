use std::io::{self, Write};

use srsync_fs::escape_display;
use srsync_proto::{Action, Decision, EntryKind, Event, Item, Phase, TransferMode};

use crate::report::format::{fmt_bytes, fmt_duration_us};

#[derive(Clone, Copy, Debug)]
pub struct VerboseConfig {
    pub verbosity: u8,
    pub itemize: bool,
    pub quiet: bool,
    pub is_push: bool,
}

/// Formats `-i`, `-v`, `-vv`, `-vvv` event lines cleanly (§11.3).
pub struct VerboseReporter {
    cfg: VerboseConfig,
}

impl VerboseReporter {
    pub fn new(cfg: VerboseConfig) -> Self {
        Self { cfg }
    }

    pub fn format_event(&self, event: &Event) -> Option<(bool, String)> {
        // Returns Some((is_stderr, line))
        match event {
            Event::Connected(info) if self.cfg.verbosity >= 1 && !self.cfg.quiet => Some((
                true,
                format!(
                    "connected to {} ({}) local={} peer={} handshake={}ms rtt={}ms",
                    info.host_display,
                    info.peer_addr,
                    info.local_identity,
                    info.peer_identity,
                    info.handshake_ms,
                    info.rtt_ms
                ),
            )),
            Event::Phase(phase) if self.cfg.verbosity >= 3 && !self.cfg.quiet => {
                Some((true, format!("phase: {}", display_phase(*phase))))
            }
            Event::Decision(dec) if self.cfg.verbosity >= 2 && !self.cfg.quiet => {
                format_decision(dec).map(|s| (false, s))
            }
            Event::Item(item) if !self.cfg.quiet => {
                if self.cfg.itemize {
                    Some((false, format_itemize(item, self.cfg.is_push)))
                } else if self.cfg.verbosity >= 1 {
                    Some((false, format_verbose_item(item, self.cfg.verbosity)))
                } else {
                    None
                }
            }
            Event::Deleted { path, kind } if !self.cfg.quiet => {
                if self.cfg.itemize {
                    Some((false, format!("*deleting   {}", escape_display(path))))
                } else if self.cfg.verbosity >= 1 {
                    let suffix = if *kind == EntryKind::Dir { "/" } else { "" };
                    Some((false, format!("deleting {}{suffix}", escape_display(path))))
                } else {
                    None
                }
            }
            Event::Warning { path, message, .. } if !self.cfg.quiet => {
                let line = match path {
                    Some(p) => format!("warning: {}: {message}", escape_display(p)),
                    None => format!("warning: {message}"),
                };
                Some((true, line))
            }
            Event::Error { path, message, .. } => {
                let line = match path {
                    Some(p) => format!("error: {}: {message}", escape_display(p)),
                    None => format!("error: {message}"),
                };
                Some((true, line))
            }
            _ => None,
        }
    }

    pub fn print_event(&self, event: &Event) {
        if let Some((to_stderr, line)) = self.format_event(event) {
            if to_stderr {
                let mut err = io::stderr().lock();
                let _ = writeln!(err, "{line}");
            } else {
                let mut out = io::stdout().lock();
                let _ = writeln!(out, "{line}");
            }
        }
    }
}

fn display_phase(phase: Phase) -> &'static str {
    match phase {
        Phase::Connecting => "Connecting",
        Phase::Handshake => "Handshake",
        Phase::Scanning => "Scanning",
        Phase::Transferring => "Transferring",
        Phase::Deleting => "Deleting",
        Phase::Finalising => "Finalizing",
        Phase::Done => "Done",
    }
}

pub fn format_itemize(item: &Item, is_push: bool) -> String {
    let prefix = item.change.format_prefix(item.kind, is_push);
    let path = escape_display(&item.path);
    let suffix = if item.kind == EntryKind::Dir { "/" } else { "" };
    let dry = if item.dry_run { " (dry run)" } else { "" };
    if let Some(ref target) = item.link_target {
        format!("{prefix} {path} -> {}{dry}", escape_display(target))
    } else {
        format!("{prefix} {path}{suffix}{dry}")
    }
}

fn format_verbose_item(item: &Item, verbosity: u8) -> String {
    let path = escape_display(&item.path);
    let dry = if item.dry_run { " (dry run)" } else { "" };
    match item.kind {
        EntryKind::Dir => format!("{path}/{dry}"),
        EntryKind::Symlink => {
            if let Some(ref target) = item.link_target {
                format!("{path} -> {}{dry}", escape_display(target))
            } else {
                format!("{path}{dry}")
            }
        }
        EntryKind::File => {
            if let Some(mode) = item.mode {
                let m = match mode {
                    TransferMode::Batch => "batch",
                    TransferMode::Whole => "whole",
                    TransferMode::Delta => "delta",
                };
                if verbosity >= 2 {
                    let saved = if item.logical > 0 && item.matched > 0 {
                        format!(
                            " matched={:.1}%",
                            (item.matched as f64 / item.logical as f64) * 100.0
                        )
                    } else {
                        String::new()
                    };
                    format!(
                        "{path} [{m} {}{} {}]{dry}",
                        fmt_bytes(item.logical),
                        saved,
                        fmt_duration_us(item.elapsed_us)
                    )
                } else {
                    format!("{path} ({m}, {}){dry}", fmt_bytes(item.logical))
                }
            } else {
                format!("{path} (meta){dry}")
            }
        }
        EntryKind::Special => format!("{path} (special){dry}"),
    }
}

fn format_decision(dec: &Decision) -> Option<String> {
    if matches!(dec.action, Action::UpToDate | Action::Skip) {
        let act = match dec.action {
            Action::UpToDate => "up-to-date",
            Action::Skip => "skip",
            _ => return None,
        };
        let extra = dec
            .detail
            .as_deref()
            .map(|d| format!(" ({d})"))
            .unwrap_or_default();
        Some(format!(
            "  [{act}] {} ({:?}){extra}",
            escape_display(&dec.path),
            dec.reason
        ))
    } else {
        None
    }
}
