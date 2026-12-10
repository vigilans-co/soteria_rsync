use std::io::{self, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use srsync_engine::Counters;
use srsync_fs::escape_display;
use srsync_proto::{ProgressSnapshot, TransferMode};

use crate::report::format::{fmt_bytes, fmt_rate};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ProgressMode {
    #[default]
    Auto,
    Bar,
    Plain,
    Json,
    Off,
}

impl ProgressMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "bar" => Ok(Self::Bar),
            "plain" => Ok(Self::Plain),
            "json" => Ok(Self::Json),
            "off" | "none" => Ok(Self::Off),
            _ => Err(format!(
                "invalid --progress value {s:?}: expected auto, bar, plain, json, or off"
            )),
        }
    }

    pub fn resolve(self, quiet: bool, is_tty: bool, dumb_term: bool) -> Self {
        if quiet {
            return Self::Off;
        }
        match self {
            Self::Auto => {
                if is_tty && !dumb_term {
                    Self::Bar
                } else {
                    Self::Off
                }
            }
            other => other,
        }
    }
}

/// Renders live progress to stderr without colliding with stdout or logs (§11.2).
pub struct ProgressReporter {
    mode: ProgressMode,
    multi: Option<MultiProgress>,
    overall: Option<ProgressBar>,
    active_bars: Vec<ProgressBar>,
    started: Instant,
    last_bytes: u64,
    last_tick: Instant,
    ema_bps: f64,
    paused: bool,
}

impl ProgressReporter {
    pub fn new(mode: ProgressMode) -> Self {
        let (multi, overall, active_bars) = if mode == ProgressMode::Bar {
            let mp = MultiProgress::new();
            let pb = mp.add(ProgressBar::new(1));
            let style = ProgressStyle::with_template(
                "{spinner:.cyan} [{elapsed_precise}] [{bar:30.green/dim}] {percent:>3}%  {msg}",
            )
            .unwrap_or_else(|_| ProgressStyle::default_bar())
            .progress_chars("=> ");
            pb.set_style(style);
            let mut actives = Vec::with_capacity(2);
            for _ in 0..2 {
                let ab = mp.add(ProgressBar::new(0));
                let astyle = ProgressStyle::with_template("    {msg}")
                    .unwrap_or_else(|_| ProgressStyle::default_bar());
                ab.set_style(astyle);
                actives.push(ab);
            }
            (Some(mp), Some(pb), actives)
        } else {
            (None, None, Vec::new())
        };

        let now = Instant::now();
        Self {
            mode,
            multi,
            overall,
            active_bars,
            started: now,
            last_bytes: 0,
            last_tick: now,
            ema_bps: 0.0,
            paused: false,
        }
    }

    pub fn set_paused(&mut self, paused: bool) {
        if self.paused == paused {
            return;
        }
        self.paused = paused;
        if paused {
            if let Some(mp) = &self.multi {
                let _ = mp.clear();
            }
        } else {
            let now = Instant::now();
            self.started = now;
            self.last_tick = now;
            if let Some(pb) = &self.overall {
                pb.reset_elapsed();
            }
        }
    }

    pub fn multi(&self) -> Option<MultiProgress> {
        self.multi.clone()
    }

    pub fn tick_counters(&mut self, counters: &Arc<Counters>) {
        self.tick_snapshot(&counters.snapshot());
    }

    /// Emit one final summary line for log-oriented modes (`plain` / `json`, §11.2).
    pub fn tick_final(&mut self, counters: &Arc<Counters>) {
        if matches!(self.mode, ProgressMode::Plain | ProgressMode::Json) {
            self.tick_snapshot(&counters.snapshot());
        }
    }

    pub fn tick_snapshot(&mut self, snap: &ProgressSnapshot) {
        if self.mode == ProgressMode::Off || self.paused {
            return;
        }
        let now = Instant::now();
        let dt = now.duration_since(self.last_tick).as_secs_f64().max(0.001);
        let done_logical = snap.up_to_date_bytes.saturating_add(snap.transferred_bytes);
        let delta = done_logical.saturating_sub(self.last_bytes);
        let inst_bps = delta as f64 / dt;
        // 3-second exponential moving average (§11.2).
        let alpha = (dt / 3.0).min(1.0);
        self.ema_bps = if self.ema_bps == 0.0 {
            inst_bps
        } else {
            self.ema_bps * (1.0 - alpha) + inst_bps * alpha
        };
        self.last_bytes = done_logical;
        self.last_tick = now;

        match self.mode {
            ProgressMode::Off | ProgressMode::Auto => {}
            ProgressMode::Bar => {
                if let Some(pb) = &self.overall {
                    if snap.scanned_bytes > 0 {
                        pb.set_length(snap.scanned_bytes);
                        pb.set_position(done_logical.min(snap.scanned_bytes));
                    } else if snap.scan_done {
                        pb.set_length(1);
                        pb.set_position(1);
                    } else {
                        pb.set_length(1);
                        pb.set_position(0);
                    }
                    let scan_tag = if snap.scan_done {
                        String::new()
                    } else if snap.scanned_entries > 0 {
                        format!(" (scanning: {} entries…)", snap.scanned_entries)
                    } else {
                        " (scanning…)".to_string()
                    };
                    let msg = format!(
                        "{}/{}  {}  files:{}{}",
                        fmt_bytes(done_logical),
                        fmt_bytes(snap.scanned_bytes),
                        fmt_rate(self.ema_bps),
                        snap.transferred_files + snap.up_to_date_files,
                        scan_tag
                    );
                    pb.set_message(msg);
                }
                for (i, ab) in self.active_bars.iter().enumerate() {
                    if let Some(a) = snap.active.get(i) {
                        let mode_tag = match a.mode {
                            TransferMode::Batch => "batch",
                            TransferMode::Whole => "whole",
                            TransferMode::Delta => "delta",
                        };
                        let pct = if a.size > 0 {
                            ((a.done as f64 / a.size as f64) * 100.0).min(100.0)
                        } else {
                            100.0
                        };
                        ab.set_message(format!(
                            "[{}] {:>3.0}%  {}/{}  {}",
                            mode_tag,
                            pct,
                            fmt_bytes(a.done),
                            fmt_bytes(a.size),
                            escape_display(&a.path)
                        ));
                    } else {
                        ab.set_message(String::new());
                    }
                }
            }
            ProgressMode::Plain => {
                let pct = if snap.scanned_bytes > 0 {
                    ((done_logical as f64 / snap.scanned_bytes as f64) * 100.0).min(100.0)
                } else {
                    0.0
                };
                let mut err = io::stderr().lock();
                let _ = writeln!(
                    err,
                    "progress: {:>5.1}% {}/{} ({}) files={} errors={}",
                    pct,
                    fmt_bytes(done_logical),
                    fmt_bytes(snap.scanned_bytes),
                    fmt_rate(self.ema_bps),
                    snap.transferred_files + snap.up_to_date_files,
                    snap.errors
                );
            }
            ProgressMode::Json => {
                let line = serde_json::json!({
                    "type": "progress",
                    "elapsed_ms": self.started.elapsed().as_millis() as u64,
                    "scan_done": snap.scan_done,
                    "scanned_entries": snap.scanned_entries,
                    "scanned_bytes": snap.scanned_bytes,
                    "done_bytes": done_logical,
                    "transferred_files": snap.transferred_files,
                    "up_to_date_files": snap.up_to_date_files,
                    "rate_bps": self.ema_bps as u64,
                    "deleted": snap.deleted,
                    "errors": snap.errors,
                });
                let mut err = io::stderr().lock();
                let _ = writeln!(err, "{line}");
            }
        }
    }

    pub fn suspend(&self, f: impl FnOnce()) {
        if let Some(mp) = &self.multi {
            mp.suspend(f);
        } else {
            f();
        }
    }

    pub fn finish(&mut self) {
        if let Some(pb) = self.overall.take() {
            pb.finish_and_clear();
        }
        for ab in self.active_bars.drain(..) {
            ab.finish_and_clear();
        }
    }

    pub fn tick_interval(&self) -> Duration {
        match self.mode {
            ProgressMode::Bar => Duration::from_millis(125),
            ProgressMode::Plain | ProgressMode::Json => Duration::from_secs(1),
            ProgressMode::Off | ProgressMode::Auto => Duration::from_secs(60),
        }
    }
}
