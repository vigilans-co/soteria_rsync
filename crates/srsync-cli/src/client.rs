use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use srsync_engine::{
    CancellationToken, DestSpec, EngineTuning, EventSink, SessionCtx, SourceSpec, StatsCollector,
    run_local_sync, run_receiver, run_sender,
};
use srsync_fs::{SafeRoot, escape_display, platform};
use srsync_net::{
    AddressFamily, Congestion, Fingerprint, HostTrust, Identity, KnownHosts, NetError, QuicLink,
    TransportTuning, format_host_port, is_unauthorized_io_error, resolve_and_connect,
};
use srsync_proto::{
    BoxFuture, BoxRead, BoxWrite, CompareMode, ConnInfo, Control, DEFAULT_PORT, Direction,
    EntryKind, Event, EventFrame, EventLevel, FilterRule, Hello, Link, ListFrame, MIN_PROTOCOL,
    NetStats, PROTOCOL_VERSION, Preserve, RemotePath, SessionOptions, SideStats, StreamRead, caps,
    codec, read_frame, read_frame_async, stream_kind, write_frame_async,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::sync::{Mutex, mpsc};

use crate::cli::{LsArgs, SyncArgs};
use crate::config::{
    ClientConfigFile, default_client_config_path, default_identity_path, default_known_hosts_path,
    expand_tilde, parse_congestion, parse_duration, parse_size,
};
use crate::exit::{
    CliError, EXIT_AUTH, EXIT_NET, EXIT_TIMEOUT, exit_code_for_stats, map_abort_code,
    map_engine_error, map_net_error,
};
use crate::keys::read_name_from_pub;
use crate::operand::{SyncPlan, build_sync_plan, parse_ls_target};
use crate::report::{
    FlightRecorder, ProgressMode, ProgressReporter, StatsFormat, VerboseConfig, VerboseReporter,
    format_stats_json, format_stats_text, format_two_line_summary, init_logging,
};

struct ResolvedNetParams {
    identity_path: PathBuf,
    known_hosts_path: PathBuf,
    port: u16,
    family: AddressFamily,
    congestion: Congestion,
    connect_timeout: Duration,
    io_timeout: Duration,
    retries: u32,
    host_fingerprint: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn resolve_net_params(
    cfg: &ClientConfigFile,
    host: &str,
    operand_port: Option<u16>,
    cli_port: Option<u16>,
    cli_identity: Option<&PathBuf>,
    cli_known_hosts: Option<&PathBuf>,
    cli_host_fp: Option<&String>,
    ipv4: bool,
    ipv6: bool,
    cli_congestion: Option<&String>,
    cli_connect_timeout: Option<&String>,
    cli_io_timeout: Option<&String>,
    cli_retries: Option<u32>,
) -> Result<ResolvedNetParams, CliError> {
    let h = cfg.host_overrides(host);
    let env_id = std::env::var_os("SRSYNC_IDENTITY").map(PathBuf::from);
    let env_kh = std::env::var_os("SRSYNC_KNOWN_HOSTS").map(PathBuf::from);
    let env_port = std::env::var("SRSYNC_PORT")
        .ok()
        .and_then(|s| s.parse::<u16>().ok());

    let identity_path = expand_tilde(
        &cli_identity
            .cloned()
            .or(env_id)
            .or_else(|| h.and_then(|o| o.identity.clone()))
            .or_else(|| cfg.defaults.identity.clone())
            .unwrap_or_else(default_identity_path),
    );
    let known_hosts_path = expand_tilde(
        &cli_known_hosts
            .cloned()
            .or(env_kh)
            .or_else(|| cfg.defaults.known_hosts.clone())
            .unwrap_or_else(default_known_hosts_path),
    );
    let port = cli_port
        .or(operand_port)
        .or(env_port)
        .or_else(|| h.and_then(|o| o.port))
        .or(cfg.defaults.port)
        .unwrap_or(DEFAULT_PORT);

    let family = if ipv4 {
        AddressFamily::V4Only
    } else if ipv6 {
        AddressFamily::V6Only
    } else {
        AddressFamily::Any
    };

    let cong_str = cli_congestion
        .cloned()
        .or_else(|| h.and_then(|o| o.congestion.clone()))
        .or_else(|| cfg.defaults.congestion.clone());
    let congestion = match cong_str {
        Some(s) => parse_congestion(&s)?,
        None => Congestion::Cubic,
    };

    let ct_str = cli_connect_timeout
        .cloned()
        .or_else(|| h.and_then(|o| o.connect_timeout.clone()))
        .or_else(|| cfg.defaults.connect_timeout.clone());
    let connect_timeout = match ct_str {
        Some(s) => parse_duration(&s)?,
        None => Duration::from_secs(10),
    };

    let it_str = cli_io_timeout
        .cloned()
        .or_else(|| h.and_then(|o| o.io_timeout.clone()))
        .or_else(|| cfg.defaults.io_timeout.clone());
    let io_timeout = match it_str {
        Some(s) => parse_duration(&s)?,
        None => Duration::from_secs(30),
    };

    let retries = cli_retries
        .or_else(|| h.and_then(|o| o.retries))
        .or(cfg.defaults.retries)
        .unwrap_or(3);

    Ok(ResolvedNetParams {
        identity_path,
        known_hosts_path,
        port,
        family,
        congestion,
        connect_timeout,
        io_timeout,
        retries,
        host_fingerprint: cli_host_fp.cloned(),
    })
}

fn build_session_options(
    args: &SyncArgs,
    cfg: &ClientConfigFile,
    host: Option<&str>,
    filters: Vec<FilterRule>,
) -> Result<SessionOptions, CliError> {
    let h = host.and_then(|name| cfg.host_overrides(name));
    let recursive = !args.no_recursive;
    let links = !args.no_links;
    let perms = !args.no_perms;
    let times = !args.no_times;
    let owner = args.owner || args.archive;
    let group = args.group || args.archive;
    let xattrs = args.xattrs;
    let hard_links = args.hard_links;

    let compare = if args.checksum {
        CompareMode::Checksum
    } else if args.size_only {
        CompareMode::SizeOnly
    } else {
        CompareMode::QuickCheck
    };

    let jobs = args
        .jobs
        .or_else(|| h.and_then(|o| o.jobs))
        .or(cfg.defaults.jobs)
        .unwrap_or(8)
        .clamp(1, 64);

    let compress_enabled = args.compress
        || args.compress_level.is_some()
        || h.and_then(|o| o.compress).unwrap_or(false)
        || cfg.defaults.compress.unwrap_or(false);
    let compress_level = if compress_enabled {
        let lvl = args
            .compress_level
            .or_else(|| h.and_then(|o| o.compress_level))
            .or(cfg.defaults.compress_level)
            .unwrap_or(3);
        if !(1..=19).contains(&lvl) {
            return Err(CliError::usage(format!(
                "--compress-level must be between 1 and 19 (got {lvl})"
            )));
        }
        Some(lvl)
    } else {
        None
    };

    let skip_compress = args
        .skip_compress
        .as_deref()
        .map(|s| {
            s.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let bw_str = args
        .bwlimit
        .clone()
        .or_else(|| h.and_then(|o| o.bwlimit.clone()))
        .or_else(|| cfg.defaults.bwlimit.clone());
    let bwlimit = match bw_str {
        Some(s) => Some(parse_size(&s)?),
        None => None,
    };

    let min_size = match &args.min_size {
        Some(s) => Some(parse_size(s)?),
        None => None,
    };
    let max_size = match &args.max_size {
        Some(s) => Some(parse_size(s)?),
        None => None,
    };

    let partial = !args.no_partial;

    Ok(SessionOptions {
        recursive,
        preserve: Preserve {
            links,
            perms,
            times,
            owner,
            group,
            xattrs,
            hard_links,
        },
        compare,
        modify_window_ns: args.modify_window.saturating_mul(1_000_000_000),
        update_only: args.update,
        ignore_existing: args.ignore_existing,
        existing_only: args.existing,
        whole_file: args.whole_file,
        compress_level,
        skip_compress,
        jobs,
        delete: args.delete || args.delete_excluded,
        delete_excluded: args.delete_excluded,
        max_delete: args.max_delete,
        dry_run: args.dry_run,
        partial,
        fsync: args.fsync,
        one_file_system: args.one_file_system,
        numeric_ids: args.numeric_ids,
        mkpath: args.mkpath,
        min_size,
        max_size,
        filters,
        bwlimit,
    })
}

fn resolve_local_source_spec(path: &Path, trailing_slash: bool) -> Result<SourceSpec, CliError> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        CliError::new(
            crate::exit::EXIT_PATH,
            format!("{}: {e}", path.display()),
        )
    })?;
    if meta.is_dir() && trailing_slash {
        let root = SafeRoot::open(path).map_err(|e| {
            CliError::new(crate::exit::EXIT_PATH, format!("{}: {e}", path.display()))
        })?;
        Ok(SourceSpec {
            root: Arc::new(root),
            path: Vec::new(),
            trailing_slash: true,
        })
    } else {
        // Follow symlinks on the local operand itself if trailing_slash is set
        if trailing_slash {
            let followed = std::fs::metadata(path).map_err(|e| {
                CliError::new(crate::exit::EXIT_PATH, format!("{}: {e}", path.display()))
            })?;
            if followed.is_dir() {
                let root = SafeRoot::open(path).map_err(|e| {
                    CliError::new(crate::exit::EXIT_PATH, format!("{}: {e}", path.display()))
                })?;
                return Ok(SourceSpec {
                    root: Arc::new(root),
                    path: Vec::new(),
                    trailing_slash: true,
                });
            }
            return Err(CliError::new(
                crate::exit::EXIT_PATH,
                format!("{}: not a directory", path.display()),
            ));
        }
        let abs = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| CliError::new(crate::exit::EXIT_PATH, e.to_string()))?
                .join(path)
        };
        let parent = abs
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("/"));
        let name = abs
            .file_name()
            .map(|n| n.as_encoded_bytes().to_vec())
            .unwrap_or_default();
        let root = SafeRoot::open(parent).map_err(|e| {
            CliError::new(crate::exit::EXIT_PATH, format!("{}: {e}", parent.display()))
        })?;
        Ok(SourceSpec {
            root: Arc::new(root),
            path: name,
            trailing_slash: false,
        })
    }
}

fn resolve_local_dest_spec(
    path: &Path,
    trailing_slash: bool,
    mkpath: bool,
    dry_run: bool,
) -> Result<DestSpec, CliError> {
    if path.is_dir() {
        let root = SafeRoot::open(path).map_err(|e| {
            CliError::new(crate::exit::EXIT_PATH, format!("{}: {e}", path.display()))
        })?;
        return Ok(DestSpec {
            root: Arc::new(root),
            path: Vec::new(),
            trailing_slash: true,
            protect_root: false,
        });
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| CliError::new(crate::exit::EXIT_PATH, e.to_string()))?
            .join(path)
    };
    let parent = abs
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("/"));
    if !parent.exists() {
        if mkpath && !dry_run {
            std::fs::create_dir_all(parent).map_err(|e| {
                CliError::new(crate::exit::EXIT_PATH, format!("{}: {e}", parent.display()))
            })?;
        } else if !dry_run {
            return Err(CliError::new(
                crate::exit::EXIT_PATH,
                format!(
                    "{}: parent directory does not exist (use --mkpath)",
                    path.display()
                ),
            ));
        }
    }
    let name = abs
        .file_name()
        .map(|n| n.as_encoded_bytes().to_vec())
        .unwrap_or_default();
    let root_path = if parent.exists() { parent } else { Path::new("/") };
    let root = SafeRoot::open(root_path).map_err(|e| {
        CliError::new(
            crate::exit::EXIT_PATH,
            format!("{}: {e}", root_path.display()),
        )
    })?;
    Ok(DestSpec {
        root: Arc::new(root),
        path: name,
        trailing_slash,
        protect_root: false,
    })
}

async fn read_stdin_line_cancellable(cancel: &CancellationToken) -> Result<String, CliError> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let res = io::stdin().read_line(&mut line).map(|_| line);
        let _ = tx.send(res);
    });
    tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            eprintln!();
            Err(CliError::new(crate::exit::EXIT_INTERRUPTED, "interrupted"))
        }
        res = rx => match res {
            Ok(Ok(line)) => Ok(line),
            _ => Ok(String::new()),
        },
    }
}

async fn connect_authenticated(
    host: &str,
    params: &ResolvedNetParams,
    id: &Identity,
    pub_line: &str,
    cancel: &CancellationToken,
    progress: Option<&Arc<Mutex<ProgressReporter>>>,
) -> Result<(srsync_net::ConnectedPeer, Arc<QuicLink>), CliError> {
    let hp = format_host_port(host, params.port);
    let known = KnownHosts::load_file(&params.known_hosts_path)
        .map_err(|e| map_net_error(e, Some(pub_line)))?;

    let trust = if let Some(ref fp_str) = params.host_fingerprint {
        let fp = Fingerprint::parse(fp_str).map_err(|e| CliError::usage(e.to_string()))?;
        Arc::new(HostTrust::pinned_fingerprint(fp))
    } else if let Some(entries) = known.lookup(&hp) {
        Arc::new(HostTrust::pinned_entries(entries.to_vec()))
    } else {
        Arc::new(HostTrust::tofu())
    };

    let tuning = TransportTuning {
        congestion: params.congestion,
        idle_timeout: params.io_timeout,
        ..TransportTuning::default()
    };

    let mut peer = resolve_and_connect(
        host,
        params.port,
        params.family,
        id,
        trust.clone(),
        &tuning,
        params.connect_timeout,
    )
    .await
    .map_err(|e| map_net_error(e, Some(pub_line)))?;

    // If host was not pinned, enforce TOFU consent BEFORE any application bytes (§5.6).
    if !trust.is_pinned() {
        let (fp, alg) = (peer.peer_fingerprint, peer.peer_algorithm);
        if io::stdin().is_terminal() && io::stderr().is_terminal() {
            if let Some(p) = progress {
                p.lock().await.set_paused(true);
            }
            eprintln!("The authenticity of host '{hp}' can't be established.");
            eprintln!("Server {} key fingerprint is {fp}", alg.cli_name());
            eprint!("Are you sure you want to continue connecting (yes/no)? ");
            let _ = io::stderr().flush();
            let answer = match read_stdin_line_cancellable(cancel).await {
                Ok(a) => a,
                Err(e) => {
                    peer.connection.close(
                        (crate::exit::EXIT_INTERRUPTED as u32).into(),
                        b"interrupted",
                    );
                    return Err(e);
                }
            };
            if answer.trim().eq_ignore_ascii_case("yes") {
                KnownHosts::trust_in_file(&params.known_hosts_path, &hp, alg, fp)
                    .map_err(|e| map_net_error(e, Some(pub_line)))?;
                eprintln!(
                    "Permanently added '{hp}' to {}",
                    params.known_hosts_path.display()
                );
                // If the daemon's HELLO_DEADLINE elapsed while waiting for user input,
                // transparently reconnect using the newly pinned host key.
                if peer.connection.close_reason().is_some() {
                    let pinned = Arc::new(HostTrust::pinned_entries(vec![(alg, fp)]));
                    peer = resolve_and_connect(
                        host,
                        params.port,
                        params.family,
                        id,
                        pinned,
                        &tuning,
                        params.connect_timeout,
                    )
                    .await
                    .map_err(|e| map_net_error(e, Some(pub_line)))?;
                }
            } else {
                peer.connection.close(5u32.into(), b"tofu declined");
                return Err(CliError::auth("host key verification cancelled by user"));
            }
        } else {
            peer.connection.close(5u32.into(), b"unknown host");
            return Err(CliError::auth(format!(
                "unknown host key for {hp} ({} {fp})\nIn non-interactive mode, pin the host first:\n  srsync key trust {host} {fp} --port {}",
                alg.pub_tag(),
                params.port
            )));
        }
    }

    let link = Arc::new(QuicLink::new(
        peer.connection.clone(),
        peer.handshake_us,
        params.congestion,
        id.fingerprint().to_string(),
        peer.peer_fingerprint.to_string(),
    ));
    Ok((peer, link))
}

pub async fn run_sync(
    args: SyncArgs,
    filters: Vec<FilterRule>,
    cancel: CancellationToken,
) -> Result<(i32, FlightRecorder), (CliError, FlightRecorder)> {
    let cfg_path = args
        .config
        .as_deref()
        .map(expand_tilde)
        .unwrap_or_else(default_client_config_path);
    let client_cfg = match ClientConfigFile::load(&cfg_path, args.config.is_some()) {
        Ok(c) => c,
        Err(e) => return Err((e, FlightRecorder::new())),
    };

    let plan = match build_sync_plan(&args.operands) {
        Ok(p) => p,
        Err(e) => return Err((CliError::usage(e.to_string()), FlightRecorder::new())),
    };

    let is_tty = io::stderr().is_terminal();
    let dumb_term = std::env::var("TERM")
        .map(|t| t == "dumb")
        .unwrap_or(false);
    let raw_prog = if args.no_progress {
        ProgressMode::Off
    } else if let Some(ref p) = args.progress {
        match ProgressMode::parse(p) {
            Ok(m) => m,
            Err(e) => return Err((CliError::usage(e), FlightRecorder::new())),
        }
    } else if args.short_p {
        ProgressMode::Bar
    } else if let Some(ref p) = client_cfg.defaults.progress {
        ProgressMode::parse(p).unwrap_or(ProgressMode::Auto)
    } else {
        ProgressMode::Auto
    };
    let prog_mode = raw_prog.resolve(args.quiet, is_tty, dumb_term);
    let stats_format = match StatsFormat::parse(&args.stats_format) {
        Ok(f) => f,
        Err(e) => return Err((CliError::usage(e), FlightRecorder::new())),
    };

    let progress = Arc::new(Mutex::new(ProgressReporter::new(prog_mode)));
    let multi = progress.lock().await.multi();
    let log_json = args.log_format.eq_ignore_ascii_case("json");
    let recorder = init_logging(
        args.debug.as_deref(),
        args.verbose,
        args.log_file.as_deref(),
        log_json,
        multi,
    );

    let event_level = if args.verbose >= 2 {
        EventLevel::Debug
    } else if args.itemize_changes || args.verbose >= 1 {
        EventLevel::Itemize
    } else if prog_mode != ProgressMode::Off {
        EventLevel::Progress
    } else {
        EventLevel::Errors
    };

    let is_push = !matches!(plan, SyncPlan::Pull { .. });
    let verbose = Arc::new(VerboseReporter::new(VerboseConfig {
        verbosity: args.verbose,
        itemize: args.itemize_changes,
        quiet: args.quiet,
        is_push,
    }));

    let host_opt = match &plan {
        SyncPlan::Local { .. } => None,
        SyncPlan::Push { host, .. } | SyncPlan::Pull { host, .. } => Some(host.as_str()),
    };
    let options = match build_session_options(&args, &client_cfg, host_opt, filters) {
        Ok(o) => Arc::new(o),
        Err(e) => return Err((e, recorder)),
    };

    let t0 = Instant::now();
    let (event_sink, mut event_rx) = EventSink::new(event_level);
    let counters = event_sink.counters.clone();

    // Background reporter task consuming events and updating progress bar.
    let prog_task_p = progress.clone();
    let verb_task_v = verbose.clone();
    let cnt_task = counters.clone();
    let rep_cancel = CancellationToken::new();
    let rep_stop = rep_cancel.clone();
    let reporter_task = tokio::spawn(async move {
        let tick = prog_task_p.lock().await.tick_interval();
        let mut interval = tokio::time::interval(tick);
        loop {
            tokio::select! {
                biased;
                _ = rep_stop.cancelled() => {
                    while let Ok(ev) = event_rx.try_recv() {
                        let p = prog_task_p.lock().await;
                        p.suspend(|| verb_task_v.print_event(&ev));
                    }
                    let mut p = prog_task_p.lock().await;
                    p.tick_final(&cnt_task);
                    break;
                }
                _ = interval.tick() => {
                    let mut p = prog_task_p.lock().await;
                    p.tick_counters(&cnt_task);
                }
                maybe_ev = event_rx.recv() => {
                    match maybe_ev {
                        Some(ev) => {
                            let p = prog_task_p.lock().await;
                            p.suspend(|| verb_task_v.print_event(&ev));
                        }
                        None => break,
                    }
                }
            }
        }
        prog_task_p.lock().await.finish();
    });

    let run_res = match plan {
        SyncPlan::Local { sources, dest } => {
            run_local_plan(sources, dest, options.clone(), event_sink, cancel).await
        }
        SyncPlan::Push {
            sources,
            host,
            port,
            module,
            dest,
        } => {
            progress.lock().await.set_paused(true);
            run_remote_with_retries(
                &args,
                &client_cfg,
                &host,
                port,
                &options,
                event_sink,
                cancel,
                &progress,
                RemoteOp::Push {
                    sources,
                    module,
                    dest,
                },
            )
            .await
        }
        SyncPlan::Pull {
            host,
            port,
            module,
            sources,
            dest,
        } => {
            progress.lock().await.set_paused(true);
            run_remote_with_retries(
                &args,
                &client_cfg,
                &host,
                port,
                &options,
                event_sink,
                cancel,
                &progress,
                RemoteOp::Pull {
                    module,
                    sources,
                    dest,
                },
            )
            .await
        }
    };

    rep_cancel.cancel();
    let _ = reporter_task.await;

    let (send_stats, recv_stats, client_net, max_del_exceeded, vanished) = match run_res {
        Ok(x) => x,
        Err(e) => return Err((e, recorder)),
    };

    let total_us = t0.elapsed().as_micros() as u64;
    let show_stats = args.stats || client_cfg.defaults.stats.unwrap_or(false);

    if let Some(ref stats_file) = args.stats_file
        && let Ok(json) = format_stats_json(
            &send_stats,
            &recv_stats,
            client_net.as_ref(),
            total_us,
            options.jobs,
        )
    {
        let _ = std::fs::write(stats_file, json);
    }

    if show_stats {
        match stats_format {
            StatsFormat::Text => {
                let txt = format_stats_text(
                    &send_stats,
                    &recv_stats,
                    client_net.as_ref(),
                    total_us,
                    options.jobs,
                    options.dry_run,
                );
                eprint!("{txt}");
            }
            StatsFormat::Json => {
                if let Ok(json) = format_stats_json(
                    &send_stats,
                    &recv_stats,
                    client_net.as_ref(),
                    total_us,
                    options.jobs,
                ) {
                    println!("{json}");
                }
            }
        }
    } else if !args.quiet {
        let sum = format_two_line_summary(
            &send_stats,
            &recv_stats,
            client_net.as_ref(),
            total_us,
            options.dry_run,
        );
        eprint!("{sum}");
    }

    let code = exit_code_for_stats(&send_stats, &recv_stats, max_del_exceeded, vanished);
    Ok((code, recorder))
}

type SyncRunOutput = (SideStats, SideStats, Option<NetStats>, bool, u64);

async fn run_local_plan(
    sources: Vec<(PathBuf, bool)>,
    dest: (PathBuf, bool),
    options: Arc<SessionOptions>,
    event_sink: EventSink,
    cancel: CancellationToken,
) -> Result<SyncRunOutput, CliError> {
    let mut src_specs = Vec::with_capacity(sources.len());
    for (p, ts) in sources {
        src_specs.push(resolve_local_source_spec(&p, ts)?);
    }
    let dst_spec = resolve_local_dest_spec(&dest.0, dest.1, options.mkpath, options.dry_run)?;
    let (s, r) = run_local_sync(
        src_specs,
        dst_spec,
        options,
        platform(),
        event_sink,
        cancel,
        EngineTuning::default(),
    )
    .await
    .map_err(|e| map_engine_error(e, None))?;
    let max_del = r.max_delete_exceeded;
    let vanished = r.vanished;
    Ok((s, r, None, max_del, vanished))
}

enum RemoteOp {
    Push {
        sources: Vec<(PathBuf, bool)>,
        module: String,
        dest: RemotePath,
    },
    Pull {
        module: String,
        sources: Vec<RemotePath>,
        dest: (PathBuf, bool),
    },
}

#[allow(clippy::too_many_arguments)]
async fn run_remote_with_retries(
    args: &SyncArgs,
    client_cfg: &ClientConfigFile,
    host: &str,
    operand_port: Option<u16>,
    options: &Arc<SessionOptions>,
    event_sink: EventSink,
    cancel: CancellationToken,
    progress: &Arc<Mutex<ProgressReporter>>,
    op: RemoteOp,
) -> Result<SyncRunOutput, CliError> {
    let params = resolve_net_params(
        client_cfg,
        host,
        operand_port,
        args.port,
        args.identity.as_ref(),
        args.known_hosts.as_ref(),
        args.host_fingerprint.as_ref(),
        args.ipv4,
        args.ipv6,
        args.congestion.as_ref(),
        args.connect_timeout.as_ref(),
        args.io_timeout.as_ref(),
        args.retries,
    )?;

    let identity = Identity::load_file(&params.identity_path)
        .map_err(|e| map_net_error(e, None))?;
    let key_name = read_name_from_pub(&params.identity_path)
        .unwrap_or_else(srsync_net::default_key_name);
    let pub_line = identity.public_line(&key_name);

    let max_attempts = params.retries.saturating_add(1);
    let mut attempt = 0u32;
    let mut backoff = Duration::from_secs(1);

    loop {
        attempt += 1;
        let res = run_remote_once(
            host,
            &params,
            &identity,
            &pub_line,
            options,
            &event_sink,
            &cancel,
            progress,
            &op,
        )
        .await;
        match res {
            Ok(out) => return Ok(out),
            Err(e) => {
                let transient = matches!(e.code, EXIT_NET | EXIT_TIMEOUT);
                if !transient || attempt >= max_attempts || cancel.is_cancelled() {
                    return Err(e);
                }
                tracing::warn!(
                    target: "srsync::net",
                    attempt,
                    max_attempts,
                    backoff_s = backoff.as_secs(),
                    error = %e,
                    "transient connection error; retrying"
                );
                tokio::select! {
                    _ = cancel.cancelled() => return Err(CliError::new(crate::exit::EXIT_INTERRUPTED, "interrupted")),
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_remote_once(
    host: &str,
    params: &ResolvedNetParams,
    identity: &Identity,
    pub_line: &str,
    options: &Arc<SessionOptions>,
    event_sink: &EventSink,
    cancel: &CancellationToken,
    progress: &Arc<Mutex<ProgressReporter>>,
    op: &RemoteOp,
) -> Result<SyncRunOutput, CliError> {
    let (peer, link) = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            return Err(CliError::new(crate::exit::EXIT_INTERRUPTED, "interrupted"));
        }
        res = connect_authenticated(host, params, identity, pub_line, cancel, Some(progress)) => res?,
    };
    progress.lock().await.set_paused(false);
    let rtt_ms = peer.connection.rtt().as_millis() as u64;
    event_sink.emit(Event::Connected(Box::new(ConnInfo {
        peer_addr: peer.remote_addr.to_string(),
        host_display: format_host_port(host, params.port),
        local_identity: identity.fingerprint().short(),
        peer_identity: peer.peer_fingerprint.short(),
        handshake_ms: peer.handshake_us / 1_000,
        rtt_ms,
    })));

    let (mut ctrl_w, mut ctrl_r) = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            link.close(crate::exit::EXIT_INTERRUPTED as u32, "interrupted");
            return Err(CliError::new(crate::exit::EXIT_INTERRUPTED, "interrupted"));
        }
        res = link.open_bi() => res.map_err(|e| map_control_io_err(e, pub_line))?,
    };
    ctrl_w
        .write_all(&[stream_kind::CONTROL])
        .await
        .map_err(|e| map_control_io_err(e, pub_line))?;

    let (direction, module, paths) = match op {
        RemoteOp::Push { module, dest, .. } => {
            (Direction::Push, module.clone(), vec![dest.clone()])
        }
        RemoteOp::Pull {
            module, sources, ..
        } => (Direction::Pull, module.clone(), sources.clone()),
    };

    let hello = Hello {
        protocol: PROTOCOL_VERSION,
        min_protocol: MIN_PROTOCOL,
        software: format!("srsync {}", env!("CARGO_PKG_VERSION")),
        caps: caps::ALL_V1,
        direction,
        module,
        paths,
        options: (**options).clone(),
        event_level: event_sink.level(),
    };
    write_frame_async(&mut ctrl_w, &Control::Hello(Box::new(hello)))
        .await
        .map_err(|e| map_control_io_err(e, pub_line))?;

    let mut scratch = Vec::new();
    let ack = match tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            link.close(crate::exit::EXIT_INTERRUPTED as u32, "interrupted");
            return Err(CliError::new(crate::exit::EXIT_INTERRUPTED, "interrupted"));
        }
        res = read_frame_async::<_, Control>(&mut ctrl_r, &mut scratch) => {
            res.map_err(|e| map_control_io_err(e, pub_line))?
        }
    } {
        Some(Control::HelloAck(a)) => a,
        Some(Control::Abort(ab)) => {
            return Err(CliError::new(map_abort_code(ab.code), ab.message));
        }
        Some(_) => {
            return Err(CliError::new(
                crate::exit::EXIT_PROTOCOL,
                "expected HelloAck",
            ));
        }
        None => {
            return Err(CliError::new(
                EXIT_NET,
                "server closed connection before HelloAck",
            ));
        }
    };

    let mut eff_opts = (**options).clone();
    eff_opts.jobs = eff_opts.jobs.min(ack.max_transfer_streams).max(1);
    if let Some(bw) = ack.bwlimit {
        eff_opts.bwlimit = Some(eff_opts.bwlimit.map(|c| c.min(bw)).unwrap_or(bw));
    }
    let eff_opts = Arc::new(eff_opts);

    match op {
        RemoteOp::Push { sources, .. } => {
            let mut src_specs = Vec::with_capacity(sources.len());
            for (p, ts) in sources {
                src_specs.push(resolve_local_source_spec(p, *ts)?);
            }
            // Spawn remote event reader (on Push, the ONLY uni stream from daemon is EVENTS).
            let ev_link = link.clone();
            let ev_sink = event_sink.clone();
            let ev_task = tokio::spawn(async move {
                if let Ok(mut r) = ev_link.accept_uni().await {
                    let mut kb = [0u8; 1];
                    if r.read_exact(&mut kb).await.is_ok() && kb[0] == stream_kind::EVENTS {
                        drain_remote_events(&mut r, &ev_sink, true).await;
                    }
                }
            });

            let finish = CancellationToken::new();
            let stats_c = StatsCollector::new();
            let ctx = SessionCtx {
                link: link.clone(),
                options: eff_opts,
                caps: ack.caps,
                fs: platform(),
                events: event_sink.clone(),
                stats: stats_c,
                cancel: cancel.clone(),
                finish: finish.clone(),
                tuning: EngineTuning {
                    max_transfer_streams: ack.max_transfer_streams,
                    ..EngineTuning::default()
                },
                location: "local".into(),
            };
            let mut sender_handle = tokio::spawn(run_sender(ctx, src_specs));

            // Wait for server receiver's Control::Finished or Abort, early sender failure, or client cancellation.
            let mut early_send_res = None;
            let ctrl_msg = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    link.close(crate::exit::EXIT_INTERRUPTED as u32, "interrupted");
                    ev_task.abort();
                    let _ = tokio::time::timeout(Duration::from_millis(500), sender_handle).await;
                    return Err(CliError::new(crate::exit::EXIT_INTERRUPTED, "interrupted"));
                }
                res = &mut sender_handle => {
                    match res {
                        Ok(Ok(st)) => {
                            early_send_res = Some(Ok(Ok(st)));
                            read_frame_async::<_, Control>(&mut ctrl_r, &mut scratch)
                                .await
                                .map_err(|e| map_control_io_err(e, pub_line))?
                        }
                        other => {
                            cancel.cancel();
                            ev_task.abort();
                            link.close(1, "sender error");
                            return match other {
                                Ok(Err(e)) => Err(map_engine_error(e, Some(pub_line))),
                                Err(e) => Err(CliError::new(crate::exit::EXIT_PROTOCOL, e.to_string())),
                                Ok(Ok(_)) => unreachable!(),
                            };
                        }
                    }
                }
                res = read_frame_async::<_, Control>(&mut ctrl_r, &mut scratch) => {
                    res.map_err(|e| map_control_io_err(e, pub_line))?
                }
            };
            let recv_stats = match ctrl_msg {
                Some(Control::Finished(st)) => {
                    finish.cancel();
                    *st
                }
                Some(Control::Abort(ab)) => {
                    cancel.cancel();
                    if early_send_res.is_none() {
                        let _ = sender_handle.await;
                    }
                    return Err(CliError::new(map_abort_code(ab.code), ab.message));
                }
                _ => {
                    cancel.cancel();
                    if early_send_res.is_none() {
                        let _ = sender_handle.await;
                    }
                    return Err(CliError::new(EXIT_NET, "unexpected EOF on control stream"));
                }
            };

            let send_stats = match early_send_res {
                Some(r) => r,
                None => sender_handle.await,
            }
            .map_err(|e| CliError::new(crate::exit::EXIT_PROTOCOL, e.to_string()))?
            .map_err(|e| map_engine_error(e, Some(pub_line)))?;
            let _ = write_frame_async(&mut ctrl_w, &Control::FinishedAck(Box::new(send_stats.clone())))
                .await;
            let _ = ctrl_w.shutdown().await;
            let _ = tokio::time::timeout(Duration::from_secs(2), ev_task).await;
            let net = link.net_stats();
            link.close(0, "done");
            let max_del = recv_stats.max_delete_exceeded;
            let vanished = recv_stats.vanished;
            Ok((send_stats, recv_stats, net, max_del, vanished))
        }
        RemoteOp::Pull { dest, .. } => {
            let dst_spec = resolve_local_dest_spec(&dest.0, dest.1, eff_opts.mkpath, eff_opts.dry_run)?;
            // Demultiplex daemon->client uni streams (LIST vs EVENTS) so UDP reordering can never confuse them!
            let (list_tx, list_rx) = mpsc::channel::<BoxRead>(2);
            let demux_link = Arc::new(UniDemuxLink {
                inner: link.clone(),
                list_rx: Mutex::new(list_rx),
            });
            let ev_link = link.clone();
            let ev_sink = event_sink.clone();
            let ev_cancel = cancel.clone();
            let demux_task = tokio::spawn(async move {
                let mut got_list = false;
                let mut got_events = false;
                while !(got_list && got_events) {
                    let next = tokio::select! {
                        biased;
                        _ = ev_cancel.cancelled() => break,
                        r = ev_link.accept_uni() => r,
                    };
                    let Ok(mut r) = next else {
                        break;
                    };
                    let mut kb = [0u8; 1];
                    if r.read_exact(&mut kb).await.is_err() {
                        continue;
                    }
                    match kb[0] {
                        stream_kind::LIST => {
                            got_list = true;
                            let prefixed: BoxRead = Box::new(PrefixedRead {
                                prefix: Some(stream_kind::LIST),
                                inner: r,
                            });
                            let _ = list_tx.send(prefixed).await;
                        }
                        stream_kind::EVENTS => {
                            got_events = true;
                            let sink_c = ev_sink.clone();
                            tokio::spawn(async move {
                                drain_remote_events(&mut r, &sink_c, false).await;
                            });
                        }
                        _ => {}
                    }
                }
            });

            let stats_c = StatsCollector::new();
            let ctx = SessionCtx {
                link: demux_link,
                options: eff_opts,
                caps: ack.caps,
                fs: platform(),
                events: event_sink.clone(),
                stats: stats_c.clone(),
                cancel: cancel.clone(),
                finish: CancellationToken::new(),
                tuning: EngineTuning {
                    max_transfer_streams: ack.max_transfer_streams,
                    ..EngineTuning::default()
                },
                location: "local".into(),
            };

            let recv_stats = match run_receiver(ctx, dst_spec).await {
                Ok(s) => s,
                Err(e) => {
                    demux_task.abort();
                    if matches!(e, srsync_engine::EngineError::Cancelled) {
                        link.close(crate::exit::EXIT_INTERRUPTED as u32, "interrupted");
                    }
                    return Err(map_engine_error(e, Some(pub_line)));
                }
            };
            let max_del = stats_c.max_delete_exceeded.load(Ordering::Relaxed);
            let vanished = stats_c.vanished.load(Ordering::Relaxed);

            write_frame_async(&mut ctrl_w, &Control::Finished(Box::new(recv_stats.clone())))
                .await
                .map_err(|e| map_control_io_err(e, pub_line))?;
            let _ = ctrl_w.shutdown().await;

            let send_stats = match tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    demux_task.abort();
                    link.close(crate::exit::EXIT_INTERRUPTED as u32, "interrupted");
                    return Err(CliError::new(crate::exit::EXIT_INTERRUPTED, "interrupted"));
                }
                res = read_frame_async::<_, Control>(&mut ctrl_r, &mut scratch) => {
                    res.map_err(|e| map_control_io_err(e, pub_line))?
                }
            } {
                Some(Control::FinishedAck(st)) => *st,
                Some(Control::Abort(ab)) => {
                    return Err(CliError::new(map_abort_code(ab.code), ab.message));
                }
                _ => SideStats::default(),
            };

            demux_task.abort();
            let net = link.net_stats();
            link.close(0, "done");
            Ok((send_stats, recv_stats, net, max_del, vanished))
        }
    }
}

async fn drain_remote_events(r: &mut BoxRead, sink: &EventSink, remote_is_receiver: bool) {
    let mut scratch = Vec::new();
    while let Ok(Some(frame)) = read_frame_async::<_, EventFrame>(r, &mut scratch).await {
        match frame {
            EventFrame::Event(ev) => sink.emit(ev),
            EventFrame::Progress(snap) => {
                sink.counters.merge_remote_progress(snap, remote_is_receiver);
            }
            EventFrame::Log { .. } => {}
            EventFrame::End => break,
        }
    }
}

fn map_control_io_err(err: io::Error, pub_line: &str) -> CliError {
    if is_unauthorized_io_error(&err) {
        return map_net_error(NetError::Unauthorized, Some(pub_line));
    }
    if err.kind() == io::ErrorKind::TimedOut {
        CliError::new(EXIT_TIMEOUT, format!("timed out: {err}"))
    } else {
        CliError::new(EXIT_NET, format!("connection error: {err}"))
    }
}

/// Link wrapper that routes `accept_uni()` from our demux channel so `LIST` and `EVENTS` never collide.
struct UniDemuxLink {
    inner: Arc<QuicLink>,
    list_rx: Mutex<mpsc::Receiver<BoxRead>>,
}

impl Link for UniDemuxLink {
    fn open_bi(&self) -> BoxFuture<'_, io::Result<(BoxWrite, BoxRead)>> {
        self.inner.open_bi()
    }
    fn accept_bi(&self) -> BoxFuture<'_, io::Result<(BoxWrite, BoxRead)>> {
        self.inner.accept_bi()
    }
    fn open_uni(&self) -> BoxFuture<'_, io::Result<BoxWrite>> {
        self.inner.open_uni()
    }
    fn accept_uni(&self) -> BoxFuture<'_, io::Result<BoxRead>> {
        Box::pin(async move {
            let mut rx = self.list_rx.lock().await;
            rx.recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionAborted, "list stream closed"))
        })
    }
    fn net_stats(&self) -> Option<NetStats> {
        self.inner.net_stats()
    }
    fn close(&self, code: u32, reason: &str) {
        self.inner.close(code, reason);
    }
}

struct PrefixedRead {
    prefix: Option<u8>,
    inner: BoxRead,
}

impl AsyncRead for PrefixedRead {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(b) = self.prefix.take()
            && buf.remaining() > 0
        {
            buf.put_slice(&[b]);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl StreamRead for PrefixedRead {
    fn stop(&mut self, code: u32) {
        self.inner.stop(code);
    }
}

/// `srsync ls HOST:[MODULE[/PATH]]` (§12.2).
pub async fn run_ls(args: LsArgs) -> Result<(), CliError> {
    let target = parse_ls_target(&args.target).map_err(|e| CliError::usage(e.to_string()))?;
    let cfg_path = args
        .config
        .as_deref()
        .map(expand_tilde)
        .unwrap_or_else(default_client_config_path);
    let client_cfg = ClientConfigFile::load(&cfg_path, args.config.is_some())?;
    let params = resolve_net_params(
        &client_cfg,
        &target.host,
        target.port,
        args.port,
        args.identity.as_ref(),
        args.known_hosts.as_ref(),
        args.host_fingerprint.as_ref(),
        args.ipv4,
        args.ipv6,
        None,
        args.connect_timeout.as_ref(),
        None,
        Some(0),
    )?;
    let identity = Identity::load_file(&params.identity_path)
        .map_err(|e| map_net_error(e, None))?;
    let key_name = read_name_from_pub(&params.identity_path)
        .unwrap_or_else(srsync_net::default_key_name);
    let pub_line = identity.public_line(&key_name);

    let ls_cancel = CancellationToken::new();
    let (_peer, link) =
        connect_authenticated(&target.host, &params, &identity, &pub_line, &ls_cancel, None)
            .await?;
    let (mut ctrl_w, mut ctrl_r) = link
        .open_bi()
        .await
        .map_err(|e| map_control_io_err(e, &pub_line))?;
    ctrl_w
        .write_all(&[stream_kind::CONTROL])
        .await
        .map_err(|e| map_control_io_err(e, &pub_line))?;

    let mut scratch = Vec::new();
    match target.module {
        None => {
            write_frame_async(&mut ctrl_w, &Control::ListModules)
                .await
                .map_err(|e| map_control_io_err(e, &pub_line))?;
            let _ = ctrl_w.shutdown().await;
            match read_frame_async::<_, Control>(&mut ctrl_r, &mut scratch)
                .await
                .map_err(|e| map_control_io_err(e, &pub_line))?
            {
                Some(Control::Modules(mods)) => {
                    for m in mods {
                        let mode = if m.read_only { "ro" } else { "rw" };
                        if m.comment.is_empty() {
                            println!("{:<16} {}", m.name, mode);
                        } else {
                            println!("{:<16} {:<4} {}", m.name, mode, m.comment);
                        }
                    }
                    link.close(0, "done");
                    Ok(())
                }
                Some(Control::Abort(ab)) => Err(CliError::new(map_abort_code(ab.code), ab.message)),
                _ => Err(CliError::new(EXIT_AUTH, "unexpected response to ListModules")),
            }
        }
        Some(module) => {
            let opts = SessionOptions {
                recursive: false,
                dry_run: true,
                ..SessionOptions::default()
            };
            let hello = Hello {
                protocol: PROTOCOL_VERSION,
                min_protocol: MIN_PROTOCOL,
                software: format!("srsync {}", env!("CARGO_PKG_VERSION")),
                caps: caps::ALL_V1,
                direction: Direction::Pull,
                module,
                paths: vec![RemotePath {
                    path: target.path,
                    trailing_slash: true,
                }],
                options: opts,
                event_level: EventLevel::Errors,
            };
            write_frame_async(&mut ctrl_w, &Control::Hello(Box::new(hello)))
                .await
                .map_err(|e| map_control_io_err(e, &pub_line))?;
            match read_frame_async::<_, Control>(&mut ctrl_r, &mut scratch)
                .await
                .map_err(|e| map_control_io_err(e, &pub_line))?
            {
                Some(Control::HelloAck(_)) => {}
                Some(Control::Abort(ab)) => {
                    return Err(CliError::new(map_abort_code(ab.code), ab.message));
                }
                _ => return Err(CliError::new(EXIT_NET, "unexpected response to Hello")),
            }

            // Find the LIST uni stream (ignoring EVENTS).
            let mut list_stream = loop {
                let mut r = link
                    .accept_uni()
                    .await
                    .map_err(|e| map_control_io_err(e, &pub_line))?;
                let mut kb = [0u8; 1];
                r.read_exact(&mut kb)
                    .await
                    .map_err(|e| map_control_io_err(e, &pub_line))?;
                if kb[0] == stream_kind::LIST {
                    break r;
                }
            };
            let mut codec_b = [0u8; 1];
            list_stream
                .read_exact(&mut codec_b)
                .await
                .map_err(|e| map_control_io_err(e, &pub_line))?;
            let mut raw_bytes = Vec::new();
            list_stream
                .read_to_end(&mut raw_bytes)
                .await
                .map_err(|e| map_control_io_err(e, &pub_line))?;

            let mut reader: Box<dyn io::Read> = if codec_b[0] == codec::ZSTD {
                Box::new(
                    zstd_decoder_slice(&raw_bytes)
                        .map_err(|e| CliError::new(crate::exit::EXIT_PROTOCOL, e.to_string()))?,
                )
            } else {
                Box::new(io::Cursor::new(raw_bytes))
            };
            let mut lscratch = Vec::new();
            while let Ok(Some(frame)) = read_frame::<_, ListFrame>(&mut reader, &mut lscratch) {
                match frame {
                    ListFrame::Dir(dl) => {
                        for e in dl.entries {
                            let kind_ch = match e.kind {
                                EntryKind::Dir => 'd',
                                EntryKind::File => '-',
                                EntryKind::Symlink => 'l',
                                EntryKind::Special => '?',
                            };
                            let suffix = if e.kind == EntryKind::Dir { "/" } else { "" };
                            println!(
                                "{kind_ch}{:04o} {:>12} {}{suffix}",
                                e.mode,
                                e.size,
                                escape_display(&e.name)
                            );
                        }
                    }
                    ListFrame::End(_) => break,
                    _ => {}
                }
            }
            let _ = write_frame_async(&mut ctrl_w, &Control::Finished(Box::default())).await;
            let _ = ctrl_w.shutdown().await;
            link.close(0, "done");
            Ok(())
        }
    }
}

fn zstd_decoder_slice(data: &[u8]) -> io::Result<io::Cursor<Vec<u8>>> {
    let mut dec = Vec::new();
    let mut r = std::io::Cursor::new(data);
    let mut d = zstd_stream_decode(&mut r)?;
    std::io::Read::read_to_end(&mut d, &mut dec)?;
    Ok(io::Cursor::new(dec))
}

fn zstd_stream_decode<R: io::Read>(r: R) -> io::Result<impl io::Read> {
    zstd::stream::read::Decoder::new(r)
}
