use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use srsync_engine::{
    CancellationToken, DestSpec, EngineTuning, EventSink, SessionCtx, SourceSpec, StatsCollector,
    run_receiver, run_sender,
};
use srsync_fs::platform;
use srsync_net::{
    AuthorizedKeys, AuthorizedPolicy, Fingerprint, MinIdentity, QuicLink, TransportTuning, bind,
    peer_info, server_config,
};
use srsync_proto::{
    Abort, AbortCode, Control, Direction, EventFrame, EventLevel, HELLO_DEADLINE, HelloAck, Link,
    MIN_PROTOCOL, PROTOCOL_VERSION, caps, read_frame_async, stream_kind, write_frame_async,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::cli::ServeArgs;
use crate::daemon::authorize::{authorize, visible_modules};
use crate::daemon::config::{ValidatedDaemonConfig, load_and_validate_daemon_config};
use crate::exit::CliError;

struct RunningSession {
    key_name: String,
    fingerprint: Fingerprint,
    module_name: String,
    module_path: PathBuf,
    cancel: CancellationToken,
}

pub struct DaemonState {
    cfg: RwLock<Arc<ValidatedDaemonConfig>>,
    authorized: Arc<RwLock<Arc<AuthorizedKeys>>>,
    min_identity: Arc<RwLock<MinIdentity>>,
    active_sessions: Mutex<HashMap<u64, RunningSession>>,
    per_key_count: Mutex<HashMap<String, usize>>,
    next_session_id: std::sync::atomic::AtomicU64,
}

impl DaemonState {
    fn recheck_sessions(&self) {
        let Ok(cfg) = self.cfg.read().map(|g| g.clone()) else {
            return;
        };
        let Ok(ak) = self.authorized.read().map(|g| g.clone()) else {
            return;
        };
        let Ok(sessions) = self.active_sessions.lock() else {
            return;
        };
        for s in sessions.values() {
            let still_key_ok = ak
                .lookup(&s.fingerprint)
                .map(|e| e.name == s.key_name)
                .unwrap_or(false);
            let still_mod_ok = cfg
                .modules
                .iter()
                .find(|m| m.name == s.module_name)
                .map(|m| {
                    (m.allow.contains(&s.key_name) || m.allow.contains("*"))
                        && m.path == s.module_path
                })
                .unwrap_or(false);
            if !still_key_ok || !still_mod_ok {
                tracing::warn!(
                    target: "srsync::daemon",
                    key = %s.key_name,
                    module = %s.module_name,
                    "cancelling running session after config reload withdrew access or changed module path"
                );
                s.cancel.cancel();
            }
        }
    }
}

pub async fn run_serve(args: ServeArgs) -> Result<(), CliError> {
    let (validated, identity, ak) = load_and_validate_daemon_config(
        &args.config,
        args.listen.as_deref(),
        args.port,
    )?;

    for w in &validated.warnings {
        eprintln!("warning: {w}");
    }

    if args.check {
        println!(
            "Configuration OK: {} ({} module(s), {} authorized key(s), listen {})",
            args.config.display(),
            validated.modules.len(),
            ak.len(),
            validated.listen,
        );
        return Ok(());
    }

    let ak_lock = Arc::new(RwLock::new(Arc::new(ak)));
    let min_id_lock = Arc::new(RwLock::new(validated.min_identity));
    let policy = Arc::new(AuthorizedPolicy::new(ak_lock.clone(), min_id_lock.clone()));

    let tuning = TransportTuning {
        max_peer_bidi_streams: validated.max_streams_per_session as u32 + 4,
        idle_timeout: validated.idle_timeout,
        congestion: validated.congestion,
        ..TransportTuning::default()
    };
    let srv_cfg = server_config(&identity, policy, &tuning)
        .map_err(|e| CliError::config(format!("TLS config error: {e}")))?;
    let endpoint = bind(validated.listen, Some(srv_cfg))
        .map_err(|e| CliError::config(format!("cannot bind {}: {e}", validated.listen)))?;
    let local_addr = endpoint.local_addr().unwrap_or(validated.listen);

    let state = Arc::new(DaemonState {
        cfg: RwLock::new(Arc::new(validated.clone())),
        authorized: ak_lock,
        min_identity: min_id_lock,
        active_sessions: Mutex::new(HashMap::new()),
        per_key_count: Mutex::new(HashMap::new()),
        next_session_id: std::sync::atomic::AtomicU64::new(1),
    });

    tracing::info!(
        target: "srsync::daemon",
        listen = %local_addr,
        fingerprint = %identity.fingerprint(),
        modules = validated.modules.len(),
        "srsync daemon listening"
    );
    let _ = sd_notify::notify(&[sd_notify::NotifyState::Ready]);

    run_daemon_loop(
        endpoint,
        state,
        identity.fingerprint(),
        args.config,
        args.listen,
        args.port,
        CancellationToken::new(),
    )
    .await
}

/// Testable daemon loop that can also be driven with a custom `shutdown` token in integration tests.
pub async fn run_daemon_loop(
    endpoint: quinn::Endpoint,
    state: Arc<DaemonState>,
    server_fp: Fingerprint,
    config_path: PathBuf,
    listen_override: Option<String>,
    port_override: Option<u16>,
    shutdown: CancellationToken,
) -> Result<(), CliError> {
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    let mut sigint =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();

    let mut active_tasks = tokio::task::JoinSet::new();

    loop {
        let incoming = tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                tracing::info!(target: "srsync::daemon", "received SIGTERM, draining sessions");
                break;
            }
            _ = async {
                if let Some(ref mut s) = sigint {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                tracing::info!(target: "srsync::daemon", "received SIGINT, draining sessions");
                break;
            }
            _ = async {
                if let Some(ref mut s) = sighup {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                // On systemd v253+, RELOADING=1 must include MONOTONIC_USEC or systemd
                // treats the reload as failed and terminates the service.
                if let Ok(ts) = sd_notify::NotifyState::monotonic_usec_now() {
                    let _ = sd_notify::notify(&[sd_notify::NotifyState::Reloading, ts]);
                } else {
                    let _ = sd_notify::notify(&[sd_notify::NotifyState::Reloading]);
                }
                match load_and_validate_daemon_config(
                    &config_path,
                    listen_override.as_deref(),
                    port_override,
                ) {
                    Ok((new_cfg, _id, new_ak)) => {
                        if let Ok(mut g) = state.cfg.write() {
                            *g = Arc::new(new_cfg.clone());
                        }
                        if let Ok(mut g) = state.authorized.write() {
                            *g = Arc::new(new_ak);
                        }
                        if let Ok(mut g) = state.min_identity.write() {
                            *g = new_cfg.min_identity;
                        }
                        state.recheck_sessions();
                        tracing::info!(target: "srsync::daemon", "reloaded configuration");
                    }
                    Err(e) => {
                        tracing::error!(target: "srsync::daemon", error = %e, "reload failed; keeping previous configuration");
                    }
                }
                let _ = sd_notify::notify(&[sd_notify::NotifyState::Ready]);
                continue;
            }
            inc = endpoint.accept() => inc,
        };

        // Reap finished connection tasks so they do not accumulate in active_tasks.
        while active_tasks.try_join_next().is_some() {}

        let Some(inc) = incoming else {
            break;
        };

        // Address validation via QUIC Retry (§6.2).
        if !inc.remote_address_validated() {
            let _ = inc.retry();
            continue;
        }

        let st = state.clone();
        let srv_fp = server_fp;
        active_tasks.spawn(async move {
            if let Ok(conn) = inc.await {
                handle_connection(conn, st, srv_fp).await;
            }
        });
    }

    let _ = sd_notify::notify(&[sd_notify::NotifyState::Stopping]);
    // Graceful drain up to 30 seconds (§13.4).
    let drain = async {
        while active_tasks.join_next().await.is_some() {}
    };
    if tokio::time::timeout(Duration::from_secs(30), drain).await.is_err() {
        tracing::warn!(target: "srsync::daemon", "drain timeout expired; cancelling remaining sessions");
        if let Ok(sessions) = state.active_sessions.lock() {
            for s in sessions.values() {
                s.cancel.cancel();
            }
        }
    }
    endpoint.close(0u32.into(), b"shutdown");
    active_tasks.abort_all();
    let _ = tokio::time::timeout(Duration::from_millis(500), async {
        while active_tasks.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

/// Exposed for tests: start a daemon on an ephemeral port using a validated config & identity.
pub fn create_daemon_state(
    cfg: ValidatedDaemonConfig,
    ak: AuthorizedKeys,
) -> (Arc<DaemonState>, Arc<AuthorizedPolicy>) {
    let ak_lock = Arc::new(RwLock::new(Arc::new(ak)));
    let min_id_lock = Arc::new(RwLock::new(cfg.min_identity));
    let policy = Arc::new(AuthorizedPolicy::new(ak_lock.clone(), min_id_lock.clone()));
    let state = Arc::new(DaemonState {
        cfg: RwLock::new(Arc::new(cfg)),
        authorized: ak_lock,
        min_identity: min_id_lock,
        active_sessions: Mutex::new(HashMap::new()),
        per_key_count: Mutex::new(HashMap::new()),
        next_session_id: std::sync::atomic::AtomicU64::new(1),
    });
    (state, policy)
}

async fn handle_connection(
    conn: quinn::Connection,
    state: Arc<DaemonState>,
    server_fp: Fingerprint,
) {
    let (peer_fp, _peer_alg) = match peer_info(&conn) {
        Ok(info) => info,
        Err(e) => {
            tracing::warn!(target: "srsync::daemon", error = %e, "peer identity error");
            conn.close(2u32.into(), b"identity error");
            return;
        }
    };
    let key_name = {
        let Ok(ak) = state.authorized.read() else {
            conn.close(2u32.into(), b"internal error");
            return;
        };
        match ak.lookup(&peer_fp) {
            Some(entry) => entry.name.clone(),
            None => {
                conn.close(5u32.into(), b"unauthorized");
                return;
            }
        }
    };

    let cfg = match state.cfg.read() {
        Ok(g) => g.clone(),
        Err(_) => return,
    };

    let link = Arc::new(QuicLink::new(
        conn.clone(),
        0,
        cfg.congestion,
        server_fp.to_string(),
        peer_fp.to_string(),
    ));

    // Accept the Control stream within HELLO_DEADLINE.
    let (mut ctrl_w, mut ctrl_r) = match tokio::time::timeout(HELLO_DEADLINE, link.accept_bi()).await
    {
        Ok(Ok(pair)) => pair,
        _ => {
            link.close(2, "control timeout");
            return;
        }
    };
    let mut kind = [0u8; 1];
    if tokio::time::timeout(HELLO_DEADLINE, ctrl_r.read_exact(&mut kind))
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
        || kind[0] != stream_kind::CONTROL
    {
        link.close(2, "expected control stream");
        return;
    }

    let mut scratch = Vec::new();
    let first: Control = match tokio::time::timeout(
        HELLO_DEADLINE,
        read_frame_async(&mut ctrl_r, &mut scratch),
    )
    .await
    {
        Ok(Ok(Some(msg))) => msg,
        _ => {
            link.close(2, "hello timeout");
            return;
        }
    };

    match first {
        Control::ListModules => {
            let mods = visible_modules(&cfg, &key_name);
            let _ = write_frame_async(&mut ctrl_w, &Control::Modules(mods)).await;
            let _ = ctrl_w.shutdown().await;
            let _ = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
        }
        Control::Hello(hello) => {
            if hello.min_protocol > PROTOCOL_VERSION || hello.protocol < MIN_PROTOCOL {
                let _ = write_frame_async(
                    &mut ctrl_w,
                    &Control::Abort(Abort {
                        code: AbortCode::Version,
                        message: format!(
                            "incompatible protocol version (server supports {MIN_PROTOCOL}..={PROTOCOL_VERSION})"
                        ),
                    }),
                )
                .await;
                let _ = ctrl_w.shutdown().await;
                return;
            }

            // Enforce max_sessions and max_sessions_per_key.
            let sid = state
                .next_session_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let limit_exceeded = {
                let mut counts = match state.per_key_count.lock() {
                    Ok(g) => g,
                    Err(_) => return,
                };
                let total: usize = counts.values().sum();
                let key_cnt = counts.get(&key_name).copied().unwrap_or(0);
                if total >= cfg.max_sessions || key_cnt >= cfg.max_sessions_per_key {
                    true
                } else {
                    *counts.entry(key_name.clone()).or_insert(0) += 1;
                    false
                }
            };
            if limit_exceeded {
                let _ = write_frame_async(
                    &mut ctrl_w,
                    &Control::Abort(Abort {
                        code: AbortCode::Limit,
                        message: "session limit exceeded".into(),
                    }),
                )
                .await;
                let _ = ctrl_w.shutdown().await;
                return;
            }
            let _key_guard = KeyCountGuard {
                state: state.clone(),
                key_name: key_name.clone(),
                session_id: sid,
            };

            let grant = match authorize(&cfg, &key_name, &hello) {
                Ok(g) => g,
                Err(pe) => {
                    let _ = write_frame_async(
                        &mut ctrl_w,
                        &Control::Abort(Abort {
                            code: pe.code,
                            message: pe.message,
                        }),
                    )
                    .await;
                    let _ = ctrl_w.shutdown().await;
                    let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
                    return;
                }
            };

            let cancel = CancellationToken::new();
            let finish = CancellationToken::new();
            if let Ok(mut active) = state.active_sessions.lock() {
                active.insert(
                    sid,
                    RunningSession {
                        key_name: key_name.clone(),
                        fingerprint: peer_fp,
                        module_name: grant.module_name.clone(),
                        module_path: grant.module_path.clone(),
                        cancel: cancel.clone(),
                    },
                );
            }

            let session_id = {
                let mut id = [0u8; 16];
                id[..8].copy_from_slice(&sid.to_le_bytes());
                id
            };
            let neg_caps = hello.caps & caps::ALL_V1;
            let ack = HelloAck {
                protocol: PROTOCOL_VERSION,
                software: format!("srsync {}", env!("CARGO_PKG_VERSION")),
                caps: neg_caps,
                session_id,
                max_transfer_streams: grant.max_streams,
                bwlimit: grant.bwlimit,
            };
            if write_frame_async(&mut ctrl_w, &Control::HelloAck(ack))
                .await
                .is_err()
            {
                return;
            }

            let mut opts = hello.options.clone();
            opts.bwlimit = grant.bwlimit;
            opts.jobs = grant.max_streams;
            let (event_sink, mut event_rx) = EventSink::new(hello.event_level);
            let ev_counters = event_sink.counters.clone();
            let emit_progress = hello.event_level >= EventLevel::Progress;

            // Open unidirectional Events stream to client (§7.5, §11.1).
            let ev_link = link.clone();
            let ev_cancel = cancel.clone();
            let ev_task = tokio::spawn(async move {
                if let Ok(mut ev_w) = ev_link.open_uni().await
                    && ev_w.write_all(&[stream_kind::EVENTS]).await.is_ok()
                {
                    let mut progress_tick = tokio::time::interval_at(
                        tokio::time::Instant::now() + Duration::from_millis(200),
                        Duration::from_millis(200),
                    );
                    progress_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        tokio::select! {
                            biased;
                            _ = ev_cancel.cancelled() => break,
                            _ = progress_tick.tick(), if emit_progress => {
                                if write_frame_async(
                                    &mut ev_w,
                                    &EventFrame::Progress(ev_counters.snapshot()),
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                            }
                            maybe_ev = event_rx.recv() => {
                                match maybe_ev {
                                    Some(ev) => {
                                        if write_frame_async(&mut ev_w, &EventFrame::Event(ev))
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                    None => {
                                        if emit_progress {
                                            let _ = write_frame_async(
                                                &mut ev_w,
                                                &EventFrame::Progress(ev_counters.snapshot()),
                                            )
                                            .await;
                                        }
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    let _ = write_frame_async(&mut ev_w, &EventFrame::End).await;
                    let _ = ev_w.shutdown().await;
                }
            });

            let ctx = SessionCtx {
                link: link.clone(),
                options: Arc::new(opts),
                caps: neg_caps,
                fs: platform(),
                events: event_sink,
                stats: StatsCollector::new(),
                cancel: cancel.clone(),
                finish: finish.clone(),
                tuning: EngineTuning {
                    max_transfer_streams: grant.max_streams,
                    ..EngineTuning::default()
                },
                location: "remote".into(),
            };

            match hello.direction {
                Direction::Push => {
                    // Client is sender; daemon is receiver.
                    let rp = &hello.paths[0];
                    let dest = DestSpec {
                        root: grant.root,
                        path: rp.path.clone(),
                        trailing_slash: rp.trailing_slash,
                        protect_root: true,
                    };
                    let recv_res = run_receiver(ctx, dest).await;
                    if recv_res.is_err() {
                        cancel.cancel();
                    }
                    // Write EventFrame::End before Control::Finished / Abort (§7.5).
                    let _ = tokio::time::timeout(Duration::from_secs(2), ev_task).await;
                    match recv_res {
                        Ok(recv_stats) => {
                            let _ = write_frame_async(
                                &mut ctrl_w,
                                &Control::Finished(Box::new(recv_stats)),
                            )
                            .await;
                            let _ = tokio::time::timeout(
                                Duration::from_secs(5),
                                read_frame_async::<_, Control>(&mut ctrl_r, &mut scratch),
                            )
                            .await;
                        }
                        Err(e) => {
                            let _ = write_frame_async(
                                &mut ctrl_w,
                                &Control::Abort(Abort {
                                    code: AbortCode::Io,
                                    message: e.to_string(),
                                }),
                            )
                            .await;
                        }
                    }
                }
                Direction::Pull => {
                    // Daemon is sender; client is receiver.
                    let sources: Vec<SourceSpec> = hello
                        .paths
                        .iter()
                        .map(|rp| SourceSpec {
                            root: grant.root.clone(),
                            path: rp.path.clone(),
                            trailing_slash: rp.trailing_slash,
                        })
                        .collect();
                    let mut sender_handle = tokio::spawn(run_sender(ctx, sources));

                    // Concurrently wait for client's Control::Finished/Abort AND monitor sender_handle
                    // so an early sender error aborts the session instead of hanging.
                    let mut peer_aborted = false;
                    let mut sender_res = None;
                    tokio::select! {
                        biased;
                        res = &mut sender_handle => {
                            match res {
                                Ok(Ok(st)) => {
                                    sender_res = Some(Ok(Ok(st)));
                                    match read_frame_async::<_, Control>(&mut ctrl_r, &mut scratch).await {
                                        Ok(Some(Control::Finished(_))) => {}
                                        Ok(Some(Control::Abort(_))) | Ok(None) | Err(_) => {
                                            peer_aborted = true;
                                        }
                                        _ => {}
                                    }
                                }
                                other => {
                                    sender_res = Some(other);
                                }
                            }
                        }
                        ctrl = read_frame_async::<_, Control>(&mut ctrl_r, &mut scratch) => {
                            match ctrl {
                                Ok(Some(Control::Finished(_))) => {
                                    finish.cancel();
                                }
                                Ok(Some(Control::Abort(_))) | Ok(None) | Err(_) => {
                                    peer_aborted = true;
                                    cancel.cancel();
                                }
                                _ => {
                                    finish.cancel();
                                }
                            }
                        }
                    }

                    let final_sender_res = match sender_res {
                        Some(r) => r,
                        None => sender_handle.await,
                    };
                    if !matches!(final_sender_res, Ok(Ok(_))) {
                        cancel.cancel();
                    }
                    // Write EventFrame::End before Control::FinishedAck / Abort (§7.5).
                    let _ = tokio::time::timeout(Duration::from_secs(2), ev_task).await;
                    match final_sender_res {
                        Ok(Ok(send_stats)) if !peer_aborted => {
                            let _ = write_frame_async(
                                &mut ctrl_w,
                                &Control::FinishedAck(Box::new(send_stats)),
                            )
                            .await;
                        }
                        Ok(Err(e)) if !peer_aborted => {
                            let _ = write_frame_async(
                                &mut ctrl_w,
                                &Control::Abort(Abort {
                                    code: AbortCode::Io,
                                    message: e.to_string(),
                                }),
                            )
                            .await;
                        }
                        Err(e) if !peer_aborted => {
                            let _ = write_frame_async(
                                &mut ctrl_w,
                                &Control::Abort(Abort {
                                    code: AbortCode::Internal,
                                    message: format!("sender task panicked: {e}"),
                                }),
                            )
                            .await;
                        }
                        _ => {
                            let _ = write_frame_async(&mut ctrl_w, &Control::FinishedAck(Box::default()))
                                .await;
                        }
                    }
                }
            }

            let _ = ctrl_w.shutdown().await;
            let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
        }
        _ => {
            let _ = write_frame_async(
                &mut ctrl_w,
                &Control::Abort(Abort {
                    code: AbortCode::Protocol,
                    message: "expected Hello or ListModules".into(),
                }),
            )
            .await;
            let _ = ctrl_w.shutdown().await;
        }
    }
}

struct KeyCountGuard {
    state: Arc<DaemonState>,
    key_name: String,
    session_id: u64,
}

impl Drop for KeyCountGuard {
    fn drop(&mut self) {
        if let Ok(mut s) = self.state.active_sessions.lock() {
            s.remove(&self.session_id);
        }
        if let Ok(mut c) = self.state.per_key_count.lock()
            && let Some(cnt) = c.get_mut(&self.key_name)
        {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                c.remove(&self.key_name);
            }
        }
    }
}
