#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;

use srsync_cli::cli::parse_cli_from;
use srsync_cli::config::{
    ClientConfigFile, expand_tilde, parse_congestion, parse_duration, parse_size,
};
use srsync_cli::daemon::{
    authorize, check_policy, effective_max_delete, load_and_validate_daemon_config, visible_modules,
};
use srsync_cli::exit::*;
use srsync_cli::operand::{
    LsTarget, Operand, SyncPlan, build_sync_plan, parse_ls_target, parse_operand,
};
use srsync_cli::report::*;
use srsync_engine::EngineError;
use srsync_net::{
    Congestion, Identity, KeyAlgorithm, MinIdentity, NetError, authorize_key_in_file,
};
use srsync_proto::*;

#[test]
fn operand_parser_comprehensive_table() {
    // Local paths
    assert_eq!(
        parse_operand(OsStr::new("photos/")).unwrap(),
        Operand::Local {
            path: PathBuf::from("photos/"),
            trailing_slash: true
        }
    );
    assert_eq!(
        parse_operand(OsStr::new("./a:b/file")).unwrap(),
        Operand::Local {
            path: PathBuf::from("./a:b/file"),
            trailing_slash: false
        }
    );
    assert_eq!(
        parse_operand(OsStr::new("/abs/a:b")).unwrap(),
        Operand::Local {
            path: PathBuf::from("/abs/a:b"),
            trailing_slash: false
        }
    );
    assert_eq!(
        parse_operand(OsStr::new("../local/dir/")).unwrap(),
        Operand::Local {
            path: PathBuf::from("../local/dir/"),
            trailing_slash: true
        }
    );

    // Remote colon form & normalisation
    assert_eq!(
        parse_operand(OsStr::new("nas:backup")).unwrap(),
        Operand::Remote {
            host: "nas".into(),
            port: None,
            module: "backup".into(),
            path: b"".to_vec(),
            trailing_slash: true,
        }
    );
    assert_eq!(
        parse_operand(OsStr::new("nas:backup/")).unwrap(),
        Operand::Remote {
            host: "nas".into(),
            port: None,
            module: "backup".into(),
            path: b"".to_vec(),
            trailing_slash: true,
        }
    );
    assert_eq!(
        parse_operand(OsStr::new("nas:backup/.")).unwrap(),
        Operand::Remote {
            host: "nas".into(),
            port: None,
            module: "backup".into(),
            path: b"".to_vec(),
            trailing_slash: true,
        }
    );
    assert_eq!(
        parse_operand(OsStr::new("nas:backup//a/./b/")).unwrap(),
        Operand::Remote {
            host: "nas".into(),
            port: None,
            module: "backup".into(),
            path: b"a/b".to_vec(),
            trailing_slash: true,
        }
    );
    assert_eq!(
        parse_operand(OsStr::new("nas:backup/a/b")).unwrap(),
        Operand::Remote {
            host: "nas".into(),
            port: None,
            module: "backup".into(),
            path: b"a/b".to_vec(),
            trailing_slash: false,
        }
    );

    // IPv6 bracketed & srsync:// URLs
    assert_eq!(
        parse_operand(OsStr::new("[2001:db8::1]:backup/x")).unwrap(),
        Operand::Remote {
            host: "2001:db8::1".into(),
            port: None,
            module: "backup".into(),
            path: b"x".to_vec(),
            trailing_slash: false,
        }
    );
    assert_eq!(
        parse_operand(OsStr::new("srsync://nas:9000/backup/photos/")).unwrap(),
        Operand::Remote {
            host: "nas".into(),
            port: Some(9000),
            module: "backup".into(),
            path: b"photos".to_vec(),
            trailing_slash: true,
        }
    );
    assert_eq!(
        parse_operand(OsStr::new("srsync://[::1]:8730/mod")).unwrap(),
        Operand::Remote {
            host: "::1".into(),
            port: Some(8730),
            module: "mod".into(),
            path: b"".to_vec(),
            trailing_slash: true,
        }
    );

    // Exact normative error messages
    assert_eq!(
        parse_operand(OsStr::new("nas:/etc/passwd")).unwrap_err().0,
        "remote paths start with a module name, not \"/\""
    );
    assert_eq!(
        parse_operand(OsStr::new("nas:backup/../etc"))
            .unwrap_err()
            .0,
        "\"..\" is not allowed in a remote path"
    );
    assert_eq!(
        parse_operand(OsStr::new("nas:backup/a/../b"))
            .unwrap_err()
            .0,
        "\"..\" is not allowed in a remote path"
    );
    assert!(parse_operand(OsStr::new("nas:")).is_err());
    assert!(parse_operand(OsStr::new("")).is_err());
    assert!(parse_operand(OsStr::new(":mod")).is_err());
    assert!(parse_operand(OsStr::new("nas:.hidden")).is_err());
    assert!(parse_operand(OsStr::new("nas:-bad")).is_err());
    assert!(parse_operand(OsStr::new("[::1")).is_err());
    assert!(parse_operand(OsStr::new("[::1]no_colon")).is_err());
    assert!(parse_operand(OsStr::new("srsync:///mod")).is_err());
    assert!(parse_operand(OsStr::new("srsync://nas:notaport/mod")).is_err());

    // ls targets
    assert_eq!(
        parse_ls_target(OsStr::new("nas:")).unwrap(),
        LsTarget {
            host: "nas".into(),
            port: None,
            module: None,
            path: vec![],
            trailing_slash: false,
        }
    );
    assert_eq!(
        parse_ls_target(OsStr::new("srsync://nas:9000/backup/sub")).unwrap(),
        LsTarget {
            host: "nas".into(),
            port: Some(9000),
            module: Some("backup".into()),
            path: b"sub".to_vec(),
            trailing_slash: false,
        }
    );
    assert!(parse_ls_target(OsStr::new("local/dir")).is_err());

    // Sync plans
    let os = |s: &str| OsString::from(s);
    assert!(matches!(
        build_sync_plan(&[os("a/"), os("b/")]).unwrap(),
        SyncPlan::Local { .. }
    ));
    assert!(matches!(
        build_sync_plan(&[os("a/"), os("nas:backup/")]).unwrap(),
        SyncPlan::Push { .. }
    ));
    assert!(matches!(
        build_sync_plan(&[os("nas:backup/a"), os("nas:backup/b"), os("dst/")]).unwrap(),
        SyncPlan::Pull { .. }
    ));
    assert!(build_sync_plan(&[os("only_one")]).is_err());
    assert!(build_sync_plan(&[os("a:m/x"), os("b:m/y")]).is_err());
    assert!(build_sync_plan(&[os("nas:m/x"), os("local"), os("dst/")]).is_err());
    assert!(build_sync_plan(&[os("nas:m1/x"), os("nas:m2/y"), os("dst/")]).is_err());
    assert!(build_sync_plan(&[os("h1:m/x"), os("h2:m/y"), os("dst/")]).is_err());
}

#[test]
fn cli_filter_order_and_config_parsers() {
    let tmp = tempfile::tempdir().unwrap();
    let excl = tmp.path().join("excl.txt");
    fs::write(&excl, "# comment\n*.tmp\n").unwrap();

    let (cli, filters) = parse_cli_from([
        "srsync",
        "--include",
        "keep.o",
        "--exclude",
        "*.o",
        "--exclude-from",
        excl.to_str().unwrap(),
        "--include",
        "*.rs",
        "src/",
        "dst/",
    ])
    .unwrap();
    assert!(cli.command.is_none());
    assert_eq!(filters.len(), 4);
    assert_eq!(filters[0].action, FilterAction::Include);
    assert_eq!(filters[0].pattern, b"keep.o");
    assert_eq!(filters[1].action, FilterAction::Exclude);
    assert_eq!(filters[1].pattern, b"*.o");
    assert_eq!(filters[2].action, FilterAction::Exclude);
    assert_eq!(filters[2].pattern, b"*.tmp");
    assert_eq!(filters[3].action, FilterAction::Include);
    assert_eq!(filters[3].pattern, b"*.rs");

    // Size, duration, congestion, client config TOML
    assert_eq!(parse_size("512").unwrap(), 512);
    assert_eq!(parse_size("10K").unwrap(), 10 * 1024);
    assert_eq!(parse_size("5MiB").unwrap(), 5 * 1024 * 1024);
    assert_eq!(parse_size("2G").unwrap(), 2 * 1024 * 1024 * 1024);
    assert!(parse_size("").is_err());
    assert!(parse_size("10Z").is_err());

    assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
    assert_eq!(parse_duration("30s").unwrap(), Duration::from_secs(30));
    assert_eq!(parse_duration("2m").unwrap(), Duration::from_secs(120));
    assert_eq!(parse_duration("1h").unwrap(), Duration::from_secs(3600));
    assert!(parse_duration("5d").is_err());

    assert!(toml::from_str::<ClientConfigFile>("[defaults]\nunknown_option = true\n").is_err());

    assert_eq!(parse_congestion("cubic").unwrap(), Congestion::Cubic);
    assert_eq!(parse_congestion("BBR").unwrap(), Congestion::Bbr);
    assert!(parse_congestion("reno").is_err());

    let cfg_path = tmp.path().join("config.toml");
    fs::write(
        &cfg_path,
        r#"
[defaults]
port = 9999
jobs = 12
compress = true

[host."NAS.local"]
port = 8731
congestion = "bbr"
"#,
    )
    .unwrap();
    let cfg = ClientConfigFile::load(&cfg_path, true).unwrap();
    assert_eq!(cfg.defaults.port, Some(9999));
    assert_eq!(cfg.host_overrides("nas.local").unwrap().port, Some(8731));
    assert!(ClientConfigFile::load(&tmp.path().join("missing.toml"), false).is_ok());
    assert!(ClientConfigFile::load(&tmp.path().join("missing.toml"), true).is_err());
    assert!(expand_tilde(Path::new("~/foo")).ends_with("foo"));
}

#[test]
fn exit_codes_and_reporters() {
    assert_eq!(map_abort_code(AbortCode::Protocol), EXIT_PROTOCOL);
    assert_eq!(map_abort_code(AbortCode::PermissionDenied), EXIT_AUTH);
    assert_eq!(map_abort_code(AbortCode::NotFound), EXIT_PATH);
    assert_eq!(map_abort_code(AbortCode::Io), EXIT_IO);
    assert_eq!(map_abort_code(AbortCode::Cancelled), EXIT_INTERRUPTED);

    let e_unauth = map_net_error(
        NetError::Unauthorized,
        Some("srsync-ml-dsa-65 SHA256:x alice"),
    );
    assert_eq!(e_unauth.code, EXIT_AUTH);
    assert!(e_unauth.message.contains("authorized_keys"));

    let e_mis = map_net_error(
        NetError::HostKeyMismatch {
            host: "nas:8730".into(),
            expected: "SHA256:aaa".into(),
            received: "SHA256:bbb".into(),
        },
        None,
    );
    assert_eq!(e_mis.code, EXIT_AUTH);
    assert!(e_mis.message.contains("srsync key forget"));

    assert_eq!(
        map_net_error(NetError::ConnectTimeout("h".into()), None).code,
        EXIT_TIMEOUT
    );
    assert_eq!(
        map_engine_error(EngineError::Timeout, None).code,
        EXIT_TIMEOUT
    );
    assert_eq!(
        map_engine_error(EngineError::Canceled, None).code,
        EXIT_INTERRUPTED
    );
    assert_eq!(
        map_engine_error(EngineError::PathError("x".into()), None).code,
        EXIT_PATH
    );

    let mut s = SideStats::default();
    let r = SideStats::default();
    assert_eq!(exit_code_for_stats(&s, &r, false, 0), EXIT_OK);
    assert_eq!(exit_code_for_stats(&s, &r, true, 0), EXIT_MAX_DELETE);
    assert_eq!(exit_code_for_stats(&s, &r, false, 1), EXIT_VANISHED);
    s.errors = 1;
    assert_eq!(exit_code_for_stats(&s, &r, false, 0), EXIT_PARTIAL);

    // Formatters
    assert_eq!(fmt_bytes(500), "500 B");
    assert_eq!(fmt_bytes(2048), "2.0 KiB");
    assert_eq!(fmt_bytes(5 << 20), "5.00 MiB");
    assert_eq!(fmt_bytes(3 << 30), "3.00 GiB");
    assert_eq!(fmt_rate(0.0), "0 B/s");
    assert_eq!(fmt_duration_us(450), "450 µs");
    assert_eq!(fmt_duration_us(12_300), "12.3 ms");
    assert_eq!(fmt_duration_secs(77.0), "1m 17s");
    assert_eq!(fmt_duration_secs(3665.0), "1h 01m 05s");
    assert_eq!(fmt_count(1_234_567), "1,234,567");

    // ProgressMode & ProgressReporter
    assert_eq!(ProgressMode::parse("bar").unwrap(), ProgressMode::Bar);
    assert_eq!(ProgressMode::parse("plain").unwrap(), ProgressMode::Plain);
    assert_eq!(ProgressMode::parse("json").unwrap(), ProgressMode::Json);
    assert_eq!(ProgressMode::parse("off").unwrap(), ProgressMode::Off);
    assert!(ProgressMode::parse("nope").is_err());
    assert_eq!(
        ProgressMode::Auto.resolve(false, true, false),
        ProgressMode::Bar
    );
    assert_eq!(
        ProgressMode::Auto.resolve(false, false, false),
        ProgressMode::Off
    );
    assert_eq!(
        ProgressMode::Bar.resolve(true, true, false),
        ProgressMode::Off
    );

    let mut snap = ProgressSnapshot {
        scan_done: false,
        scanned_bytes: 1000,
        transferred_bytes: 500,
        transferred_files: 1,
        active: vec![ActiveTransfer {
            path: b"file.bin".to_vec(),
            size: 1000,
            done: 500,
            mode: TransferMode::Delta,
            files: 1,
        }],
        ..Default::default()
    };
    for m in [
        ProgressMode::Off,
        ProgressMode::Bar,
        ProgressMode::Plain,
        ProgressMode::Json,
    ] {
        let mut pr = ProgressReporter::new(m);
        pr.set_paused(true);
        pr.tick_snapshot(&snap);
        pr.set_paused(false);
        pr.tick_snapshot(&snap);
        snap.scan_done = true;
        pr.tick_snapshot(&snap);
        pr.suspend(|| {});
        let _ = pr.tick_interval();
        pr.finish();
    }

    // VerboseReporter
    let vr_i = VerboseReporter::new(VerboseConfig {
        verbosity: 0,
        itemize: true,
        quiet: false,
        is_push: true,
    });
    let item = Event::Item(Box::new(Item {
        path: b"a/b.txt".to_vec(),
        kind: EntryKind::File,
        change: ItemChange {
            sent: true,
            new_entry: true,
            ..Default::default()
        },
        link_target: None,
        mode: Some(TransferMode::Delta),
        logical: 4096,
        matched: 3000,
        literal: 1096,
        elapsed_us: 1500,
        dry_run: false,
    }));
    let (_, line) = vr_i.format_event(&item).unwrap();
    assert_eq!(line, "<f+++++++++ a/b.txt");

    let vr_vv = VerboseReporter::new(VerboseConfig {
        verbosity: 3,
        itemize: false,
        quiet: false,
        is_push: false,
    });
    assert!(vr_vv.format_event(&item).unwrap().1.contains("matched="));
    assert_eq!(
        vr_vv
            .format_event(&Event::Phase(Phase::Finalising))
            .unwrap()
            .1,
        "phase: Finalizing"
    );
    assert!(
        vr_vv
            .format_event(&Event::Decision(Box::new(Decision {
                path: b"same.txt".to_vec(),
                kind: EntryKind::File,
                size: 10,
                action: Action::UpToDate,
                reason: Reason::Same,
                detail: None,
            })))
            .unwrap()
            .1
            .contains("up-to-date")
    );
    assert!(
        vr_vv
            .format_event(&Event::Deleted {
                path: b"old".to_vec(),
                kind: EntryKind::File
            })
            .unwrap()
            .1
            .contains("deleting old")
    );
    assert!(
        vr_vv
            .format_event(&Event::Warning {
                path: Some(b"w".to_vec()),
                code: WarnCode::General,
                message: "careful".into(),
            })
            .unwrap()
            .1
            .contains("warning: w: careful")
    );
    assert!(
        vr_vv
            .format_event(&Event::Error {
                path: None,
                code: ErrorCode::General,
                message: "boom".into(),
            })
            .unwrap()
            .1
            .contains("error: boom")
    );

    // Stats report text + json
    assert_eq!(StatsFormat::parse("text").unwrap(), StatsFormat::Text);
    assert_eq!(StatsFormat::parse("json").unwrap(), StatsFormat::Json);
    assert!(StatsFormat::parse("xml").is_err());

    let mut sender = SideStats::default();
    sender.scan.files = 10;
    sender.scan.bytes = 50 << 20;
    sender.phases.transfer_us = 2_000_000;
    let mut receiver = SideStats::default();
    receiver.transfer.files = 5;
    receiver.transfer.logical_bytes = 25 << 20;
    receiver.transfer.matched_bytes = 20 << 20;
    receiver.transfer.literal_bytes = 5 << 20;
    receiver.phases.transfer_us = 2_000_000;
    let net = NetStats {
        handshake_us: 12_000,
        rtt_us: 8_000,
        min_rtt_us: 7_500,
        cwnd: 131_072,
        mtu: 1452,
        udp_tx_bytes: 5 << 20,
        udp_rx_bytes: 256 << 10,
        sent_packets: 4000,
        lost_packets: 4,
        congestion: "cubic".into(),
        ..Default::default()
    };
    let summary = format_two_line_summary(&sender, &receiver, Some(&net), 2_000_000, false);
    assert!(summary.contains("speedup"));
    let text = format_stats_text(&sender, &receiver, Some(&net), 2_000_000, 8, false, 0, 0);
    assert!(text.contains("Network (QUIC)"));
    assert!(text.contains("Estimated time saved"));
    assert!(text.contains("Bottleneck:"));
    assert!(text.contains("finalize"));
    let json = format_stats_json(&sender, &receiver, Some(&net), 2_000_000, 8, 0, 0).unwrap();
    let val: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(val["schema"], 1);

    // FlightRecorder & log filter
    let fr = FlightRecorder::new();
    assert!(fr.is_empty());
    fr.push("INFO test: hello".into());
    assert_eq!(fr.len(), 1);
    let dumped = fr.flush_to_temp_file().unwrap().unwrap();
    assert!(fs::read_to_string(&dumped).unwrap().contains("hello"));
    assert_eq!(
        fs::metadata(&dumped).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(dumped.file_name().unwrap().to_string_lossy().len() > 30);
    let _ = fs::remove_file(dumped);
    let _ = build_log_filter(Some("all,quic,scan"), 0);
    let _ = build_log_filter(None, 3);
}

#[test]
fn daemon_config_validation_and_policy_checks() {
    let tmp = tempfile::tempdir().unwrap();
    let host_key = tmp.path().join("host.key");
    let auth_keys = tmp.path().join("authorized_keys");
    let mod_rw = tmp.path().join("mod_rw");
    let mod_ro = tmp.path().join("mod_ro");
    let signature_cache = tmp.path().join("signature-cache");
    fs::create_dir_all(mod_rw.join("real")).unwrap();
    fs::create_dir_all(&mod_ro).unwrap();
    fs::write(mod_rw.join("real/file.txt"), b"ok").unwrap();
    symlink("real", mod_rw.join("current")).unwrap();

    let srv_id = Identity::generate(KeyAlgorithm::MlDsa65).unwrap();
    srv_id.save_keypair(&host_key, "srv", false).unwrap();
    let alice = Identity::generate(KeyAlgorithm::MlDsa65).unwrap();
    authorize_key_in_file(&auth_keys, &alice.public_line("alice")).unwrap();
    fs::set_permissions(&auth_keys, fs::Permissions::from_mode(0o644)).unwrap();

    let cfg_path = tmp.path().join("srsyncd.toml");
    fs::write(
        &cfg_path,
        format!(
            r#"
[server]
listen = "127.0.0.1:0"
host_key = "{}"
authorized_keys = "{}"
min_identity = "any"
congestion = "cubic"
stream_window = "32M"

[limits]
max_sessions = 10
max_sessions_per_key = 4
max_streams_per_session = 8
idle_timeout = "30s"

[[module]]
name = "backup"
path = "{}"
comment = "Writable"
read_only = false
allow_delete = false
max_delete = 7
allow_suid = true
xattr_namespaces = ["user", "trusted"]
owner = "daemon"
symlinks = "safe"
append_only = false
max_file_size = "1G"
max_partial_age = "24h"
signature_cache = "{}"
allow = ["alice", "ghost"]

[[module]]
name = "media"
path = "{}"
comment = "Read-only"
read_only = true
allow_delete = true
allow = ["alice"]
"#,
            host_key.display(),
            auth_keys.display(),
            mod_rw.display(),
            signature_cache.display(),
            mod_ro.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

    let (cfg, _id, _ak) = load_and_validate_daemon_config(&cfg_path, None, None).unwrap();
    assert_eq!(cfg.modules.len(), 2);
    // "ghost" is not in authorized_keys -> warning
    assert_eq!(cfg.warnings.len(), 1);
    assert_eq!(cfg.min_identity, MinIdentity::Any);
    assert_eq!(cfg.stream_window, 32 << 20);
    assert!(!cfg.modules[0].allow_delete);
    assert_eq!(
        cfg.modules[0].receive_policy.force_uid,
        Some(rustix::process::geteuid().as_raw())
    );
    assert_eq!(cfg.modules[0].max_delete, Some(7));
    assert_eq!(
        cfg.modules[0].signature_cache.as_ref(),
        Some(&signature_cache)
    );
    assert_eq!(cfg.modules[0].receive_policy.max_file_size, Some(1 << 30));
    assert_eq!(
        cfg.modules[0].receive_policy.max_partial_age,
        Some(Duration::from_secs(86_400))
    );
    assert!(cfg.modules[0].receive_policy.allow_suid);
    assert_eq!(
        cfg.modules[0].receive_policy.xattr_namespaces,
        Some(vec!["user".into(), "trusted".into()])
    );

    // visible_modules omits paths and filters by key_name
    assert_eq!(visible_modules(&cfg, "alice").len(), 2);
    assert!(visible_modules(&cfg, "bob").is_empty());

    let mk_hello = |dir: Direction, module: &str, path: &[u8], ts: bool, del: bool| Hello {
        protocol: PROTOCOL_VERSION,
        min_protocol: MIN_PROTOCOL,
        software: "test".into(),
        caps: caps::ALL_V1,
        direction: dir,
        module: module.into(),
        paths: vec![RemotePath {
            path: path.to_vec(),
            trailing_slash: ts,
        }],
        options: SessionOptions {
            delete: del,
            ..Default::default()
        },
        event_level: EventLevel::Errors,
    };

    // Unknown module and unauthorized key return IDENTICAL error!
    let e_unknown = check_policy(
        &cfg,
        "alice",
        &mk_hello(Direction::Pull, "nope", b"", true, false),
    )
    .unwrap_err();
    let e_unauth = check_policy(
        &cfg,
        "bob",
        &mk_hello(Direction::Pull, "backup", b"", true, false),
    )
    .unwrap_err();
    assert_eq!(e_unknown, e_unauth);
    assert_eq!(e_unknown.message, "module not available");

    // Push to read-only module refused
    let e_ro = check_policy(
        &cfg,
        "alice",
        &mk_hello(Direction::Push, "media", b"", true, false),
    )
    .unwrap_err();
    assert_eq!(e_ro.message, "module is read-only");

    // Push with --delete on allow_delete=false refused; Pull with --delete is allowed (§13.3)
    let e_del = check_policy(
        &cfg,
        "alice",
        &mk_hello(Direction::Push, "backup", b"", true, true),
    )
    .unwrap_err();
    assert_eq!(e_del.message, "--delete is not allowed on this module");
    assert!(
        check_policy(
            &cfg,
            "alice",
            &mk_hello(Direction::Pull, "backup", b"", true, true)
        )
        .is_ok()
    );

    let mut append_only_cfg = cfg.clone();
    append_only_cfg.modules[0].allow_delete = true;
    append_only_cfg.modules[0].receive_policy.append_only = true;
    assert_eq!(
        check_policy(
            &append_only_cfg,
            "alice",
            &mk_hello(Direction::Push, "backup", b"", true, true),
        )
        .unwrap_err()
        .message,
        "--delete is not allowed on an append-only module"
    );

    let mut delete_cap_cfg = cfg.clone();
    delete_cap_cfg.modules[0].max_delete = Some(5);
    let mut capped_hello = mk_hello(Direction::Push, "backup", b"", true, false);
    capped_hello.options.max_delete = Some(10);
    assert_eq!(
        authorize(&delete_cap_cfg, "alice", &capped_hello)
            .unwrap()
            .max_delete,
        Some(5)
    );
    assert_eq!(effective_max_delete(Some(2), Some(5)), Some(2));
    assert_eq!(effective_max_delete(None, Some(5)), Some(5));

    // Symlink in remote path refused on pull & push
    let e_sym = authorize(
        &cfg,
        "alice",
        &mk_hello(Direction::Pull, "backup", b"current/file.txt", false, false),
    )
    .err()
    .unwrap();
    assert!(e_sym.message.contains("symbolic links are not followed"));
    let e_sym_ts = authorize(
        &cfg,
        "alice",
        &mk_hello(Direction::Pull, "backup", b"current", true, false),
    )
    .err()
    .unwrap();
    assert!(e_sym_ts.message.contains("symbolic links are not followed"));
    // Without trailing slash, pulling the link itself is allowed
    assert!(
        authorize(
            &cfg,
            "alice",
            &mk_hello(Direction::Pull, "backup", b"current", false, false)
        )
        .is_ok()
    );

    // Invalid wire path ".." rejected by daemon
    let e_dotdot = check_policy(
        &cfg,
        "alice",
        &mk_hello(Direction::Pull, "backup", b"a/../b", false, false),
    )
    .unwrap_err();
    assert_eq!(e_dotdot.code, AbortCode::Protocol);

    // Bad daemon configs rejected (covering all §13.2 validation rules)
    let bad_cases = [
        ("invalid toml {{{", "invalid toml"),
        (
            &format!(
                "[server]\nlisten=\"not_an_addr\"\nhost_key=\"{}\"\nauthorized_keys=\"{}\"\n",
                host_key.display(),
                auth_keys.display()
            ),
            "bad listen",
        ),
        (
            &format!(
                "[server]\nhost_key=\"{}\"\nauthorized_keys=\"{}\"\nmin_identity=\"rsa\"\n",
                host_key.display(),
                auth_keys.display()
            ),
            "bad min_identity",
        ),
        (
            &format!(
                "[server]\nhost_key=\"{}\"\nauthorized_keys=\"{}\"\n[limits]\nmax_streams_per_session=0\n",
                host_key.display(),
                auth_keys.display()
            ),
            "zero streams",
        ),
        (
            &format!(
                "[server]\nhost_key=\"{}\"\nauthorized_keys=\"{}\"\nstream_window=\"4M\"\n",
                host_key.display(),
                auth_keys.display()
            ),
            "stream window below minimum",
        ),
        (
            &format!(
                "[server]\nhost_key=\"{}\"\nauthorized_keys=\"{}\"\n[limits]\nidle_timeout=\"1s\"\n",
                host_key.display(),
                auth_keys.display()
            ),
            "low idle timeout",
        ),
        (
            &format!(
                "[server]\nhost_key=\"{}\"\nauthorized_keys=\"{}\"\n[[module]]\nname=\".bad\"\npath=\"{}\"\nallow=[\"alice\"]\n",
                host_key.display(),
                auth_keys.display(),
                mod_rw.display()
            ),
            "bad module name",
        ),
        (
            &format!(
                "[server]\nhost_key=\"{}\"\nauthorized_keys=\"{}\"\n[[module]]\nname=\"dup\"\npath=\"{}\"\nallow=[\"alice\"]\n[[module]]\nname=\"dup\"\npath=\"{}\"\nallow=[\"alice\"]\n",
                host_key.display(),
                auth_keys.display(),
                mod_rw.display(),
                mod_ro.display()
            ),
            "dup module name",
        ),
        (
            &format!(
                "[server]\nhost_key=\"{}\"\nauthorized_keys=\"{}\"\n[[module]]\nname=\"rel\"\npath=\"relative/path\"\nallow=[\"alice\"]\n",
                host_key.display(),
                auth_keys.display()
            ),
            "relative module path",
        ),
        (
            &format!(
                "[server]\nhost_key=\"{}\"\nauthorized_keys=\"{}\"\n[[module]]\nname=\"emptyallow\"\npath=\"{}\"\nallow=[]\n",
                host_key.display(),
                auth_keys.display(),
                mod_rw.display()
            ),
            "empty allow list",
        ),
        (
            &format!(
                "[server]\nhost_key=\"{}\"\nauthorized_keys=\"{}\"\n[[module]]\nname=\"notdir\"\npath=\"{}\"\nallow=[\"alice\"]\n",
                host_key.display(),
                auth_keys.display(),
                host_key.display()
            ),
            "path is file not dir",
        ),
        (
            &format!(
                "[server]\nhost_key=\"{}\"\nauthorized_keys=\"{}\"\n[limits]\nmax_bw_total=\"10M\"\n",
                host_key.display(),
                auth_keys.display()
            ),
            "unimplemented total bandwidth limit",
        ),
        (
            &format!(
                "[server]\nhost_key=\"{}\"\nauthorized_keys=\"{}\"\nunknown_option=true\n",
                host_key.display(),
                auth_keys.display()
            ),
            "unknown daemon config field",
        ),
    ];
    let bad_cfg = tmp.path().join("bad.toml");
    for (toml_str, label) in bad_cases {
        fs::write(&bad_cfg, toml_str).unwrap();
        fs::set_permissions(&bad_cfg, fs::Permissions::from_mode(0o600)).unwrap();
        let err = load_and_validate_daemon_config(&bad_cfg, None, None).unwrap_err();
        assert_eq!(err.code, EXIT_DAEMON_CONFIG, "case {label}: {err}");
    }

    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o664)).unwrap();
    assert!(load_and_validate_daemon_config(&cfg_path, None, None).is_err());
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

    let wildcard_cfg_path = tmp.path().join("wildcard.toml");
    fs::write(
        &wildcard_cfg_path,
        format!(
            "[server]\nhost_key=\"{}\"\nauthorized_keys=\"{}\"\n[[module]]\nname=\"wild\"\npath=\"{}\"\nallow=[\"*\"]\n",
            host_key.display(),
            auth_keys.display(),
            mod_rw.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&wildcard_cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
    let (wildcard_cfg, _, _) =
        load_and_validate_daemon_config(&wildcard_cfg_path, None, None).unwrap();
    assert!(wildcard_cfg.warnings.iter().any(|warning| {
        warning.contains("wildcard access includes keys") && warning.contains("alice")
    }));
    assert_eq!(wildcard_cfg.min_identity, MinIdentity::MlDsa65);
    assert!(!wildcard_cfg.modules[0].allow_delete);

    // Push path validation edge cases (with and without mkpath, symlink blocking, missing parent)
    let mut push_mk = mk_hello(Direction::Push, "backup", b"newdir/sub", true, false);
    assert!(authorize(&cfg, "alice", &push_mk).is_err());
    push_mk.options.mkpath = true;
    assert!(authorize(&cfg, "alice", &push_mk).is_ok());

    let mut push_sym_mk = mk_hello(Direction::Push, "backup", b"current/newsub", true, false);
    push_sym_mk.options.mkpath = true;
    assert!(
        authorize(&cfg, "alice", &push_sym_mk)
            .err()
            .unwrap()
            .message
            .contains("symbolic links are not followed")
    );

    let push_sym_ts = mk_hello(Direction::Push, "backup", b"current", true, false);
    assert!(
        authorize(&cfg, "alice", &push_sym_ts)
            .err()
            .unwrap()
            .message
            .contains("symbolic links are not followed")
    );

    let push_file_ts = mk_hello(Direction::Push, "backup", b"real/file.txt", true, false);
    assert!(
        authorize(&cfg, "alice", &push_file_ts)
            .err()
            .unwrap()
            .message
            .contains("not a directory")
    );

    let pull_missing = mk_hello(Direction::Pull, "backup", b"does_not_exist", false, false);
    assert_eq!(
        authorize(&cfg, "alice", &pull_missing).err().unwrap().code,
        AbortCode::NotFound
    );

    // BarWriter write & drop both with and without MultiProgress
    use std::io::Write;
    use tracing_subscriber::fmt::MakeWriter;
    let bw = BarWriter::new(None);
    let mut g = bw.make_writer();
    let _ = g.write_all(b"");
    let _ = g.flush();
    drop(g);
}

#[test]
fn counters_merge_remote_progress_push_and_pull() {
    use srsync_engine::Counters;
    use std::sync::atomic::Ordering;

    // Push: local is sender (scan counters), remote is receiver (transfer/up-to-date/active).
    let push_c = Counters::new();
    push_c.scanned_entries.store(10, Ordering::Relaxed);
    push_c.scanned_bytes.store(500_000, Ordering::Relaxed);
    push_c.scan_done.store(true, Ordering::Relaxed);

    let remote_recv_snap = ProgressSnapshot {
        scan_done: false,
        scanned_entries: 99,
        scanned_bytes: 999_999,
        examined_entries: 10,
        up_to_date_files: 3,
        up_to_date_bytes: 100_000,
        transferred_files: 4,
        transferred_bytes: 250_000,
        matched_bytes: 50_000,
        literal_bytes: 200_000,
        deleted: 2,
        warnings: 1,
        errors: 0,
        active: vec![ActiveTransfer {
            path: b"big.dat".to_vec(),
            size: 150_000,
            done: 75_000,
            mode: TransferMode::Whole,
            files: 1,
        }],
    };
    push_c.merge_remote_progress(remote_recv_snap, true);
    let s = push_c.snapshot();
    // Local scan counters must be preserved (not overwritten by remote receiver).
    assert_eq!(s.scanned_entries, 10);
    assert_eq!(s.scanned_bytes, 500_000);
    assert!(s.scan_done);
    // Remote receiver counters & active transfers must be merged.
    assert_eq!(s.examined_entries, 10);
    assert_eq!(s.up_to_date_files, 3);
    assert_eq!(s.up_to_date_bytes, 100_000);
    assert_eq!(s.transferred_files, 4);
    assert_eq!(s.transferred_bytes, 250_000);
    assert_eq!(s.matched_bytes, 50_000);
    assert_eq!(s.literal_bytes, 200_000);
    assert_eq!(s.deleted, 2);
    assert_eq!(s.warnings, 1);
    assert_eq!(s.active.len(), 1);
    assert_eq!(s.active[0].path, b"big.dat");
    assert_eq!(s.active[0].done, 75_000);

    // Subsequent snapshot with empty active clears remote active transfers.
    push_c.merge_remote_progress(
        ProgressSnapshot {
            transferred_files: 7,
            transferred_bytes: 400_000,
            active: vec![],
            ..Default::default()
        },
        true,
    );
    let s2 = push_c.snapshot();
    assert_eq!(s2.transferred_files, 7);
    assert_eq!(s2.transferred_bytes, 400_000);
    assert!(s2.active.is_empty());

    // Pull: local is receiver (transfer/active), remote is sender (scan counters).
    let pull_c = Counters::new();
    pull_c.transferred_bytes.store(80_000, Ordering::Relaxed);
    let _local_guard = pull_c.start_active(b"pull.bin".to_vec(), 200_000, TransferMode::Delta, 1);
    pull_c.merge_remote_progress(
        ProgressSnapshot {
            scanned_entries: 42,
            scanned_bytes: 1_000_000,
            transferred_bytes: 0,
            active: vec![],
            ..Default::default()
        },
        false,
    );
    let sp = pull_c.snapshot();
    assert_eq!(sp.scanned_entries, 42);
    assert_eq!(sp.scanned_bytes, 1_000_000);
    assert_eq!(sp.transferred_bytes, 80_000);
    assert_eq!(sp.active.len(), 1);
    assert_eq!(sp.active[0].path, b"pull.bin");

    // tick_final emits without panicking across modes.
    for mode in [
        ProgressMode::Bar,
        ProgressMode::Plain,
        ProgressMode::Json,
        ProgressMode::Off,
    ] {
        let mut r = ProgressReporter::new(mode);
        r.tick_final(&push_c);
        r.finish();
    }
}

#[test]
fn daemon_wildcard_allow_matches_and_reports_authorized_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let host_key = tmp.path().join("host.key");
    let ak_path = tmp.path().join("authorized_keys");
    let mod_dir = tmp.path().join("shared");
    std::fs::create_dir(&mod_dir).unwrap();

    let host_id = srsync_net::Identity::generate(srsync_net::KeyAlgorithm::MlDsa65).unwrap();
    host_id.save_keypair(&host_key, "srv", false).unwrap();
    let cli_id = srsync_net::Identity::generate(srsync_net::KeyAlgorithm::MlDsa65).unwrap();
    srsync_net::authorize_key_in_file(&ak_path, &cli_id.public_line("bob")).unwrap();

    let cfg_path = tmp.path().join("srsyncd.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[server]\nlisten = \"127.0.0.1:0\"\nhost_key = \"{}\"\nauthorized_keys = \"{}\"\n\n[[module]]\nname = \"pub\"\npath = \"{}\"\nallow = [\"*\"]\n",
            host_key.display(),
            ak_path.display(),
            mod_dir.display(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let (cfg, _id, _ak) =
        srsync_cli::daemon::config::load_and_validate_daemon_config(&cfg_path, None, None).unwrap();
    assert!(cfg.warnings.iter().any(|warning| {
        warning.contains("wildcard access includes keys") && warning.contains("bob")
    }));
    let mods = srsync_cli::daemon::authorize::visible_modules(&cfg, "bob");
    assert_eq!(mods.len(), 1);
    assert_eq!(mods[0].name, "pub");

    let hello = Hello {
        protocol: PROTOCOL_VERSION,
        min_protocol: MIN_PROTOCOL,
        software: "test".into(),
        caps: caps::ALL_V1,
        direction: Direction::Pull,
        module: "pub".into(),
        paths: vec![RemotePath {
            path: vec![],
            trailing_slash: true,
        }],
        options: SessionOptions::default(),
        event_level: EventLevel::Progress,
    };
    assert!(srsync_cli::daemon::authorize::check_policy(&cfg, "bob", &hello).is_ok());
}
