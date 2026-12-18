#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::process::{Command as ProcessCommand, Stdio};
use std::sync::Arc;

use assert_cmd::Command;
use srsync_cli::daemon::{create_daemon_state, load_and_validate_daemon_config, run_daemon_loop};
use srsync_cli::exit::*;
use srsync_engine::CancellationToken;
use srsync_net::{
    AddressFamily, HostTrust, Identity, KeyAlgorithm, KnownHosts, TransportTuning,
    authorize_key_in_file, bind, format_host_port, resolve_and_connect, server_config,
};
use srsync_proto::{
    AbortCode, Control, Direction, EventLevel, Hello, MIN_PROTOCOL, SessionOptions, caps,
    read_frame_async, stream_kind, write_frame_async,
};
use tokio::task::JoinHandle;
use tokio::time::Duration;

fn srsync_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_srsync"))
}

fn pseudo_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut s = seed.wrapping_add(0x9e3779b97f4a7c15);
    for c in out.chunks_mut(8) {
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let b = s.to_le_bytes();
        c.copy_from_slice(&b[..c.len()]);
    }
    out
}

#[test]
fn cli_usage_and_key_error_paths() {
    let help = srsync_bin().arg("--help").output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("Usage:"));

    let version = srsync_bin().arg("--version").output().unwrap();
    assert!(version.status.success());
    assert!(String::from_utf8_lossy(&version.stdout).contains("srsync"));

    let unknown = srsync_bin().arg("--not-a-real-option").output().unwrap();
    assert_eq!(unknown.status.code(), Some(EXIT_USAGE));

    let no_operands = srsync_bin().output().unwrap();
    assert_eq!(no_operands.status.code(), Some(EXIT_USAGE));
    assert!(String::from_utf8_lossy(&no_operands.stdout).contains("Usage:"));

    let tmp = tempfile::tempdir().unwrap();
    let key_path = tmp.path().join("identity.key");
    let auth_path = tmp.path().join("authorized_keys");
    let generated = srsync_bin()
        .args([
            "keygen",
            "--output",
            key_path.to_str().unwrap(),
            "--name",
            "test-key",
        ])
        .output()
        .unwrap();
    assert!(generated.status.success());

    let duplicate = srsync_bin()
        .args(["keygen", "--output", key_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!duplicate.status.success());

    let missing_key = srsync_bin()
        .args([
            "key",
            "show",
            "--identity",
            tmp.path().join("missing.key").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!missing_key.status.success());

    let malformed_fingerprint = srsync_bin()
        .args([
            "key",
            "trust",
            "server.local",
            "not-a-fingerprint",
            "--known-hosts",
            tmp.path().join("known_hosts").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(malformed_fingerprint.status.code(), Some(EXIT_USAGE));

    let bad_duration = srsync_bin()
        .args([
            "key",
            "scan",
            "127.0.0.1",
            "--connect-timeout",
            "not-a-duration",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_duration.status.code(), Some(EXIT_USAGE));

    for (family, host) in [("-4", "127.0.0.1"), ("-6", "::1")] {
        let scan = srsync_bin()
            .args([
                "key",
                "scan",
                family,
                host,
                "--port",
                "1",
                "--connect-timeout",
                "50ms",
            ])
            .output()
            .unwrap();
        assert!(!scan.status.success(), "unexpected scan success for {host}");
    }

    let public_line = String::from_utf8_lossy(
        &srsync_bin()
            .args(["key", "show", "--identity", key_path.to_str().unwrap()])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_owned();
    let authorize = srsync_bin()
        .args([
            "key",
            "authorize",
            &public_line,
            "--file",
            auth_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(authorize.status.success());

    let revoked = srsync_bin()
        .args([
            "key",
            "revoke",
            "test-key",
            "--file",
            auth_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(revoked.status.success());
    let missing_revoke = srsync_bin()
        .args([
            "key",
            "revoke",
            "test-key",
            "--file",
            auth_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!missing_revoke.status.success());
}

#[test]
fn cli_local_sync_keygen_completions_and_reports() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::create_dir_all(&dst).unwrap();
    fs::write(src.join("hello.txt"), b"hello srsync").unwrap();
    fs::write(src.join("keep.o"), b"keep").unwrap();
    fs::write(src.join("drop.o"), b"drop").unwrap();
    fs::write(src.join("sub/data.bin"), pseudo_bytes(10_000, 3)).unwrap();
    fs::write(dst.join("extra.txt"), b"stale").unwrap();

    let stats_file = tmp.path().join("stats.json");

    // 1. Local sync with ordered filters, --delete, -i, --stats, --stats-file
    let out = srsync_bin()
        .args([
            "-i",
            "--delete",
            "--include",
            "keep.o",
            "--exclude",
            "*.o",
            "--stats",
            "--stats-file",
            stats_file.to_str().unwrap(),
            "--progress=plain",
            &format!("{}/", src.display()),
            &format!("{}/", dst.display()),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stdout.contains("<f+++++++++ hello.txt"));
    assert!(stdout.contains("*deleting   extra.txt"));
    assert!(stderr.contains("=== srsync statistics ==="));
    assert!(stderr.contains("Bottleneck:"));
    assert!(dst.join("keep.o").exists());
    assert!(!dst.join("drop.o").exists());
    assert!(!dst.join("extra.txt").exists());
    let json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&stats_file).unwrap()).unwrap();
    assert_eq!(json["schema"], 1);

    // 2. --stats --stats-format json emits valid JSON on stdout
    let out_json = srsync_bin()
        .args([
            "--stats",
            "--stats-format",
            "json",
            "--no-progress",
            &format!("{}/", src.display()),
            &format!("{}/", dst.display()),
        ])
        .output()
        .unwrap();
    assert!(out_json.status.success());
    let j: serde_json::Value = serde_json::from_slice(&out_json.stdout).unwrap();
    assert_eq!(j["schema"], 1);

    // 3. Usage errors return exit 1
    let bad = srsync_bin()
        .args(["nas:/etc/passwd", "dst/"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(EXIT_USAGE));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("remote paths start with a module name"));

    let bad2 = srsync_bin()
        .args(["nas:backup/../etc", "dst/"])
        .output()
        .unwrap();
    assert_eq!(bad2.status.code(), Some(EXIT_USAGE));
    assert!(String::from_utf8_lossy(&bad2.stderr).contains("\"..\" is not allowed"));

    // 4. keygen + key show + key trust + key forget + key authorize + completions
    let key_path = tmp.path().join("id.key");
    let kh_path = tmp.path().join("known_hosts");
    let ak_path = tmp.path().join("authorized_keys");

    let kg = srsync_bin()
        .args([
            "keygen",
            "-o",
            key_path.to_str().unwrap(),
            "--name",
            "alice@test",
        ])
        .output()
        .unwrap();
    assert!(kg.status.success());
    assert_eq!(fs::metadata(&key_path).unwrap().mode() & 0o777, 0o600);

    let ks = srsync_bin()
        .args(["key", "show", "--identity", key_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ks.status.success());
    let pub_line = String::from_utf8_lossy(&ks.stdout).trim().to_string();
    assert!(pub_line.starts_with("srsync-ml-dsa-65 SHA256:"));
    assert!(pub_line.ends_with(" alice@test"));

    let ka = srsync_bin()
        .args([
            "key",
            "authorize",
            &pub_line,
            "--file",
            ak_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(ka.status.success());

    let fp = pub_line.split_whitespace().nth(1).unwrap();
    let kt = srsync_bin()
        .args([
            "key",
            "trust",
            "nas.local",
            fp,
            "--known-hosts",
            kh_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(kt.status.success());

    let kf = srsync_bin()
        .args([
            "key",
            "forget",
            "nas.local",
            "--known-hosts",
            kh_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(kf.status.success());

    let comp = srsync_bin().args(["completions", "bash"]).output().unwrap();
    assert!(comp.status.success());
    assert!(String::from_utf8_lossy(&comp.stdout).contains("srsync"));

    // 5. Additional CLI paths: ed25519 keygen --force, key authorize -, --log-file text, --mkpath, --max-delete exit 25, missing source exit 3
    let ed_key = tmp.path().join("ed.key");
    assert!(
        srsync_bin()
            .args([
                "keygen",
                "-o",
                ed_key.to_str().unwrap(),
                "--algo",
                "ed25519",
                "--name",
                "ed@test"
            ])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        srsync_bin()
            .args([
                "keygen",
                "-o",
                ed_key.to_str().unwrap(),
                "--algo",
                "ed25519",
                "--name",
                "ed@test",
                "--force"
            ])
            .output()
            .unwrap()
            .status
            .success()
    );
    let ed_pub = String::from_utf8_lossy(
        &srsync_bin()
            .args([
                "key",
                "show",
                "--identity",
                ed_key.to_str().unwrap(),
                "--name",
                "custom",
            ])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();
    assert!(
        srsync_bin()
            .args(["key", "authorize", "-", "--file", ak_path.to_str().unwrap()])
            .write_stdin(format!("{ed_pub}\n"))
            .output()
            .unwrap()
            .status
            .success()
    );

    let log_txt = tmp.path().join("sync.log");
    let mkpath_dst = tmp.path().join("deep/nested/dst");
    let res_mk = srsync_bin()
        .args([
            "--mkpath",
            "--fsync",
            "--log-file",
            log_txt.to_str().unwrap(),
            "--debug",
            "scan,xfer",
            "-vvv",
            &format!("{}/", src.display()),
            &format!("{}/", mkpath_dst.display()),
        ])
        .output()
        .unwrap();
    assert!(
        res_mk.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&res_mk.stdout),
        String::from_utf8_lossy(&res_mk.stderr)
    );
    assert!(mkpath_dst.join("hello.txt").exists());
    assert!(log_txt.exists());

    // --max-delete=0 returns EXIT_MAX_DELETE (25)
    fs::write(mkpath_dst.join("extra_del.txt"), b"x").unwrap();
    let res_md = srsync_bin()
        .args([
            "--delete",
            "--max-delete",
            "0",
            &format!("{}/", src.display()),
            &format!("{}/", mkpath_dst.display()),
        ])
        .output()
        .unwrap();
    assert_eq!(res_md.status.code(), Some(EXIT_MAX_DELETE));

    // Missing source returns EXIT_PATH (3)
    let res_miss = srsync_bin()
        .args([
            tmp.path().join("no_such_src").to_str().unwrap(),
            dst.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(res_miss.status.code(), Some(EXIT_PATH));
}

#[tokio::test]
async fn end_to_end_quic_daemon_push_pull_ls_and_security() {
    let tmp = tempfile::tempdir().unwrap();
    let srv_key = tmp.path().join("host.key");
    let alice_key = tmp.path().join("alice.key");
    let rogue_key = tmp.path().join("rogue.key");
    let ak_path = tmp.path().join("authorized_keys");
    let kh_path = tmp.path().join("known_hosts");

    let mod_rw = tmp.path().join("mod_rw");
    let mod_ro = tmp.path().join("mod_ro");
    let mod_nodel = tmp.path().join("mod_nodel");
    let mod_capped = tmp.path().join("mod_capped");
    fs::create_dir_all(&mod_rw).unwrap();
    fs::create_dir_all(&mod_ro).unwrap();
    fs::create_dir_all(&mod_nodel).unwrap();
    fs::create_dir_all(&mod_capped).unwrap();
    fs::set_permissions(&mod_rw, fs::Permissions::from_mode(0o750)).unwrap();
    fs::write(mod_ro.join("readme.txt"), b"read only content").unwrap();
    symlink("readme.txt", mod_ro.join("link_to_readme")).unwrap();
    fs::write(mod_capped.join("old-a"), b"a").unwrap();
    fs::write(mod_capped.join("old-b"), b"b").unwrap();

    let srv_id = Identity::generate(KeyAlgorithm::MlDsa65).unwrap();
    srv_id.save_keypair(&srv_key, "server", false).unwrap();
    let alice_id = Identity::generate(KeyAlgorithm::MlDsa65).unwrap();
    alice_id
        .save_keypair(&alice_key, "alice@test", false)
        .unwrap();
    let rogue_id = Identity::generate(KeyAlgorithm::Ed25519).unwrap();
    rogue_id
        .save_keypair(&rogue_key, "rogue@test", false)
        .unwrap();

    authorize_key_in_file(&ak_path, &alice_id.public_line("alice@test")).unwrap();
    fs::set_permissions(&ak_path, fs::Permissions::from_mode(0o644)).unwrap();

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

[[module]]
name = "backup"
path = "{}"
comment = "Writable backup"
read_only = false
allow_delete = true
allow = ["alice@test"]

[[module]]
name = "media"
path = "{}"
comment = "Read only media"
read_only = true
allow_delete = true
allow = ["alice@test"]

[[module]]
name = "append"
path = "{}"
read_only = false
allow_delete = false
allow = ["alice@test"]

[[module]]
name = "capped"
path = "{}"
read_only = false
allow_delete = true
max_delete = 1
allow = ["alice@test"]
"#,
            srv_key.display(),
            ak_path.display(),
            mod_rw.display(),
            mod_ro.display(),
            mod_nodel.display(),
            mod_capped.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Check `srsync serve --check`
    let chk = srsync_bin()
        .args(["serve", "--config", cfg_path.to_str().unwrap(), "--check"])
        .output()
        .unwrap();
    assert!(
        chk.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&chk.stderr)
    );

    // Launch in-process daemon on ephemeral port
    let (vcfg, id, ak) = load_and_validate_daemon_config(&cfg_path, None, None).unwrap();
    let (state, policy) = create_daemon_state(vcfg.clone(), ak);
    let srv_cfg = server_config(&id, policy, &TransportTuning::default()).unwrap();
    let ep = bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Some(srv_cfg),
    )
    .unwrap();
    let port = ep.local_addr().unwrap().port();
    let shutdown = CancellationToken::new();
    let srv_task = tokio::spawn(run_daemon_loop(
        ep,
        state,
        id.fingerprint(),
        cfg_path.clone(),
        None,
        None,
        shutdown.clone(),
    ));

    let port_s = port.to_string();

    // 1. `srsync key scan` discovers server key
    let scan_out = tokio::task::spawn_blocking({
        let p = port_s.clone();
        move || {
            srsync_bin()
                .args(["key", "scan", "127.0.0.1", "--port", &p, "-4"])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert!(
        scan_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&scan_out.stderr)
    );
    let scan_line = String::from_utf8_lossy(&scan_out.stdout);
    assert!(scan_line.contains(&srv_id.fingerprint().to_string()));

    // Pin server in known_hosts
    KnownHosts::trust_in_file(
        &kh_path,
        &format_host_port("127.0.0.1", port),
        srv_id.algorithm,
        srv_id.fingerprint(),
    )
    .unwrap();

    // 2. `srsync ls 127.0.0.1:` lists visible modules without server paths
    let ls_mods = run_cli_async(vec![
        "ls".into(),
        "127.0.0.1:".into(),
        "--port".into(),
        port_s.clone(),
        "-4".into(),
        "--identity".into(),
        alice_key.to_string_lossy().into(),
        "--known-hosts".into(),
        kh_path.to_string_lossy().into(),
    ])
    .await;
    assert!(
        ls_mods.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ls_mods.stderr)
    );
    let ls_txt = String::from_utf8_lossy(&ls_mods.stdout);
    assert!(ls_txt.contains("backup"));
    assert!(ls_txt.contains("media"));
    assert!(!ls_txt.contains(&mod_rw.display().to_string()));

    // 3. `srsync ls 127.0.0.1:media` lists files inside module
    let ls_dir = run_cli_async(vec![
        "ls".into(),
        "127.0.0.1:media".into(),
        "--port".into(),
        port_s.clone(),
        "-4".into(),
        "--identity".into(),
        alice_key.to_string_lossy().into(),
        "--known-hosts".into(),
        kh_path.to_string_lossy().into(),
    ])
    .await;
    assert!(
        ls_dir.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ls_dir.stderr)
    );
    assert!(String::from_utf8_lossy(&ls_dir.stdout).contains("readme.txt"));

    // 4. Push local tree -> 127.0.0.1:backup/ (verify delta, -z, --stats, root protection)
    let local_src = tmp.path().join("local_src");
    fs::create_dir_all(local_src.join("nested")).unwrap();
    fs::set_permissions(&local_src, fs::Permissions::from_mode(0o700)).unwrap();
    let mut big = pseudo_bytes(600_000, 123);
    fs::write(local_src.join("big.bin"), &big).unwrap();
    fs::write(local_src.join("nested/note.txt"), b"hello over quic").unwrap();

    let outside = tmp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    symlink(&outside, mod_rw.join("escape")).unwrap();
    fs::write(mod_rw.join("not-a-directory"), b"file").unwrap();
    let symlink_push = run_cli_async(vec![
        "--retries".into(),
        "0".into(),
        "--port".into(),
        port_s.clone(),
        "-4".into(),
        "--identity".into(),
        alice_key.to_string_lossy().into(),
        "--known-hosts".into(),
        kh_path.to_string_lossy().into(),
        local_src.join("big.bin").to_string_lossy().into(),
        "127.0.0.1:backup/escape/target".into(),
    ])
    .await;
    assert!(!symlink_push.status.success());

    let file_parent_push = run_cli_async(vec![
        "--retries".into(),
        "0".into(),
        "--port".into(),
        port_s.clone(),
        "-4".into(),
        "--identity".into(),
        alice_key.to_string_lossy().into(),
        "--known-hosts".into(),
        kh_path.to_string_lossy().into(),
        local_src.join("big.bin").to_string_lossy().into(),
        "127.0.0.1:backup/not-a-directory/child".into(),
    ])
    .await;
    assert!(!file_parent_push.status.success());

    let failed_pull_destination = tmp.path().join("failed_pull");
    fs::create_dir(&failed_pull_destination).unwrap();
    let missing_remote_pull = run_cli_async(vec![
        "--retries".into(),
        "0".into(),
        "--port".into(),
        port_s.clone(),
        "-4".into(),
        "--identity".into(),
        alice_key.to_string_lossy().into(),
        "--known-hosts".into(),
        kh_path.to_string_lossy().into(),
        "127.0.0.1:backup/no-such-entry".into(),
        failed_pull_destination.to_string_lossy().into(),
    ])
    .await;
    assert!(!missing_remote_pull.status.success());
    fs::remove_file(mod_rw.join("escape")).unwrap();
    fs::remove_file(mod_rw.join("not-a-directory")).unwrap();

    let push1 = run_cli_async(vec![
        "-z".into(),
        "-i".into(),
        "--stats".into(),
        "--port".into(),
        port_s.clone(),
        "-4".into(),
        "--identity".into(),
        alice_key.to_string_lossy().into(),
        "--known-hosts".into(),
        kh_path.to_string_lossy().into(),
        format!("{}/", local_src.display()),
        "127.0.0.1:backup/".into(),
    ])
    .await;
    assert!(
        push1.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&push1.stderr)
    );
    assert_eq!(fs::read(mod_rw.join("big.bin")).unwrap(), big);
    assert_eq!(
        fs::read(mod_rw.join("nested/note.txt")).unwrap(),
        b"hello over quic"
    );
    // Module root permissions MUST stay 0o750, NOT local_src's 0o700!
    assert_eq!(fs::metadata(&mod_rw).unwrap().mode() & 0o777, 0o750);
    assert!(String::from_utf8_lossy(&push1.stderr).contains("Network (QUIC)"));

    let suid_source = local_src.join("suid.bin");
    fs::write(&suid_source, b"suid must be removed").unwrap();
    fs::set_permissions(&suid_source, fs::Permissions::from_mode(0o4755)).unwrap();
    let push_suid = run_cli_async(vec![
        "-a".into(),
        "--retries".into(),
        "0".into(),
        "--port".into(),
        port_s.clone(),
        "-4".into(),
        "--identity".into(),
        alice_key.to_string_lossy().into(),
        "--known-hosts".into(),
        kh_path.to_string_lossy().into(),
        suid_source.to_string_lossy().into(),
        "127.0.0.1:backup/suid.bin".into(),
    ])
    .await;
    assert!(
        push_suid.status.success(),
        "{}",
        String::from_utf8_lossy(&push_suid.stderr)
    );
    assert_eq!(
        fs::metadata(mod_rw.join("suid.bin")).unwrap().mode() & 0o7777,
        0o755
    );

    // Modify 200 bytes in big.bin and push again -> delta!
    big[300_000..300_200].fill(0x55);
    fs::write(local_src.join("big.bin"), &big).unwrap();
    let sr = srsync_fs::SafeRoot::open(&local_src).unwrap();
    srsync_fs::utimens_at_nofollow(
        sr.root_fd(),
        b"big.bin",
        srsync_proto::Timestamp {
            secs: 1_900_000_000,
            nanos: 0,
        },
    )
    .unwrap();
    let push2 = run_cli_async(vec![
        "--stats".into(),
        "--stats-format".into(),
        "json".into(),
        "--port".into(),
        port_s.clone(),
        "-4".into(),
        "--identity".into(),
        alice_key.to_string_lossy().into(),
        "--known-hosts".into(),
        kh_path.to_string_lossy().into(),
        format!("{}/", local_src.display()),
        "127.0.0.1:backup/".into(),
    ])
    .await;
    assert!(
        push2.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&push2.stderr)
    );
    assert_eq!(fs::read(mod_rw.join("big.bin")).unwrap(), big);
    let stats_j: serde_json::Value = serde_json::from_slice(&push2.stdout).unwrap();
    assert_eq!(stats_j["receiver"]["transfer"]["delta_files"], 1);
    assert!(
        stats_j["receiver"]["transfer"]["matched_bytes"]
            .as_u64()
            .unwrap()
            > 500_000
    );

    // 5. Pull 127.0.0.1:backup/ -> local_pull/
    let local_pull = tmp.path().join("local_pull");
    fs::create_dir_all(&local_pull).unwrap();
    let pull = run_cli_async(vec![
        "-v".into(),
        "--port".into(),
        port_s.clone(),
        "-4".into(),
        "--identity".into(),
        alice_key.to_string_lossy().into(),
        "--known-hosts".into(),
        kh_path.to_string_lossy().into(),
        "127.0.0.1:backup/".into(),
        format!("{}/", local_pull.display()),
    ])
    .await;
    assert!(
        pull.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&pull.stderr)
    );
    assert_eq!(fs::read(local_pull.join("big.bin")).unwrap(), big);
    assert_eq!(
        fs::read(local_pull.join("nested/note.txt")).unwrap(),
        b"hello over quic"
    );

    // 6. Security checks:
    // 6a. Push to read-only module -> exit 5
    let push_ro = run_cli_async(vec![
        "--port".into(),
        port_s.clone(),
        "-4".into(),
        "--retries".into(),
        "0".into(),
        "--identity".into(),
        alice_key.to_string_lossy().into(),
        "--known-hosts".into(),
        kh_path.to_string_lossy().into(),
        format!("{}/", local_src.display()),
        "127.0.0.1:media/".into(),
    ])
    .await;
    assert_eq!(push_ro.status.code(), Some(EXIT_AUTH));
    assert!(String::from_utf8_lossy(&push_ro.stderr).contains("module is read-only"));

    // 6b. Push --delete on allow_delete=false -> exit 5
    let push_nodel = run_cli_async(vec![
        "--delete".into(),
        "--port".into(),
        port_s.clone(),
        "-4".into(),
        "--retries".into(),
        "0".into(),
        "--identity".into(),
        alice_key.to_string_lossy().into(),
        "--known-hosts".into(),
        kh_path.to_string_lossy().into(),
        format!("{}/", local_src.display()),
        "127.0.0.1:append/".into(),
    ])
    .await;
    assert_eq!(push_nodel.status.code(), Some(EXIT_AUTH));
    assert!(String::from_utf8_lossy(&push_nodel.stderr).contains("--delete is not allowed"));

    // 6c. Module max_delete clamps a larger client limit and reports exit 25.
    let cap_source = tmp.path().join("cap_source");
    fs::create_dir(&cap_source).unwrap();
    fs::write(cap_source.join("keep"), b"keep").unwrap();
    let push_capped_delete = run_cli_async(vec![
        "--delete".into(),
        "--max-delete".into(),
        "100".into(),
        "--port".into(),
        port_s.clone(),
        "-4".into(),
        "--retries".into(),
        "0".into(),
        "--identity".into(),
        alice_key.to_string_lossy().into(),
        "--known-hosts".into(),
        kh_path.to_string_lossy().into(),
        format!("{}/", cap_source.display()),
        "127.0.0.1:capped/".into(),
    ])
    .await;
    assert_eq!(push_capped_delete.status.code(), Some(EXIT_MAX_DELETE));
    assert!(mod_capped.join("old-a").exists());
    assert!(mod_capped.join("old-b").exists());

    // 6c. Symlink traversal on remote pull -> exit 3
    let pull_sym = run_cli_async(vec![
        "--port".into(),
        port_s.clone(),
        "-4".into(),
        "--retries".into(),
        "0".into(),
        "--identity".into(),
        alice_key.to_string_lossy().into(),
        "--known-hosts".into(),
        kh_path.to_string_lossy().into(),
        "127.0.0.1:media/link_to_readme/".into(),
        format!("{}/", local_pull.display()),
    ])
    .await;
    assert_eq!(pull_sym.status.code(), Some(EXIT_PATH));
    assert!(String::from_utf8_lossy(&pull_sym.stderr).contains("symbolic links are not followed"));

    // 6d. Unauthorized client key -> exit 5 with authorized_keys hint
    let rogue_ls = run_cli_async(vec![
        "ls".into(),
        "127.0.0.1:".into(),
        "--port".into(),
        port_s.clone(),
        "-4".into(),
        "--identity".into(),
        rogue_key.to_string_lossy().into(),
        "--known-hosts".into(),
        kh_path.to_string_lossy().into(),
    ])
    .await;
    assert_eq!(rogue_ls.status.code(), Some(EXIT_AUTH));
    assert!(String::from_utf8_lossy(&rogue_ls.stderr).contains("does not authorize this key"));

    // 6e. Wrong --host-fingerprint -> exit 5 HOST KEY MISMATCH
    let wrong_fp = run_cli_async(vec![
        "ls".into(),
        "127.0.0.1:".into(),
        "--port".into(),
        port_s.clone(),
        "-4".into(),
        "--identity".into(),
        alice_key.to_string_lossy().into(),
        "--host-fingerprint".into(),
        rogue_id.fingerprint().to_string(),
    ])
    .await;
    assert_eq!(wrong_fp.status.code(), Some(EXIT_AUTH));
    assert!(String::from_utf8_lossy(&wrong_fp.stderr).contains("HOST KEY MISMATCH"));

    // 6f. Unknown host in non-interactive mode -> exit 5 with key trust hint
    let empty_kh = tmp.path().join("empty_known_hosts");
    let unknown_host = run_cli_async(vec![
        "ls".into(),
        "127.0.0.1:".into(),
        "--port".into(),
        port_s.clone(),
        "-4".into(),
        "--identity".into(),
        alice_key.to_string_lossy().into(),
        "--known-hosts".into(),
        empty_kh.to_string_lossy().into(),
    ])
    .await;
    assert_eq!(unknown_host.status.code(), Some(EXIT_AUTH));
    assert!(String::from_utf8_lossy(&unknown_host.stderr).contains("srsync key trust"));

    // 7. Push with --delete, --bwlimit, --congestion bbr, --progress=json, --log-file (json), -vv
    let log_json_file = tmp.path().join("sync.json.log");
    fs::write(mod_rw.join("stale_on_server.txt"), b"remove me").unwrap();
    let push_del = run_cli_async(vec![
        "--delete".into(),
        "--bwlimit".into(),
        "100M".into(),
        "--congestion".into(),
        "bbr".into(),
        "--progress=json".into(),
        "--log-file".into(),
        log_json_file.to_string_lossy().into(),
        "--log-format".into(),
        "json".into(),
        "--debug".into(),
        "all".into(),
        "-vv".into(),
        "--port".into(),
        port_s.clone(),
        "-4".into(),
        "--identity".into(),
        alice_key.to_string_lossy().into(),
        "--known-hosts".into(),
        kh_path.to_string_lossy().into(),
        format!("{}/", local_src.display()),
        "127.0.0.1:backup/".into(),
    ])
    .await;
    assert!(
        push_del.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&push_del.stderr)
    );
    assert!(!mod_rw.join("stale_on_server.txt").exists());
    assert!(log_json_file.exists());
    let push_del_stderr = String::from_utf8_lossy(&push_del.stderr);
    let push_del_progress: Vec<serde_json::Value> = push_del_stderr
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v["type"] == "progress")
        .collect();
    assert!(
        !push_del_progress.is_empty(),
        "expected JSON progress lines on Push, stderr:\n{push_del_stderr}"
    );
    let last_del_prog = push_del_progress.last().unwrap();
    assert!(last_del_prog["scanned_bytes"].as_u64().unwrap() >= 600_000);
    assert_eq!(
        last_del_prog["done_bytes"].as_u64().unwrap(),
        last_del_prog["scanned_bytes"].as_u64().unwrap(),
        "Push up-to-date progress should reach 100%, got: {last_del_prog}"
    );
    assert!(last_del_prog["up_to_date_files"].as_u64().unwrap() >= 2);
    assert_eq!(last_del_prog["deleted"].as_u64().unwrap(), 1);

    // 7b. Push fresh multi-MiB file with --bwlimit and --progress=json: verify live Push progress updates!
    let prog_src = tmp.path().join("prog_src");
    fs::create_dir_all(&prog_src).unwrap();
    let prog_payload = pseudo_bytes(1_500_000, 777);
    fs::write(prog_src.join("stream.bin"), &prog_payload).unwrap();
    let push_prog = run_cli_async(vec![
        "--bwlimit".into(),
        "2M".into(),
        "--progress=json".into(),
        "--port".into(),
        port_s.clone(),
        "-4".into(),
        "--identity".into(),
        alice_key.to_string_lossy().into(),
        "--known-hosts".into(),
        kh_path.to_string_lossy().into(),
        format!("{}/", prog_src.display()),
        "127.0.0.1:backup/prog_dst/".into(),
    ])
    .await;
    assert!(
        push_prog.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&push_prog.stderr)
    );
    let push_prog_stderr = String::from_utf8_lossy(&push_prog.stderr);
    let prog_records: Vec<serde_json::Value> = push_prog_stderr
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v["type"] == "progress")
        .collect();
    assert!(
        !prog_records.is_empty(),
        "expected progress JSON records on fresh Push, stderr:\n{push_prog_stderr}"
    );
    let final_prog = prog_records.last().unwrap();
    assert_eq!(final_prog["scanned_bytes"].as_u64().unwrap(), 1_500_000);
    assert_eq!(
        final_prog["done_bytes"].as_u64().unwrap(),
        1_500_000,
        "fresh Push progress must reflect transferred bytes from daemon, got: {final_prog}"
    );
    assert_eq!(final_prog["transferred_files"].as_u64().unwrap(), 1);
    assert_eq!(
        fs::read(mod_rw.join("prog_dst/stream.bin")).unwrap(),
        prog_payload
    );

    // 8. Pull with --dry-run and --delete into local_pull
    fs::write(local_pull.join("local_extra.txt"), b"x").unwrap();
    let pull_dry = run_cli_async(vec![
        "-n".into(),
        "--delete".into(),
        "-q".into(),
        "--port".into(),
        port_s.clone(),
        "-4".into(),
        "--identity".into(),
        alice_key.to_string_lossy().into(),
        "--known-hosts".into(),
        kh_path.to_string_lossy().into(),
        "127.0.0.1:backup/".into(),
        format!("{}/", local_pull.display()),
    ])
    .await;
    assert!(pull_dry.status.success());
    assert!(local_pull.join("local_extra.txt").exists());

    // Shutdown daemon cleanly
    shutdown.cancel();
    let _ = srv_task.await;
    let _ = (Path::new(""), Arc::new(0));
}

async fn run_cli_async(args: Vec<String>) -> std::process::Output {
    tokio::task::spawn_blocking(move || srsync_bin().args(&args).output().unwrap())
        .await
        .unwrap()
}

struct TestDaemon {
    port: u16,
    server_identity: Identity,
    client_identity: Identity,
    client_key: std::path::PathBuf,
    known_hosts: std::path::PathBuf,
    shutdown: CancellationToken,
    task: JoinHandle<()>,
}

async fn start_test_daemon(
    root: &Path,
    server_algorithm: KeyAlgorithm,
    max_sessions_per_key: usize,
) -> TestDaemon {
    let server_key = root.join("server.key");
    let client_key = root.join("client.key");
    let authorized_keys = root.join("authorized_keys");
    let known_hosts = root.join("known_hosts");
    let module = root.join("module");
    fs::create_dir_all(&module).unwrap();

    let server_identity = Identity::generate(server_algorithm).unwrap();
    server_identity
        .save_keypair(&server_key, "server", false)
        .unwrap();
    let client_identity = Identity::generate(KeyAlgorithm::MlDsa65).unwrap();
    client_identity
        .save_keypair(&client_key, "client", false)
        .unwrap();
    authorize_key_in_file(&authorized_keys, &client_identity.public_line("alice")).unwrap();
    fs::set_permissions(&authorized_keys, fs::Permissions::from_mode(0o644)).unwrap();

    let config = root.join("srsyncd.toml");
    fs::write(
        &config,
        format!(
            r#"
[server]
listen = "127.0.0.1:0"
host_key = "{}"
authorized_keys = "{}"
min_identity = "any"

[limits]
max_sessions_per_key = {}

[[module]]
name = "backup"
path = "{}"
allow = ["alice"]
"#,
            server_key.display(),
            authorized_keys.display(),
            max_sessions_per_key,
            module.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();

    let (validated, loaded_server_identity, authorized) =
        load_and_validate_daemon_config(&config, None, None).unwrap();
    let (state, policy) = create_daemon_state(validated, authorized);
    let server_config =
        server_config(&loaded_server_identity, policy, &TransportTuning::default()).unwrap();
    let endpoint = bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Some(server_config),
    )
    .unwrap();
    let port = endpoint.local_addr().unwrap().port();
    KnownHosts::trust_in_file(
        &known_hosts,
        &format_host_port("127.0.0.1", port),
        loaded_server_identity.algorithm,
        loaded_server_identity.fingerprint(),
    )
    .unwrap();

    let shutdown = CancellationToken::new();
    let task_shutdown = shutdown.clone();
    let server_fingerprint = loaded_server_identity.fingerprint();
    let task = tokio::spawn(async move {
        run_daemon_loop(
            endpoint,
            state,
            server_fingerprint,
            config,
            None,
            None,
            task_shutdown,
        )
        .await
        .unwrap();
    });
    TestDaemon {
        port,
        server_identity: loaded_server_identity,
        client_identity,
        client_key,
        known_hosts,
        shutdown,
        task,
    }
}

async fn connect_test_client(daemon: &TestDaemon) -> srsync_net::ConnectedPeer {
    resolve_and_connect(
        "127.0.0.1",
        daemon.port,
        AddressFamily::V4Only,
        &daemon.client_identity,
        Arc::new(HostTrust::pinned_fingerprint(
            daemon.server_identity.fingerprint(),
        )),
        &TransportTuning::default(),
        Duration::from_secs(3),
    )
    .await
    .unwrap()
}

async fn stop_test_daemon(daemon: TestDaemon) {
    daemon.shutdown.cancel();
    // The daemon drains sessions for up to 30 s, and a session may linger for a few seconds
    // waiting for the peer to close, so allow more than the drain limit.
    tokio::time::timeout(Duration::from_secs(40), daemon.task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn daemon_rejects_bad_streams_and_protocol_versions_and_limits_sessions() {
    let tmp = tempfile::tempdir().unwrap();
    let daemon = start_test_daemon(tmp.path(), KeyAlgorithm::MlDsa65, 4).await;

    let peer = connect_test_client(&daemon).await;
    let (mut send, _recv) = peer.connection.open_bi().await.unwrap();
    send.write_all(&[stream_kind::LIST]).await.unwrap();
    send.finish().unwrap();
    tokio::time::timeout(Duration::from_secs(2), peer.connection.closed())
        .await
        .unwrap();
    stop_test_daemon(daemon).await;

    let non_hello_tmp = tempfile::tempdir().unwrap();
    let daemon = start_test_daemon(non_hello_tmp.path(), KeyAlgorithm::MlDsa65, 4).await;
    let peer = connect_test_client(&daemon).await;
    let (mut send, mut recv) = peer.connection.open_bi().await.unwrap();
    send.write_all(&[stream_kind::CONTROL]).await.unwrap();
    write_frame_async(&mut send, &Control::Finished(Box::default()))
        .await
        .unwrap();
    let response = tokio::time::timeout(
        Duration::from_secs(2),
        read_frame_async::<_, Control>(&mut recv, &mut Vec::new()),
    )
    .await
    .unwrap();
    match response {
        Ok(Some(Control::Abort(abort))) => assert_eq!(abort.code, AbortCode::Protocol),
        Err(_) => assert!(peer.connection.close_reason().is_some()),
        other => panic!("expected a protocol abort or connection close, got {other:?}"),
    }
    stop_test_daemon(daemon).await;

    let version_tmp = tempfile::tempdir().unwrap();
    let daemon = start_test_daemon(version_tmp.path(), KeyAlgorithm::MlDsa65, 4).await;
    let peer = connect_test_client(&daemon).await;
    let (mut send, mut recv) = peer.connection.open_bi().await.unwrap();
    send.write_all(&[stream_kind::CONTROL]).await.unwrap();
    let hello = Control::Hello(Box::new(Hello {
        protocol: MIN_PROTOCOL.saturating_sub(1),
        min_protocol: MIN_PROTOCOL.saturating_sub(1),
        software: "test client".into(),
        caps: caps::ALL_V1,
        direction: Direction::Pull,
        module: "backup".into(),
        paths: Vec::new(),
        options: SessionOptions::default(),
        event_level: EventLevel::Errors,
    }));
    write_frame_async(&mut send, &hello).await.unwrap();
    let response = tokio::time::timeout(
        Duration::from_secs(2),
        read_frame_async::<_, Control>(&mut recv, &mut Vec::new()),
    )
    .await
    .unwrap();
    match response {
        Ok(Some(Control::Abort(abort))) => assert_eq!(abort.code, AbortCode::Version),
        Err(_) => assert!(peer.connection.close_reason().is_some()),
        other => panic!("expected a version abort or connection close, got {other:?}"),
    }
    stop_test_daemon(daemon).await;

    let limited_tmp = tempfile::tempdir().unwrap();
    let limited = start_test_daemon(limited_tmp.path(), KeyAlgorithm::MlDsa65, 1).await;
    let first = connect_test_client(&limited).await;
    let (_send, _recv) = first.connection.open_bi().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let second = connect_test_client(&limited).await;
    tokio::time::timeout(Duration::from_secs(2), second.connection.closed())
        .await
        .unwrap();
    first.connection.close(0u32.into(), b"test complete");
    stop_test_daemon(limited).await;
}

#[tokio::test]
async fn client_host_pin_pq_requirement_and_closed_port_retry() {
    let tmp = tempfile::tempdir().unwrap();
    let daemon = start_test_daemon(tmp.path(), KeyAlgorithm::Ed25519, 4).await;
    let port = daemon.port.to_string();
    let client_key = daemon.client_key.clone();
    let fingerprint = daemon.server_identity.fingerprint().to_string();
    let source = tmp.path().join("source");
    fs::write(&source, b"test payload").unwrap();

    let pinned = run_cli_async(vec![
        "ls".into(),
        "127.0.0.1:".into(),
        "--port".into(),
        port.clone(),
        "-4".into(),
        "--identity".into(),
        client_key.to_string_lossy().into(),
        "--host-fingerprint".into(),
        fingerprint.clone(),
    ])
    .await;
    assert!(
        pinned.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&pinned.stderr)
    );

    let pq_required = run_cli_async(vec![
        "-q".into(),
        "--port".into(),
        port.clone(),
        "-4".into(),
        "--require-pq-host".into(),
        "--identity".into(),
        client_key.to_string_lossy().into(),
        "--known-hosts".into(),
        daemon.known_hosts.to_string_lossy().into(),
        source.to_string_lossy().into(),
        "127.0.0.1:backup/target".into(),
    ])
    .await;
    assert_eq!(pq_required.status.code(), Some(EXIT_AUTH));
    assert!(String::from_utf8_lossy(&pq_required.stderr).contains("ML-DSA-65"));

    stop_test_daemon(daemon).await;
    let retry = run_cli_async(vec![
        "-q".into(),
        "--port".into(),
        port,
        "-4".into(),
        "--connect-timeout".into(),
        "100ms".into(),
        "--retries".into(),
        "1".into(),
        "--identity".into(),
        client_key.to_string_lossy().into(),
        "--host-fingerprint".into(),
        fingerprint,
        source.to_string_lossy().into(),
        "127.0.0.1:backup/target".into(),
    ])
    .await;
    assert!(!retry.status.success());
}

#[tokio::test]
async fn serve_process_reloads_valid_and_invalid_configs_then_stops_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let server_key = tmp.path().join("server.key");
    let client_key = tmp.path().join("client.key");
    let authorized_keys = tmp.path().join("authorized_keys");
    let known_hosts = tmp.path().join("known_hosts");
    let module = tmp.path().join("module");
    fs::create_dir(&module).unwrap();

    let identity = Identity::generate(KeyAlgorithm::MlDsa65).unwrap();
    identity.save_keypair(&server_key, "server", false).unwrap();
    let client = Identity::generate(KeyAlgorithm::MlDsa65).unwrap();
    client.save_keypair(&client_key, "client", false).unwrap();
    authorize_key_in_file(&authorized_keys, &client.public_line("alice")).unwrap();
    fs::set_permissions(&authorized_keys, fs::Permissions::from_mode(0o644)).unwrap();

    let port = {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.local_addr().unwrap().port()
    };
    KnownHosts::trust_in_file(
        &known_hosts,
        &format_host_port("127.0.0.1", port),
        identity.algorithm,
        identity.fingerprint(),
    )
    .unwrap();

    let config = tmp.path().join("srsyncd.toml");
    let write_config = |comment: &str, invalid: bool| {
        let invalid_field = if invalid {
            "unknown_setting = true\n"
        } else {
            ""
        };
        fs::write(
            &config,
            format!(
                r#"[server]
listen = "127.0.0.1:{port}"
host_key = "{}"
authorized_keys = "{}"

[[module]]
name = "backup"
path = "{}"
comment = "{comment}"
allow = ["alice"]
{invalid_field}"#,
                server_key.display(),
                authorized_keys.display(),
                module.display(),
            ),
        )
        .unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    };
    write_config("initial", false);

    let mut child = ProcessCommand::new(env!("CARGO_BIN_EXE_srsync"))
        .args(["serve", "--config"])
        .arg(&config)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id().to_string();
    let port_string = port.to_string();
    let list_modules = || {
        let port = port_string.clone();
        let client_key = client_key.clone();
        let known_hosts = known_hosts.clone();
        async move {
            run_cli_async(vec![
                "ls".into(),
                "127.0.0.1:".into(),
                "--port".into(),
                port,
                "-4".into(),
                "--identity".into(),
                client_key.to_string_lossy().into(),
                "--known-hosts".into(),
                known_hosts.to_string_lossy().into(),
            ])
            .await
        }
    };

    let mut listing = None;
    for _ in 0..50 {
        if child.try_wait().unwrap().is_some() {
            panic!("srsync serve exited before becoming ready");
        }
        let output = list_modules().await;
        if output.status.success() {
            listing = Some(output);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let listing = listing.expect("srsync serve did not become ready");
    assert!(String::from_utf8_lossy(&listing.stdout).contains("initial"));

    write_config("reloaded", false);
    assert!(
        ProcessCommand::new("kill")
            .args(["-HUP", &pid])
            .status()
            .unwrap()
            .success()
    );
    let mut reloaded = false;
    for _ in 0..30 {
        let output = list_modules().await;
        if output.status.success() && String::from_utf8_lossy(&output.stdout).contains("reloaded") {
            reloaded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(reloaded, "valid SIGHUP configuration was not applied");

    write_config("invalid", true);
    assert!(
        ProcessCommand::new("kill")
            .args(["-HUP", &pid])
            .status()
            .unwrap()
            .success()
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    let after_invalid_reload = list_modules().await;
    assert!(after_invalid_reload.status.success());
    assert!(String::from_utf8_lossy(&after_invalid_reload.stdout).contains("reloaded"));

    write_config("final", false);
    assert!(
        ProcessCommand::new("kill")
            .args(["-HUP", &pid])
            .status()
            .unwrap()
            .success()
    );
    let mut final_reload = false;
    for _ in 0..30 {
        let output = list_modules().await;
        if output.status.success() && String::from_utf8_lossy(&output.stdout).contains("final") {
            final_reload = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        final_reload,
        "valid configuration after failed reload was not applied"
    );

    assert!(
        ProcessCommand::new("kill")
            .args(["-TERM", &pid])
            .status()
            .unwrap()
            .success()
    );
    let status = tokio::time::timeout(
        Duration::from_secs(40),
        tokio::task::spawn_blocking(move || child.wait()),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert!(status.success(), "serve exited with {status}");
}
