#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::sync::Arc;

use assert_cmd::Command;
use srsync_cli::daemon::{
    create_daemon_state, load_and_validate_daemon_config, run_daemon_loop,
};
use srsync_cli::exit::*;
use srsync_engine::CancellationToken;
use srsync_net::{Identity, KeyAlgorithm, KnownHosts, TransportTuning, authorize_key_in_file, bind, format_host_port, server_config};

fn srsync_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_srsync"))
}

fn pseudo_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut s = seed.wrapping_add(0x9e3779b97f4a7c15);
    for c in out.chunks_mut(8) {
        s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let b = s.to_le_bytes();
        c.copy_from_slice(&b[..c.len()]);
    }
    out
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
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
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
    let bad = srsync_bin().args(["nas:/etc/passwd", "dst/"]).output().unwrap();
    assert_eq!(bad.status.code(), Some(EXIT_USAGE));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("remote paths start with a module name"));

    let bad2 = srsync_bin().args(["nas:backup/../etc", "dst/"]).output().unwrap();
    assert_eq!(bad2.status.code(), Some(EXIT_USAGE));
    assert!(String::from_utf8_lossy(&bad2.stderr).contains("\"..\" is not allowed"));

    // 4. keygen + key show + key trust + key forget + key authorize + completions
    let key_path = tmp.path().join("id.key");
    let kh_path = tmp.path().join("known_hosts");
    let ak_path = tmp.path().join("authorized_keys");

    let kg = srsync_bin()
        .args(["keygen", "-o", key_path.to_str().unwrap(), "--name", "alice@test"])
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
        .args(["key", "authorize", &pub_line, "--file", ak_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ka.status.success());

    let fp = pub_line.split_whitespace().nth(1).unwrap();
    let kt = srsync_bin()
        .args(["key", "trust", "nas.local", fp, "--known-hosts", kh_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(kt.status.success());

    let kf = srsync_bin()
        .args(["key", "forget", "nas.local", "--known-hosts", kh_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(kf.status.success());

    let comp = srsync_bin().args(["completions", "bash"]).output().unwrap();
    assert!(comp.status.success());
    assert!(String::from_utf8_lossy(&comp.stdout).contains("srsync"));

    // 5. Additional CLI paths: ed25519 keygen --force, key authorize -, --log-file text, --mkpath, --max-delete exit 25, missing source exit 3
    let ed_key = tmp.path().join("ed.key");
    assert!(srsync_bin()
        .args(["keygen", "-o", ed_key.to_str().unwrap(), "--algo", "ed25519", "--name", "ed@test"])
        .output()
        .unwrap()
        .status
        .success());
    assert!(srsync_bin()
        .args(["keygen", "-o", ed_key.to_str().unwrap(), "--algo", "ed25519", "--name", "ed@test", "--force"])
        .output()
        .unwrap()
        .status
        .success());
    let ed_pub = String::from_utf8_lossy(
        &srsync_bin()
            .args(["key", "show", "--identity", ed_key.to_str().unwrap(), "--name", "custom"])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();
    assert!(srsync_bin()
        .args(["key", "authorize", "-", "--file", ak_path.to_str().unwrap()])
        .write_stdin(format!("{ed_pub}\n"))
        .output()
        .unwrap()
        .status
        .success());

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
    assert!(res_mk.status.success());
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
    fs::create_dir_all(&mod_rw).unwrap();
    fs::create_dir_all(&mod_ro).unwrap();
    fs::create_dir_all(&mod_nodel).unwrap();
    fs::set_permissions(&mod_rw, fs::Permissions::from_mode(0o750)).unwrap();
    fs::write(mod_ro.join("readme.txt"), b"read only content").unwrap();
    symlink("readme.txt", mod_ro.join("link_to_readme")).unwrap();

    let srv_id = Identity::generate(KeyAlgorithm::MlDsa65).unwrap();
    srv_id.save_keypair(&srv_key, "server", false).unwrap();
    let alice_id = Identity::generate(KeyAlgorithm::MlDsa65).unwrap();
    alice_id.save_keypair(&alice_key, "alice@test", false).unwrap();
    let rogue_id = Identity::generate(KeyAlgorithm::Ed25519).unwrap();
    rogue_id.save_keypair(&rogue_key, "rogue@test", false).unwrap();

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
"#,
            srv_key.display(),
            ak_path.display(),
            mod_rw.display(),
            mod_ro.display(),
            mod_nodel.display(),
        ),
    )
    .unwrap();

    // Check `srsync serve --check`
    let chk = srsync_bin()
        .args(["serve", "--config", cfg_path.to_str().unwrap(), "--check"])
        .output()
        .unwrap();
    assert!(chk.status.success(), "stderr: {}", String::from_utf8_lossy(&chk.stderr));

    // Launch in-process daemon on ephemeral port
    let (vcfg, id, ak) = load_and_validate_daemon_config(&cfg_path, None, None).unwrap();
    let (state, policy) = create_daemon_state(vcfg.clone(), ak);
    let srv_cfg = server_config(&id, policy, &TransportTuning::default()).unwrap();
    let ep = bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), Some(srv_cfg)).unwrap();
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
    assert!(scan_out.status.success(), "stderr: {}", String::from_utf8_lossy(&scan_out.stderr));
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
    assert!(ls_mods.status.success(), "stderr: {}", String::from_utf8_lossy(&ls_mods.stderr));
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
    assert!(ls_dir.status.success(), "stderr: {}", String::from_utf8_lossy(&ls_dir.stderr));
    assert!(String::from_utf8_lossy(&ls_dir.stdout).contains("readme.txt"));

    // 4. Push local tree -> 127.0.0.1:backup/ (verify delta, -z, --stats, root protection)
    let local_src = tmp.path().join("local_src");
    fs::create_dir_all(local_src.join("nested")).unwrap();
    fs::set_permissions(&local_src, fs::Permissions::from_mode(0o700)).unwrap();
    let mut big = pseudo_bytes(600_000, 123);
    fs::write(local_src.join("big.bin"), &big).unwrap();
    fs::write(local_src.join("nested/note.txt"), b"hello over quic").unwrap();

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
    assert!(push1.status.success(), "stderr: {}", String::from_utf8_lossy(&push1.stderr));
    assert_eq!(fs::read(mod_rw.join("big.bin")).unwrap(), big);
    assert_eq!(fs::read(mod_rw.join("nested/note.txt")).unwrap(), b"hello over quic");
    // Module root permissions MUST stay 0o750, NOT local_src's 0o700!
    assert_eq!(fs::metadata(&mod_rw).unwrap().mode() & 0o777, 0o750);
    assert!(String::from_utf8_lossy(&push1.stderr).contains("Network (QUIC)"));

    // Modify 200 bytes in big.bin and push again -> delta!
    big[300_000..300_200].fill(0x55);
    fs::write(local_src.join("big.bin"), &big).unwrap();
    let sr = srsync_fs::SafeRoot::open(&local_src).unwrap();
    srsync_fs::utimens_at_nofollow(
        sr.root_fd(),
        b"big.bin",
        srsync_proto::Timestamp { secs: 1_900_000_000, nanos: 0 },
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
    assert!(push2.status.success(), "stderr: {}", String::from_utf8_lossy(&push2.stderr));
    assert_eq!(fs::read(mod_rw.join("big.bin")).unwrap(), big);
    let stats_j: serde_json::Value = serde_json::from_slice(&push2.stdout).unwrap();
    assert_eq!(stats_j["receiver"]["transfer"]["delta_files"], 1);
    assert!(stats_j["receiver"]["transfer"]["matched_bytes"].as_u64().unwrap() > 500_000);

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
    assert!(pull.status.success(), "stderr: {}", String::from_utf8_lossy(&pull.stderr));
    assert_eq!(fs::read(local_pull.join("big.bin")).unwrap(), big);
    assert_eq!(fs::read(local_pull.join("nested/note.txt")).unwrap(), b"hello over quic");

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
    assert!(
        String::from_utf8_lossy(&pull_sym.stderr).contains("symbolic links are not followed")
    );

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
    assert!(
        String::from_utf8_lossy(&rogue_ls.stderr).contains("does not authorise this key")
    );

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
    assert!(push_del.status.success(), "stderr: {}", String::from_utf8_lossy(&push_del.stderr));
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
    assert!(push_prog.status.success(), "stderr: {}", String::from_utf8_lossy(&push_prog.stderr));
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
    assert_eq!(fs::read(mod_rw.join("prog_dst/stream.bin")).unwrap(), prog_payload);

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
