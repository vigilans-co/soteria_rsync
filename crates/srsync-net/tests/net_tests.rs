use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use srsync_net::*;
use srsync_proto::Link;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn identity_generation_reload_and_permissions() {
    for alg in [KeyAlgorithm::MlDsa65, KeyAlgorithm::Ed25519] {
        let id = Identity::generate(alg).unwrap();
        assert_eq!(id.algorithm, alg);
        let reloaded = Identity::from_pkcs8_pem(id.pkcs8_pem()).unwrap();
        assert_eq!(reloaded.algorithm, alg);
        assert_eq!(reloaded.fingerprint(), id.fingerprint());
        assert_eq!(reloaded.spki_der, id.spki_der);

        let (fp, parsed_alg) = Fingerprint::cert_info(&id.cert).unwrap();
        assert_eq!(fp, id.fingerprint());
        assert_eq!(parsed_alg, alg);

        let fp_str = fp.to_string();
        assert_eq!(Fingerprint::parse(&fp_str).unwrap(), fp);
        assert_eq!(Fingerprint::parse(&fp.grouped()).unwrap(), fp);
        assert!(fp.short().ends_with('…'));

        // Save, refuse overwrite without force, load, fail on loose perms
        let tmp = tempfile::tempdir().unwrap();
        let key_path = tmp.path().join("id.key");
        let pub_path = id.save_keypair(&key_path, "alice@host", false).unwrap();
        assert!(pub_path.exists());
        assert!(id.save_keypair(&key_path, "alice@host", false).is_err());
        id.save_keypair(&key_path, "alice@host", true).unwrap();

        let loaded = Identity::load_file(&key_path).unwrap();
        assert_eq!(loaded.fingerprint(), id.fingerprint());

        // Loose permissions must fail
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            Identity::load_file(&key_path),
            Err(NetError::InsecurePermissions { .. })
        ));
    }

    assert!(validate_key_name("alice@laptop_01.local+dev-1").is_ok());
    assert!(validate_key_name("").is_err());
    assert!(validate_key_name("bad name").is_err());
    assert!(Fingerprint::parse("MD5:abc").is_err());
    assert!(Fingerprint::parse("SHA256:short").is_err());
    assert!(!default_key_name().is_empty());
}

#[test]
fn trust_store_parsing_and_mutations() {
    let tmp = tempfile::tempdir().unwrap();
    let id1 = Identity::generate(KeyAlgorithm::MlDsa65).unwrap();
    let id2 = Identity::generate(KeyAlgorithm::Ed25519).unwrap();

    // authorized_keys
    let auth_path = tmp.path().join("authorized_keys");
    let line1 = id1.public_line("alice@laptop");
    let line2 = id2.public_line("ci-runner");
    authorize_key_in_file(&auth_path, &line1).unwrap();
    // Newly created authorized_keys must pass strict permission checks even under umask 0002.
    let mode_new = std::fs::metadata(&auth_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode_new & 0o022,
        0,
        "authorized_keys must not be group/other writable: {mode_new:04o}"
    );
    assert!(AuthorizedKeys::load_file(&auth_path, true).is_ok());

    // Pre-existing 0640 mode (e.g. root:srsync /etc/srsync/authorized_keys) must be preserved.
    std::fs::set_permissions(&auth_path, std::fs::Permissions::from_mode(0o640)).unwrap();
    authorize_key_in_file(&auth_path, &line2).unwrap();
    let mode_preserved = std::fs::metadata(&auth_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode_preserved, 0o640);

    // Duplicate rejected
    assert!(authorize_key_in_file(&auth_path, &line1).is_err());

    let ak = AuthorizedKeys::load_file(&auth_path, true).unwrap();
    assert_eq!(ak.len(), 2);
    assert!(ak.contains_name("alice@laptop"));
    assert_eq!(ak.lookup(&id1.fingerprint()).unwrap().name, "alice@laptop");

    // Pre-existing insecure mode 0664 is tightened when authorizing another key.
    let id3 = Identity::generate(KeyAlgorithm::Ed25519).unwrap();
    std::fs::set_permissions(&auth_path, std::fs::Permissions::from_mode(0o664)).unwrap();
    authorize_key_in_file(&auth_path, &id3.public_line("deploy")).unwrap();
    let mode_fixed = std::fs::metadata(&auth_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode_fixed, 0o644);
    assert_eq!(
        AuthorizedKeys::load_file(&auth_path, true).unwrap().len(),
        3
    );

    // World-writable fails permission check
    std::fs::set_permissions(&auth_path, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(matches!(
        AuthorizedKeys::load_file(&auth_path, true),
        Err(NetError::InsecurePermissions { .. })
    ));

    // Malformed lines are hard errors
    assert!(AuthorizedKeys::parse("only_two fields", &auth_path).is_err());
    assert!(AuthorizedKeys::parse("bad-alg SHA256:aaa bob", &auth_path).is_err());
    let dup_name = format!(
        "{line1}\n{} {} alice@laptop\n",
        id2.algorithm.pub_tag(),
        id2.fingerprint()
    );
    assert!(AuthorizedKeys::parse(&dup_name, &auth_path).is_err());
    let dup_fp = format!(
        "{line1}\n{} {} bob\n",
        id1.algorithm.pub_tag(),
        id1.fingerprint()
    );
    assert!(AuthorizedKeys::parse(&dup_fp, &auth_path).is_err());

    // known_hosts
    let kh_path = tmp.path().join("known_hosts");
    let hp = format_host_port("NAS.Example.Net", 8730);
    assert_eq!(hp, "nas.example.net:8730");
    assert_eq!(format_host_port("2001:db8::1", 8730), "[2001:db8::1]:8730");

    KnownHosts::trust_in_file(&kh_path, &hp, id1.algorithm, id1.fingerprint()).unwrap();
    // Idempotent duplicate trust
    KnownHosts::trust_in_file(&kh_path, &hp, id1.algorithm, id1.fingerprint()).unwrap();
    // Key rotation: second key for same host
    KnownHosts::trust_in_file(&kh_path, &hp, id2.algorithm, id2.fingerprint()).unwrap();

    let kh = KnownHosts::load_file(&kh_path).unwrap();
    assert_eq!(kh.lookup(&hp).unwrap().len(), 2);
    assert!(kh.hosts().contains(&hp));

    let removed = KnownHosts::forget_in_file(&kh_path, &hp).unwrap();
    assert_eq!(removed, 2);
    let kh2 = KnownHosts::load_file(&kh_path).unwrap();
    assert!(kh2.lookup(&hp).is_none());

    assert!(KnownHosts::parse("bad line", &kh_path).is_err());

    std::fs::set_permissions(&kh_path, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(KnownHosts::permission_warning(&kh_path).is_some());
}

#[test]
fn expiring_keys_are_parsed_removed_and_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("authorized_keys");
    let expired = Identity::generate(KeyAlgorithm::MlDsa65).unwrap();
    let future = Identity::generate(KeyAlgorithm::Ed25519).unwrap();
    authorize_key_in_file_with_expiry(&path, &expired.public_line("expired"), Some("2000-01-01"))
        .unwrap();
    authorize_key_in_file_with_expiry(&path, &future.public_line("future"), Some("2999-12-31"))
        .unwrap();
    let keys = AuthorizedKeys::load_file(&path, true).unwrap();
    assert!(
        keys.lookup(&expired.fingerprint())
            .unwrap()
            .is_expired_at(SystemTime::now())
    );
    assert!(
        !keys
            .lookup(&future.fingerprint())
            .unwrap()
            .is_expired_at(SystemTime::now())
    );
    assert!(
        AuthorizedKeys::parse(
            &format!("{} expires=2025-02-30", expired.public_line("bad-date")),
            &path
        )
        .is_err()
    );

    let policy = AuthorizedPolicy::new(
        Arc::new(RwLock::new(Arc::new(keys))),
        Arc::new(RwLock::new(MinIdentity::Any)),
    );
    assert!(!policy.is_trusted(&expired.fingerprint(), expired.algorithm));
    assert!(policy.is_trusted(&future.fingerprint(), future.algorithm));
    assert!(remove_key_in_file(&path, "expired").unwrap());
    assert!(!remove_key_in_file(&path, "expired").unwrap());
    assert!(
        AuthorizedKeys::load_file(&path, true)
            .unwrap()
            .lookup(&expired.fingerprint())
            .is_none()
    );
}

#[test]
fn host_trust_can_require_ml_dsa_identity() {
    let fingerprint = Identity::generate(KeyAlgorithm::Ed25519)
        .unwrap()
        .fingerprint();
    let trust = HostTrust::tofu().with_require_pq(true);
    assert!(!trust.is_trusted(&fingerprint, KeyAlgorithm::Ed25519));
    assert_eq!(trust.recorded(), Some((fingerprint, KeyAlgorithm::Ed25519)));
}

#[test]
fn daemon_minimum_identity_defaults_to_ml_dsa65() {
    assert!(MinIdentity::default().allows(KeyAlgorithm::MlDsa65));
    assert!(!MinIdentity::default().allows(KeyAlgorithm::Ed25519));
}

#[test]
fn tls_config_rejects_certificate_and_private_key_mismatch() {
    let mut identity = Identity::generate(KeyAlgorithm::MlDsa65).unwrap();
    let other = Identity::generate(KeyAlgorithm::MlDsa65).unwrap();
    identity.cert = other.cert;
    let trust = Arc::new(HostTrust::tofu());
    let tuning = TransportTuning::default();

    assert!(matches!(
        server_config(&identity, trust.clone(), &tuning),
        Err(NetError::Tls(_))
    ));
    assert!(matches!(
        client_config(&identity, trust, &tuning),
        Err(NetError::Tls(_))
    ));
}

#[tokio::test]
async fn pq_mutual_tls_quic_handshake_auth_retry_and_scan() {
    let server_id = Identity::generate(KeyAlgorithm::MlDsa65).unwrap();
    let client_id = Identity::generate(KeyAlgorithm::MlDsa65).unwrap();
    let client_ed = Identity::generate(KeyAlgorithm::Ed25519).unwrap();
    let rogue_id = Identity::generate(KeyAlgorithm::Ed25519).unwrap();

    let auth_content = format!(
        "{}\n{}\n",
        client_id.public_line("alice"),
        client_ed.public_line("bob")
    );
    let ak = AuthorizedKeys::parse(&auth_content, std::path::Path::new("mem")).unwrap();
    let ak_lock = Arc::new(RwLock::new(Arc::new(ak)));
    let min_id = Arc::new(RwLock::new(MinIdentity::Any));
    let policy = Arc::new(AuthorizedPolicy::new(ak_lock.clone(), min_id.clone()));

    let tuning = TransportTuning::default();
    let srv_cfg = server_config(&server_id, policy, &tuning).unwrap();
    let srv_ep = bind(
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        Some(srv_cfg),
    )
    .unwrap();
    let port = srv_ep.local_addr().unwrap().port();

    // Server task with QUIC Retry address validation enabled
    let srv_handle = tokio::spawn(async move {
        let mut accepted = 0u32;
        while let Some(inc) = srv_ep.accept().await {
            if !inc.remote_address_validated() {
                let _ = inc.retry();
                continue;
            }
            if let Ok(conn) = inc.await {
                accepted += 1;
                tokio::spawn(async move {
                    if let Ok((mut s, mut r)) = conn.accept_bi().await {
                        let mut buf = [0u8; 5];
                        if r.read_exact(&mut buf).await.is_ok() {
                            let _ = s.write_all(&buf).await;
                            let _ = s.shutdown().await;
                        }
                    }
                    let _ = conn.closed().await;
                });
                if accepted >= 3 {
                    break;
                }
            }
        }
    });

    // 1. Authorized ML-DSA-65 client over IPv4 to dual-stack [::] listener
    let trust = Arc::new(HostTrust::pinned_entries(vec![(
        server_id.algorithm,
        server_id.fingerprint(),
    )]));
    let peer = resolve_and_connect(
        "127.0.0.1",
        port,
        AddressFamily::V4Only,
        &client_id,
        trust.clone(),
        &tuning,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(peer.peer_fingerprint, server_id.fingerprint());
    assert_eq!(
        peer_fingerprint(&peer.connection).unwrap(),
        server_id.fingerprint()
    );
    let link = QuicLink::new(
        peer.connection,
        peer.handshake_us,
        Congestion::Cubic,
        client_id.fingerprint().to_string(),
        peer.peer_fingerprint.to_string(),
    );
    let (mut w, mut r) = link.open_bi().await.unwrap();
    w.write_all(b"hello").await.unwrap();
    w.shutdown().await.unwrap();
    let mut echo = [0u8; 5];
    r.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"hello");
    let stats = link.net_stats().unwrap();
    assert!(stats.udp_tx_bytes > 0);
    assert!(stats.streams_opened >= 1);
    link.close(0, "done");

    // 2. Authorized Ed25519 client
    let peer2 = resolve_and_connect(
        "127.0.0.1",
        port,
        AddressFamily::V4Only,
        &client_ed,
        trust.clone(),
        &tuning,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    peer2.connection.close(0u32.into(), b"done");

    // 3. Wrong host fingerprint -> HostKeyMismatch
    let wrong_trust = Arc::new(HostTrust::pinned_fingerprint(rogue_id.fingerprint()));
    let mismatch = resolve_and_connect(
        "127.0.0.1",
        port,
        AddressFamily::V4Only,
        &client_id,
        wrong_trust,
        &tuning,
        Duration::from_secs(5),
    )
    .await;
    assert!(matches!(mismatch, Err(NetError::HostKeyMismatch { .. })));

    // 4. Unauthorized client key -> server rejects with TLS alert 49 (0x131) on first read
    let unauth_peer = resolve_and_connect(
        "127.0.0.1",
        port,
        AddressFamily::V4Only,
        &rogue_id,
        trust.clone(),
        &tuning,
        Duration::from_secs(5),
    )
    .await;
    match unauth_peer {
        Ok(p) => {
            let link = QuicLink::new(p.connection, 0, Congestion::Cubic, "".into(), "".into());
            let res = async {
                let (mut w, mut r) = link.open_bi().await?;
                w.write_all(b"x").await?;
                let mut b = [0u8; 1];
                r.read_exact(&mut b).await
            }
            .await;
            let err = res.unwrap_err();
            assert!(is_unauthorized_io_error(&err), "expected 0x131, got {err}");
        }
        Err(_) => {
            // Also acceptable if handshake failed immediately
        }
    }

    // 5. scan_host works even without authorization
    let (scanned_alg, scanned_fp) = scan_host(
        "127.0.0.1",
        port,
        AddressFamily::V4Only,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(scanned_alg, KeyAlgorithm::MlDsa65);
    assert_eq!(scanned_fp, server_id.fingerprint());

    // 6. Enforce min_identity = MlDsa65 rejects Ed25519
    *min_id.write().unwrap() = MinIdentity::MlDsa65;
    let ed_check = AuthorizedPolicy::new(ak_lock, min_id);
    assert!(!ed_check.is_trusted(&client_ed.fingerprint(), KeyAlgorithm::Ed25519));
    assert!(ed_check.is_trusted(&client_id.fingerprint(), KeyAlgorithm::MlDsa65));

    // 7. PinSet, Congestion::Bbr, and TLS 1.2 verifier rejection
    let pin = PinSet(vec![server_id.fingerprint().0]);
    assert!(pin.is_trusted(&server_id.fingerprint(), KeyAlgorithm::MlDsa65));
    assert!(!pin.is_trusted(&rogue_id.fingerprint(), KeyAlgorithm::Ed25519));
    let bbr_tuning = TransportTuning {
        congestion: Congestion::Bbr,
        ..TransportTuning::default()
    };
    let _ = transport_config(&bbr_tuning);
    assert_eq!(Congestion::Bbr.as_str(), "bbr");
    let provider = crypto_provider();
    let verifier = PinnedVerifier::new(Arc::new(pin), &provider);
    use rustls::client::danger::ServerCertVerifier;
    use rustls::server::danger::ClientCertVerifier;
    assert!(!ServerCertVerifier::supported_verify_schemes(verifier.as_ref()).is_empty());
    assert!(!ClientCertVerifier::supported_verify_schemes(verifier.as_ref()).is_empty());
    assert!(ClientCertVerifier::root_hint_subjects(verifier.as_ref()).is_empty());

    // 8. Close by connecting one last authorized session (with BBR) and exercise reset/stop
    let peer_last = resolve_and_connect(
        "127.0.0.1",
        port,
        AddressFamily::Any,
        &client_id,
        trust,
        &bbr_tuning,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let link_last = QuicLink::new(
        peer_last.connection,
        peer_last.handshake_us,
        Congestion::Bbr,
        client_id.fingerprint().to_string(),
        peer_last.peer_fingerprint.to_string(),
    );
    link_last.record_concurrent(4);
    let (mut w_last, mut r_last) = link_last.open_bi().await.unwrap();
    w_last.reset(1);
    r_last.stop(1);
    link_last.close(0, "done");
    let _ = tokio::time::timeout(Duration::from_secs(2), srv_handle).await;
    let _ = Ipv4Addr::LOCALHOST;
}
