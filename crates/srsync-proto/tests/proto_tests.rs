use std::io::Cursor;

use proptest::prelude::*;
use srsync_proto::*;

#[test]
fn frame_roundtrip_all_message_types() {
    let mut buf = Vec::new();
    let ctrl = Control::Hello(Box::new(Hello {
        protocol: PROTOCOL_VERSION,
        min_protocol: MIN_PROTOCOL,
        software: "srsync 0.1.0".into(),
        caps: caps::ALL_V1,
        direction: Direction::Push,
        module: "backup".into(),
        paths: vec![RemotePath {
            path: b"photos/2026".to_vec(),
            trailing_slash: true,
        }],
        options: SessionOptions::default(),
        event_level: EventLevel::Progress,
    }));
    write_frame(&mut buf, &ctrl).unwrap();
    let mut cursor = Cursor::new(&buf);
    let mut scratch = Vec::new();
    let decoded: Control = read_frame(&mut cursor, &mut scratch).unwrap().unwrap();
    match decoded {
        Control::Hello(h) => {
            assert_eq!(h.module, "backup");
            assert_eq!(h.paths[0].path, b"photos/2026");
            assert!(h.paths[0].trailing_slash);
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert!(
        read_frame::<_, Control>(&mut cursor, &mut scratch)
            .unwrap()
            .is_none()
    );
}

#[test]
fn frame_limits_and_truncation() {
    // Oversized write rejected
    let huge = vec![0u8; MAX_FRAME + 10];
    let mut out = Vec::new();
    let err = write_frame(&mut out, &huge).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    // Oversized read rejected before allocation
    let mut wire = ((MAX_FRAME + 1) as u32).to_le_bytes().to_vec();
    let mut scratch = Vec::new();
    let err = read_frame::<_, Vec<u8>>(&mut Cursor::new(&wire), &mut scratch).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(scratch.is_empty());

    // Partial length header -> UnexpectedEof
    wire = vec![1, 2];
    let err = read_frame::<_, u32>(&mut Cursor::new(&wire), &mut scratch).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);

    // Truncated body -> UnexpectedEof
    let mut trunc = 10u32.to_le_bytes().to_vec();
    trunc.extend_from_slice(&[1, 2, 3]);
    let err = read_frame::<_, Vec<u8>>(&mut Cursor::new(&trunc), &mut scratch).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn async_frame_roundtrip_and_errors() {
    let (mut w, mut r) = tokio::io::duplex(4096);
    let msg = Control::ListModules;
    write_frame_async(&mut w, &msg).await.unwrap();
    let msg2 = Control::Modules(vec![ModuleInfo {
        name: "media".into(),
        comment: "Shared".into(),
        read_only: true,
    }]);
    write_frame_async(&mut w, &msg2).await.unwrap();
    drop(w);

    let mut scratch = Vec::new();
    let d1: Control = read_frame_async(&mut r, &mut scratch)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(d1, Control::ListModules));
    let d2: Control = read_frame_async(&mut r, &mut scratch)
        .await
        .unwrap()
        .unwrap();
    match d2 {
        Control::Modules(m) => assert_eq!(m.len(), 1),
        other => panic!("unexpected {other:?}"),
    }
    assert!(
        read_frame_async::<_, Control>(&mut r, &mut scratch)
            .await
            .unwrap()
            .is_none()
    );

    // Oversized async write
    let (mut w2, mut r2) = tokio::io::duplex(64);
    let big = vec![0u8; MAX_FRAME + 1];
    assert!(write_frame_async(&mut w2, &big).await.is_err());

    // Oversized async read
    use tokio::io::AsyncWriteExt;
    w2.write_all(&((MAX_FRAME + 5) as u32).to_le_bytes())
        .await
        .unwrap();
    drop(w2);
    assert!(
        read_frame_async::<_, Vec<u8>>(&mut r2, &mut scratch)
            .await
            .is_err()
    );

    // Truncated async header
    let (mut w3, mut r3) = tokio::io::duplex(64);
    w3.write_all(&[1, 2]).await.unwrap();
    drop(w3);
    assert_eq!(
        read_frame_async::<_, u32>(&mut r3, &mut scratch)
            .await
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::UnexpectedEof
    );
}

#[test]
fn validate_names_paths_modules_chunks() {
    assert!(validate_name(b"hello.txt").is_ok());
    assert!(validate_name(b"").is_err());
    assert!(validate_name(b".").is_err());
    assert!(validate_name(b"..").is_err());
    assert!(validate_name(b"a/b").is_err());
    assert!(validate_name(b"a\0b").is_err());
    assert!(validate_name(&vec![b'a'; MAX_NAME]).is_ok());
    assert!(validate_name(&vec![b'a'; MAX_NAME + 1]).is_err());

    assert!(split_relative(b"").unwrap().is_empty());
    assert_eq!(
        split_relative(b"a/b/c").unwrap(),
        vec![&b"a"[..], b"b", b"c"]
    );
    assert!(split_relative(b"/a").is_err());
    assert!(split_relative(b"a/").is_err());
    assert!(split_relative(b"a//b").is_err());
    assert!(split_relative(b"a/./b").is_err());
    assert!(split_relative(b"a/../b").is_err());
    let deep = vec!["a"; MAX_DEPTH + 1].join("/");
    assert!(split_relative(deep.as_bytes()).is_err());

    assert_eq!(validate_module_name(b"backup").unwrap(), "backup");
    assert_eq!(validate_module_name(b"0_mod-a.1").unwrap(), "0_mod-a.1");
    assert!(validate_module_name(b"").is_err());
    assert!(validate_module_name(b".hidden").is_err());
    assert!(validate_module_name(b"-dash").is_err());
    assert!(validate_module_name(b"a/b").is_err());
    assert!(validate_module_name(&[b'a'; 65]).is_err());

    assert_eq!(
        ChunkParams::for_size(0),
        ChunkParams {
            min: 4096,
            avg: 16384,
            max: 65536
        }
    );
    assert_eq!(
        ChunkParams::for_size(128 << 20),
        ChunkParams {
            min: 4096,
            avg: 16384,
            max: 65536
        }
    );
    assert_eq!(
        ChunkParams::for_size(1 << 30),
        ChunkParams {
            min: 32768,
            avg: 131072,
            max: 524288
        }
    );
    assert_eq!(
        ChunkParams::for_size(8 << 30),
        ChunkParams {
            min: 262144,
            avg: 1048576,
            max: 4194304
        }
    );
    assert!(validate_chunk_params(ChunkParams::for_size(1 << 20)).is_ok());
    assert!(
        validate_chunk_params(ChunkParams {
            min: 512,
            avg: 4096,
            max: 16384
        })
        .is_err()
    );
    assert!(
        validate_chunk_params(ChunkParams {
            min: 8192,
            avg: 4096,
            max: 16384
        })
        .is_err()
    );
    assert!(
        validate_chunk_params(ChunkParams {
            min: 4096,
            avg: 16384,
            max: MAX_CHUNK_SIZE + 1
        })
        .is_err()
    );
}

#[test]
fn item_change_formatting_and_timestamp() {
    let ts1 = Timestamp {
        secs: 100,
        nanos: 500,
    };
    let ts2 = Timestamp {
        secs: 100,
        nanos: 700,
    };
    assert_eq!(ts1.diff_ns(ts2), 200);
    assert_eq!(ts2.diff_ns(ts1), 200);

    let new_file = ItemChange {
        sent: true,
        new_entry: true,
        ..Default::default()
    };
    assert_eq!(new_file.format_prefix(EntryKind::File, true), "<f+++++++++");
    assert_eq!(
        new_file.format_prefix(EntryKind::File, false),
        ">f+++++++++"
    );

    let upd = ItemChange {
        sent: true,
        size: true,
        time: true,
        ..Default::default()
    };
    assert_eq!(upd.format_prefix(EntryKind::File, true), "<f.st......");

    let dir_t = ItemChange {
        time: true,
        ..Default::default()
    };
    assert_eq!(dir_t.format_prefix(EntryKind::Dir, true), ".d..t......");

    let link = ItemChange {
        local_change: true,
        new_entry: true,
        ..Default::default()
    };
    assert_eq!(link.format_prefix(EntryKind::Symlink, true), "cL+++++++++");

    let hl = ItemChange {
        hard_link: true,
        perms: true,
        owner: true,
        group: true,
        xattrs: true,
        checksum: true,
        ..Default::default()
    };
    assert_eq!(hl.format_prefix(EntryKind::File, true), "hfc..pog..x");

    let spec = ItemChange::default();
    assert_eq!(spec.format_prefix(EntryKind::Special, true), ".S.........");
}

#[test]
fn derived_stats_formulas() {
    let mut sender = SideStats {
        host: HostInfo::current(),
        ..Default::default()
    };
    assert!(sender.host.cpus >= 1);
    sender.scan.bytes = 100 * (1 << 20); // 100 MiB
    sender.transfer.compressed_bytes = 5 * (1 << 20);
    sender.phases.transfer_us = 2_000_000;

    let mut receiver = SideStats::default();
    receiver.transfer.logical_bytes = 20 * (1 << 20);
    receiver.transfer.matched_bytes = 10 * (1 << 20);
    receiver.transfer.literal_bytes = 10 * (1 << 20);
    receiver.phases.transfer_us = 2_000_000;

    let net = NetStats {
        udp_tx_bytes: 5 * (1 << 20),
        udp_rx_bytes: 1 << 20,
        sent_packets: 1000,
        lost_packets: 10,
        ..Default::default()
    };

    let d = compute_derived(&sender, &receiver, Some(&net), 2_000_000);
    assert_eq!(d.total_size, 100 * (1 << 20));
    assert_eq!(d.wire_bytes, 6 * (1 << 20));
    assert!((d.speedup - (100.0 / 6.0)).abs() < 0.01);
    assert!((d.transfer_speedup - (20.0 / 6.0)).abs() < 0.01);
    assert!((d.delta_ratio - 0.5).abs() < 0.001);
    assert!((d.compression_ratio - 2.0).abs() < 0.001);
    assert!((d.loss_rate - 0.01).abs() < 0.0001);
    assert!(d.time_saved_s.is_some());
    assert!(d.naive_time_s.is_some());

    // Local copy (no net)
    receiver.disk.write_bytes = 10 * (1 << 20);
    let d_local = compute_derived(&sender, &receiver, None, 500_000);
    assert_eq!(d_local.wire_bytes, 10 * (1 << 20));
    assert_eq!(d_local.loss_rate, 0.0);

    // Zero case
    let d_zero = compute_derived(&SideStats::default(), &SideStats::default(), None, 0);
    assert_eq!(d_zero.speedup, 1.0);
    assert!(d_zero.time_saved_s.is_none());
}

proptest! {
    #[test]
    fn frame_decoder_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let mut cursor = Cursor::new(&data);
        let mut scratch = Vec::new();
        let _ = read_frame::<_, Control>(&mut cursor, &mut scratch);
        assert!(scratch.capacity() <= MAX_FRAME * 2);
        let mut cursor2 = Cursor::new(&data);
        let _ = read_frame::<_, ListFrame>(&mut cursor2, &mut scratch);
        let mut cursor3 = Cursor::new(&data);
        let _ = read_frame::<_, TransferFrame>(&mut cursor3, &mut scratch);
    }

    #[test]
    fn split_relative_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = split_relative(&data);
    }
}
