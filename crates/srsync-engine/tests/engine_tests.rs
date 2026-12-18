#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use srsync_engine::bridge::{
    ChannelReader, ChannelWriter, PUMP_QUEUE, PUMP_SLAB, RateLimiter, pump_in, pump_out,
};
use srsync_engine::compress::should_compress_name;
use srsync_engine::metered::{MeteredReceiver, MeteredSender, StageMeter};
use srsync_engine::*;
use srsync_fs::{SafeRoot, platform};
use srsync_proto::{
    CompareMode, Event, EventLevel, FilterAction, FilterRule, Link, NetStats, SessionOptions,
    SideStats, StageStats,
};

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

fn assert_no_temp_files(dir: &Path) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let bytes = std::os::unix::ffi::OsStrExt::as_bytes(name.as_os_str());
        assert!(
            !srsync_fs::is_temp_name(bytes),
            "leftover temp file: {:?}",
            entry.path()
        );
        if entry.file_type().unwrap().is_dir() {
            assert_no_temp_files(&entry.path());
        }
    }
}

async fn sync_dirs(
    src: &Path,
    src_trailing: bool,
    dst: &Path,
    dst_trailing: bool,
    opts: SessionOptions,
    protect_root: bool,
) -> Result<(SideStats, SideStats), EngineError> {
    sync_dirs_with_policy(
        src,
        src_trailing,
        dst,
        dst_trailing,
        opts,
        protect_root,
        Arc::new(ReceivePolicy::default()),
    )
    .await
}

async fn sync_dirs_with_policy(
    src: &Path,
    src_trailing: bool,
    dst: &Path,
    dst_trailing: bool,
    opts: SessionOptions,
    protect_root: bool,
    receive_policy: Arc<ReceivePolicy>,
) -> Result<(SideStats, SideStats), EngineError> {
    sync_dirs_impl(
        src,
        src_trailing,
        dst,
        dst_trailing,
        opts,
        protect_root,
        receive_policy,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn sync_dirs_impl(
    src: &Path,
    src_trailing: bool,
    dst: &Path,
    dst_trailing: bool,
    opts: SessionOptions,
    protect_root: bool,
    receive_policy: Arc<ReceivePolicy>,
    local_copy_enabled: bool,
) -> Result<(SideStats, SideStats), EngineError> {
    let (src_root, src_rel) = if src_trailing {
        (Arc::new(SafeRoot::open(src).unwrap()), Vec::new())
    } else {
        (
            Arc::new(SafeRoot::open(src.parent().unwrap()).unwrap()),
            src.file_name().unwrap().as_encoded_bytes().to_vec(),
        )
    };
    let (dst_root, dst_rel) = if dst_trailing && dst.is_dir() {
        (Arc::new(SafeRoot::open(dst).unwrap()), Vec::new())
    } else {
        (
            Arc::new(SafeRoot::open(dst.parent().unwrap()).unwrap()),
            dst.file_name().unwrap().as_encoded_bytes().to_vec(),
        )
    };

    let (sink, mut rx) = EventSink::new(EventLevel::Debug);
    let drain = tokio::spawn(async move {
        let mut count = 0usize;
        while rx.recv().await.is_some() {
            count += 1;
        }
        count
    });
    let res = run_local_sync_with_policy(
        vec![SourceSpec {
            root: src_root,
            path: src_rel,
            trailing_slash: src_trailing,
        }],
        DestSpec {
            root: dst_root,
            path: dst_rel,
            trailing_slash: dst_trailing,
            protect_root,
        },
        Arc::new(opts),
        platform(),
        sink,
        CancellationToken::new(),
        EngineTuning {
            local_copy_enabled,
            ..EngineTuning::default()
        },
        receive_policy,
    )
    .await;
    let _ = drain.await;
    res
}

async fn sync_to_dest_spec(
    src: &Path,
    dest: DestSpec,
    options: SessionOptions,
    receive_policy: ReceivePolicy,
    cancel: CancellationToken,
) -> Result<(SideStats, SideStats), EngineError> {
    let (sink, mut rx) = EventSink::new(EventLevel::Debug);
    let drain = tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let result = run_local_sync_with_policy(
        vec![SourceSpec {
            root: Arc::new(SafeRoot::open(src).unwrap()),
            path: Vec::new(),
            trailing_slash: true,
        }],
        dest,
        Arc::new(options),
        platform(),
        sink,
        cancel,
        EngineTuning {
            local_copy_enabled: false,
            ..EngineTuning::default()
        },
        Arc::new(receive_policy),
    )
    .await;
    let _ = drain.await;
    result
}

/// Linux-only: macOS has no xattr namespaces, so the `user` namespace admits every name there.
#[cfg(target_os = "linux")]
#[test]
fn receive_policy_masks_setid_and_filters_xattr_namespaces() {
    let policy = ReceivePolicy::default();
    let mut entry = srsync_proto::Entry {
        name: b"file".to_vec(),
        kind: srsync_proto::EntryKind::File,
        size: 0,
        mtime: srsync_proto::Timestamp::default(),
        mode: 0o6755,
        uid: 0,
        gid: 0,
        extra: Some(Box::new(srsync_proto::EntryExtra {
            xattrs: vec![
                (b"user.note".to_vec(), b"ok".to_vec()),
                (b"security.capability".to_vec(), b"blocked".to_vec()),
            ],
            ..Default::default()
        })),
    };
    assert!(policy.sanitize_entry(&mut entry));
    assert_eq!(entry.mode, 0o755);
    assert_eq!(entry.extra.as_ref().map(|x| x.xattrs.len()), Some(1));
    assert!(policy.xattr_allowed(b"user.note"));
    assert!(!policy.xattr_allowed(b"userland.note"));

    let allow_suid = ReceivePolicy {
        allow_suid: true,
        xattr_namespaces: None,
        ..ReceivePolicy::default()
    };
    let mut privileged = srsync_proto::Entry {
        mode: 0o4755,
        ..entry.clone()
    };
    assert!(!allow_suid.sanitize_entry(&mut privileged));
    assert_eq!(privileged.mode, 0o4755);
    assert!(allow_suid.xattr_allowed(b"security.capability"));
}

#[test]
fn safe_symlink_policy_resolves_relative_to_link_parent() {
    let policy = ReceivePolicy {
        symlinks: SymlinkPolicy::Safe,
        ..ReceivePolicy::default()
    };
    assert!(policy.symlink_is_safe(b"../sibling", b"dir/link"));
    assert!(!policy.symlink_is_safe(b"../../escape", b"dir/link"));
    assert!(!policy.symlink_is_safe(b"/etc/passwd", b"dir/link"));
}

#[tokio::test]
async fn append_only_skips_overwrite_and_delete() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir(&src).unwrap();
    fs::create_dir(&dst).unwrap();
    fs::write(src.join("existing"), b"new").unwrap();
    fs::write(dst.join("existing"), b"old").unwrap();
    fs::write(dst.join("unmatched"), b"keep").unwrap();
    let policy = ReceivePolicy {
        append_only: true,
        ..ReceivePolicy::default()
    };
    let options = SessionOptions {
        recursive: true,
        delete: true,
        ..SessionOptions::default()
    };
    sync_dirs_with_policy(&src, true, &dst, true, options, false, Arc::new(policy))
        .await
        .unwrap();
    assert_eq!(fs::read(dst.join("existing")).unwrap(), b"old");
    assert_eq!(fs::read(dst.join("unmatched")).unwrap(), b"keep");
}

#[tokio::test]
async fn max_file_size_skips_oversized_source() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir(&src).unwrap();
    fs::create_dir(&dst).unwrap();
    fs::write(src.join("large"), b"12345").unwrap();
    let policy = ReceivePolicy {
        max_file_size: Some(4),
        ..ReceivePolicy::default()
    };
    sync_dirs_with_policy(
        &src,
        true,
        &dst,
        true,
        SessionOptions {
            recursive: true,
            ..SessionOptions::default()
        },
        false,
        Arc::new(policy),
    )
    .await
    .unwrap();
    assert!(!dst.join("large").exists());
}

#[tokio::test]
async fn max_partial_age_removes_expired_orphan_partials() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir(&src).unwrap();
    fs::create_dir(&dst).unwrap();
    let partial = dst.join(".orphan.srsync-partial");
    fs::write(&partial, b"stale").unwrap();
    fs::File::options()
        .write(true)
        .open(&partial)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1))
        .unwrap();
    let policy = ReceivePolicy {
        max_partial_age: Some(std::time::Duration::from_secs(60)),
        ..ReceivePolicy::default()
    };
    sync_dirs_with_policy(
        &src,
        true,
        &dst,
        true,
        SessionOptions {
            recursive: true,
            ..SessionOptions::default()
        },
        false,
        Arc::new(policy),
    )
    .await
    .unwrap();
    assert!(!partial.exists());
}

#[tokio::test]
async fn safe_links_skip_links_that_escape_destination() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir(&src).unwrap();
    fs::create_dir(&dst).unwrap();
    symlink("../escape", src.join("link")).unwrap();
    let policy = ReceivePolicy {
        symlinks: SymlinkPolicy::Safe,
        ..ReceivePolicy::default()
    };
    sync_dirs_with_policy(
        &src,
        true,
        &dst,
        true,
        SessionOptions {
            recursive: true,
            ..SessionOptions::default()
        },
        false,
        Arc::new(policy),
    )
    .await
    .unwrap();
    assert!(!dst.join("link").exists());
    assert!(fs::symlink_metadata(dst.join("link")).is_err());
}

#[tokio::test]
async fn receiver_rejects_symlinked_destination_and_missing_parents() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let outside = tmp.path().join("outside");
    fs::create_dir(&src).unwrap();
    fs::create_dir(&outside).unwrap();
    symlink(&outside, tmp.path().join("link")).unwrap();

    let symlink_dest = DestSpec {
        root: Arc::new(SafeRoot::open(tmp.path()).unwrap()),
        path: b"link/child".to_vec(),
        trailing_slash: true,
        protect_root: false,
    };
    let err = sync_to_dest_spec(
        &src,
        symlink_dest,
        SessionOptions::default(),
        ReceivePolicy::default(),
        CancellationToken::new(),
    )
    .await
    .err()
    .unwrap();
    assert!(
        matches!(err, EngineError::PathError(message) if message.contains("symbolic links are not followed"))
    );

    let missing_dest = DestSpec {
        root: Arc::new(SafeRoot::open(tmp.path()).unwrap()),
        path: b"missing/nested/destination".to_vec(),
        trailing_slash: true,
        protect_root: false,
    };
    let err = sync_to_dest_spec(
        &src,
        missing_dest,
        SessionOptions::default(),
        ReceivePolicy::default(),
        CancellationToken::new(),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(err, EngineError::PathError(message) if message.contains("use --mkpath")));
    assert!(!tmp.path().join("missing").exists());

    fs::write(tmp.path().join("not-a-directory"), b"content").unwrap();
    let file_parent_dest = DestSpec {
        root: Arc::new(SafeRoot::open(tmp.path()).unwrap()),
        path: b"not-a-directory/child".to_vec(),
        trailing_slash: false,
        protect_root: false,
    };
    let err = sync_to_dest_spec(
        &src,
        file_parent_dest,
        SessionOptions::default(),
        ReceivePolicy::default(),
        CancellationToken::new(),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(err, EngineError::PathError(_)));
}

#[tokio::test]
async fn receiver_mkpath_and_destination_directory_trailing_slash_cases() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("payload"), b"copied").unwrap();

    let nested_dest = DestSpec {
        root: Arc::new(SafeRoot::open(tmp.path()).unwrap()),
        path: b"created/parents/destination".to_vec(),
        trailing_slash: true,
        protect_root: false,
    };
    sync_to_dest_spec(
        &src,
        nested_dest,
        SessionOptions {
            mkpath: true,
            ..SessionOptions::default()
        },
        ReceivePolicy::default(),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(
        fs::read(tmp.path().join("created/parents/destination/payload")).unwrap(),
        b"copied"
    );

    let existing = tmp.path().join("existing");
    fs::create_dir(&existing).unwrap();
    let existing_dest = DestSpec {
        root: Arc::new(SafeRoot::open(tmp.path()).unwrap()),
        path: b"existing".to_vec(),
        trailing_slash: false,
        protect_root: false,
    };
    sync_to_dest_spec(
        &src,
        existing_dest,
        SessionOptions::default(),
        ReceivePolicy::default(),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(fs::read(existing.join("payload")).unwrap(), b"copied");

    let new_dir_dest = DestSpec {
        root: Arc::new(SafeRoot::open(tmp.path()).unwrap()),
        path: b"new-directory".to_vec(),
        trailing_slash: false,
        protect_root: false,
    };
    sync_to_dest_spec(
        &src,
        new_dir_dest,
        SessionOptions::default(),
        ReceivePolicy::default(),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(
        fs::read(tmp.path().join("new-directory/payload")).unwrap(),
        b"copied"
    );
}

#[tokio::test]
async fn sender_handles_file_operands_and_reports_missing_sources() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("single-file.bin");
    let destination = tmp.path().join("destination");
    fs::create_dir(&destination).unwrap();
    fs::write(&source, b"single file operand").unwrap();

    sync_dirs(
        &source,
        false,
        &destination,
        true,
        SessionOptions::default(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        fs::read(destination.join("single-file.bin")).unwrap(),
        b"single file operand"
    );

    let missing = tmp.path().join("does-not-exist");
    let error = sync_dirs(
        &missing,
        false,
        &destination,
        true,
        SessionOptions::default(),
        false,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(error, EngineError::Protocol(_)),
        "unexpected missing-source error: {error:?}"
    );
}

#[tokio::test]
async fn sender_recurses_into_explicit_directory_operand_without_trailing_slash() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("collection");
    let destination = tmp.path().join("destination");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&destination).unwrap();
    fs::create_dir(source.join("nested")).unwrap();
    fs::write(source.join("keep.txt"), b"included").unwrap();
    fs::write(source.join("ignored.o"), b"excluded").unwrap();
    fs::write(source.join("nested/payload"), b"recursive").unwrap();

    sync_dirs(
        &source,
        false,
        &destination,
        true,
        SessionOptions {
            recursive: true,
            filters: vec![srsync_proto::FilterRule {
                action: srsync_proto::FilterAction::Exclude,
                pattern: b"*.o".to_vec(),
            }],
            ..SessionOptions::default()
        },
        false,
    )
    .await
    .unwrap();

    assert_eq!(
        fs::read(destination.join("collection/keep.txt")).unwrap(),
        b"included"
    );
    assert_eq!(
        fs::read(destination.join("collection/nested/payload")).unwrap(),
        b"recursive"
    );
    assert!(!destination.join("collection/ignored.o").exists());
}

#[tokio::test]
async fn sender_lists_contents_of_directory_entry_with_trailing_slash() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("collection");
    let destination = tmp.path().join("destination");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&destination).unwrap();
    fs::write(source.join("payload"), b"directory contents").unwrap();

    let (events, mut event_rx) = EventSink::new(EventLevel::Debug);
    let drain = tokio::spawn(async move { while event_rx.recv().await.is_some() {} });
    run_local_sync_with_policy(
        vec![SourceSpec {
            root: Arc::new(SafeRoot::open(tmp.path()).unwrap()),
            path: b"collection".to_vec(),
            trailing_slash: true,
        }],
        DestSpec {
            root: Arc::new(SafeRoot::open(&destination).unwrap()),
            path: Vec::new(),
            trailing_slash: true,
            protect_root: false,
        },
        Arc::new(SessionOptions::default()),
        platform(),
        events,
        CancellationToken::new(),
        EngineTuning::default(),
        Arc::new(ReceivePolicy::default()),
    )
    .await
    .unwrap();
    drain.await.unwrap();

    assert_eq!(
        fs::read(destination.join("payload")).unwrap(),
        b"directory contents"
    );
    assert!(!destination.join("collection").exists());
}

#[tokio::test]
async fn receiver_refuses_symlinks_and_applies_forced_owner_ids() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir(&src).unwrap();
    fs::create_dir(&dst).unwrap();
    fs::write(src.join("file"), b"data").unwrap();
    symlink("file", src.join("link")).unwrap();
    let source_meta = fs::metadata(src.join("file")).unwrap();
    let policy = ReceivePolicy {
        force_uid: Some(source_meta.uid()),
        force_gid: Some(source_meta.gid()),
        symlinks: SymlinkPolicy::Refuse,
        ..ReceivePolicy::default()
    };
    sync_dirs_with_policy(
        &src,
        true,
        &dst,
        true,
        SessionOptions {
            preserve: srsync_proto::Preserve {
                owner: true,
                group: true,
                links: true,
                ..Default::default()
            },
            ..SessionOptions::default()
        },
        false,
        Arc::new(policy),
    )
    .await
    .unwrap();
    assert_eq!(fs::read(dst.join("file")).unwrap(), b"data");
    assert!(fs::symlink_metadata(dst.join("link")).is_err());
    let dest_meta = fs::metadata(dst.join("file")).unwrap();
    assert_eq!(dest_meta.uid(), source_meta.uid());
    assert_eq!(dest_meta.gid(), source_meta.gid());
}

#[tokio::test]
async fn receiver_keeps_safe_relative_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir(&src).unwrap();
    fs::create_dir(&dst).unwrap();
    fs::write(src.join("target"), b"link target").unwrap();
    symlink("target", src.join("safe-link")).unwrap();

    sync_dirs_with_policy(
        &src,
        true,
        &dst,
        true,
        SessionOptions {
            preserve: srsync_proto::Preserve {
                links: true,
                ..Default::default()
            },
            ..SessionOptions::default()
        },
        false,
        Arc::new(ReceivePolicy {
            symlinks: SymlinkPolicy::Safe,
            ..ReceivePolicy::default()
        }),
    )
    .await
    .unwrap();

    assert_eq!(fs::read(dst.join("target")).unwrap(), b"link target");
    assert_eq!(
        fs::read_link(dst.join("safe-link")).unwrap(),
        Path::new("target")
    );
}

#[tokio::test]
async fn receiver_cancellation_returns_canceled_error() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir(&src).unwrap();
    fs::create_dir(&dst).unwrap();
    let cancel = CancellationToken::new();
    cancel.cancel();

    let err = sync_to_dest_spec(
        &src,
        DestSpec {
            root: Arc::new(SafeRoot::open(&dst).unwrap()),
            path: Vec::new(),
            trailing_slash: true,
            protect_root: false,
        },
        SessionOptions::default(),
        ReceivePolicy::default(),
        cancel,
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(err, EngineError::Canceled));
}

#[tokio::test]
async fn receiver_directory_fd_cache_evicts_entries_for_wide_tree() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir(&src).unwrap();
    fs::create_dir(&dst).unwrap();
    for index in 0..300 {
        let directory = src.join(format!("dir-{index:03}"));
        fs::create_dir(&directory).unwrap();
        fs::write(directory.join("file"), index.to_string()).unwrap();
    }

    sync_dirs(
        &src,
        true,
        &dst,
        true,
        SessionOptions {
            recursive: true,
            ..SessionOptions::default()
        },
        false,
    )
    .await
    .unwrap();

    assert_eq!(fs::read(dst.join("dir-000/file")).unwrap(), b"0");
    assert_eq!(fs::read(dst.join("dir-299/file")).unwrap(), b"299");
}

#[tokio::test]
async fn receiver_recreates_hard_link_groups() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir(&src).unwrap();
    fs::create_dir(&dst).unwrap();
    fs::create_dir(src.join("nested")).unwrap();
    fs::write(src.join("nested/original"), b"shared contents").unwrap();
    fs::hard_link(src.join("nested/original"), src.join("nested/alias")).unwrap();

    let (sink, mut rx) = EventSink::new(EventLevel::Debug);
    let drain = tokio::spawn(async move {
        let mut events = Vec::new();
        while let Some(event) = rx.recv().await {
            events.push(event);
        }
        events
    });
    run_local_sync_with_policy(
        vec![SourceSpec {
            root: Arc::new(SafeRoot::open(&src).unwrap()),
            path: Vec::new(),
            trailing_slash: true,
        }],
        DestSpec {
            root: Arc::new(SafeRoot::open(&dst).unwrap()),
            path: Vec::new(),
            trailing_slash: true,
            protect_root: false,
        },
        Arc::new(SessionOptions {
            preserve: srsync_proto::Preserve {
                hard_links: true,
                ..Default::default()
            },
            ..SessionOptions::default()
        }),
        platform(),
        sink,
        CancellationToken::new(),
        EngineTuning::default(),
        Arc::new(ReceivePolicy::default()),
    )
    .await
    .unwrap();
    let events = drain.await.unwrap();
    assert!(events.iter().any(|event| matches!(
        event,
        Event::Item(item) if item.change.hard_link
    )));

    let original = fs::metadata(dst.join("nested/original")).unwrap();
    let alias = fs::metadata(dst.join("nested/alias")).unwrap();
    assert_eq!(original.ino(), alias.ino());
    assert_eq!(
        fs::read(dst.join("nested/alias")).unwrap(),
        b"shared contents"
    );
}

#[tokio::test]
async fn scenario_basic_idempotent_trailing_slash_and_rename() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(src.join("sub/deep")).unwrap();
    fs::create_dir_all(&dst).unwrap();

    fs::write(src.join("a.txt"), b"hello world").unwrap();
    fs::write(src.join("sub/b.bin"), pseudo_bytes(100_000, 1)).unwrap();
    fs::write(src.join("sub/deep/empty"), b"").unwrap();
    symlink("a.txt", src.join("link_a")).unwrap();

    // 1. Initial sync (src/ -> dst/)
    let (s1, r1) = sync_dirs(&src, true, &dst, true, SessionOptions::default(), false)
        .await
        .unwrap();
    assert_eq!(s1.scan.files, 3);
    assert_eq!(r1.transfer.files, 3);
    assert_eq!(
        r1.transfer.matched_bytes + r1.transfer.literal_bytes,
        r1.transfer.logical_bytes
    );
    assert_eq!(fs::read(dst.join("a.txt")).unwrap(), b"hello world");
    assert_eq!(
        fs::read(dst.join("sub/b.bin")).unwrap(),
        fs::read(src.join("sub/b.bin")).unwrap()
    );
    assert_eq!(
        fs::read_link(dst.join("link_a")).unwrap().to_str().unwrap(),
        "a.txt"
    );
    assert_no_temp_files(&dst);

    // 2. Immediate second run transfers ZERO file bytes
    let (_s2, r2) = sync_dirs(&src, true, &dst, true, SessionOptions::default(), false)
        .await
        .unwrap();
    assert_eq!(r2.transfer.files, 0);
    assert_eq!(r2.transfer.logical_bytes, 0);
    assert_eq!(r2.decisions.up_to_date_files, 3);

    // 3. Without trailing slash: src -> dst2/ creates dst2/src/...
    let dst2 = tmp.path().join("dst2");
    fs::create_dir_all(&dst2).unwrap();
    sync_dirs(&src, false, &dst2, true, SessionOptions::default(), false)
        .await
        .unwrap();
    assert_eq!(fs::read(dst2.join("src/a.txt")).unwrap(), b"hello world");

    // 4. Single file rename: a.txt -> renamed.txt (new and overwrite existing)
    let renamed = tmp.path().join("renamed.txt");
    sync_dirs(
        &src.join("a.txt"),
        false,
        &renamed,
        false,
        SessionOptions::default(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(fs::read(&renamed).unwrap(), b"hello world");

    fs::write(src.join("a.txt"), b"updated hello").unwrap();
    sync_dirs(
        &src.join("a.txt"),
        false,
        &renamed,
        false,
        SessionOptions::default(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(fs::read(&renamed).unwrap(), b"updated hello");

    // 5. Missing destination dir with trailing slash created automatically
    let new_dst = tmp.path().join("brand_new_dst");
    sync_dirs(&src, true, &new_dst, true, SessionOptions::default(), false)
        .await
        .unwrap();
    assert!(new_dst.join("a.txt").exists());

    // 6. Missing destination dir WITHOUT trailing slash created automatically for dir source
    let new_dst2 = tmp.path().join("brand_new_dst2");
    sync_dirs(
        &src,
        true,
        &new_dst2,
        false,
        SessionOptions::default(),
        false,
    )
    .await
    .unwrap();
    assert!(new_dst2.join("a.txt").exists());

    // 7. Dry run into non-existent destination creates nothing
    let dry_dst = tmp.path().join("dry_never_created");
    let dry_opts = SessionOptions {
        dry_run: true,
        ..Default::default()
    };
    sync_dirs(&src, true, &dry_dst, false, dry_opts, false)
        .await
        .unwrap();
    assert!(!dry_dst.exists());

    // 8. Empty source
    let empty_src = tmp.path().join("empty_src");
    let empty_dst = tmp.path().join("empty_dst");
    fs::create_dir_all(&empty_src).unwrap();
    fs::create_dir_all(&empty_dst).unwrap();
    let (se, re) = sync_dirs(
        &empty_src,
        true,
        &empty_dst,
        true,
        SessionOptions::default(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(se.scan.files, 0);
    assert_eq!(re.transfer.files, 0);
}

#[tokio::test]
async fn local_copy_fast_path_installs_files_and_counts_copies()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src)?;
    fs::create_dir_all(&dst)?;
    let data = pseudo_bytes(2 << 20, 33);
    fs::write(src.join("large.bin"), &data)?;

    let (sink, mut events) = EventSink::new(EventLevel::Debug);
    let counters = sink.counters.clone();
    let drain = tokio::spawn(async move { while events.recv().await.is_some() {} });
    let options = SessionOptions {
        whole_file: true,
        ..SessionOptions::default()
    };
    run_local_sync_with_policy(
        vec![SourceSpec {
            root: Arc::new(SafeRoot::open(&src)?),
            path: Vec::new(),
            trailing_slash: true,
        }],
        DestSpec {
            root: Arc::new(SafeRoot::open(&dst)?),
            path: Vec::new(),
            trailing_slash: true,
            protect_root: false,
        },
        Arc::new(options),
        platform(),
        sink,
        CancellationToken::new(),
        EngineTuning::default(),
        Arc::new(ReceivePolicy::default()),
    )
    .await?;
    drain.await?;

    assert_eq!(fs::read(dst.join("large.bin"))?, data);
    assert_eq!(counters.local_copy_files.load(Ordering::Relaxed), 1);
    Ok(())
}

#[tokio::test]
async fn streaming_scheduler_starts_before_a_wide_tree_finishes_scanning()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src)?;
    fs::create_dir_all(&dst)?;
    for index in 0..20_000 {
        let directory = src.join(format!("dir-{index:04}"));
        fs::create_dir(&directory)?;
        fs::write(directory.join("file.bin"), [index as u8; 1024])?;
    }
    let (sink, _events) = EventSink::new(EventLevel::Errors);
    let counters = sink.counters.clone();
    let options = SessionOptions {
        recursive: true,
        ..SessionOptions::default()
    };
    run_local_sync_with_policy_and_cache(
        vec![SourceSpec {
            root: Arc::new(SafeRoot::open(&src)?),
            path: Vec::new(),
            trailing_slash: true,
        }],
        DestSpec {
            root: Arc::new(SafeRoot::open(&dst)?),
            path: Vec::new(),
            trailing_slash: true,
            protect_root: false,
        },
        Arc::new(options),
        platform(),
        sink,
        CancellationToken::new(),
        EngineTuning {
            local_copy_enabled: false,
            ..EngineTuning::default()
        },
        Arc::new(ReceivePolicy::default()),
        None,
    )
    .await?;

    assert!(counters.early_transfer_starts.load(Ordering::Relaxed) > 0);
    Ok(())
}

#[tokio::test]
async fn receiver_signature_cache_avoids_basis_signature_read()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src)?;
    fs::create_dir_all(&dst)?;
    let file_data = pseudo_bytes(2 << 20, 343);
    fs::write(src.join("large.bin"), &file_data)?;
    let cache = Arc::new(SigCache::new(tmp.path().join("sig-cache"))?);
    let options = Arc::new(SessionOptions::default());
    let receive_policy = Arc::new(ReceivePolicy::default());
    let tuning = EngineTuning {
        local_copy_enabled: false,
        ..EngineTuning::default()
    };

    for pass in 0..2 {
        if pass == 1 {
            std::thread::sleep(Duration::from_millis(5));
            let mut changed = file_data.clone();
            changed[777_777] ^= 0x7f;
            fs::write(src.join("large.bin"), changed)?;
        }
        let (sink, _events) = EventSink::new(EventLevel::Errors);
        let counters = sink.counters.clone();
        let (_, receiver) = run_local_sync_with_policy_and_cache(
            vec![SourceSpec {
                root: Arc::new(SafeRoot::open(&src)?),
                path: Vec::new(),
                trailing_slash: true,
            }],
            DestSpec {
                root: Arc::new(SafeRoot::open(&dst)?),
                path: Vec::new(),
                trailing_slash: true,
                protect_root: false,
            },
            options.clone(),
            platform(),
            sink,
            CancellationToken::new(),
            tuning.clone(),
            receive_policy.clone(),
            Some(cache.clone()),
        )
        .await?;
        if pass == 1 {
            assert!(counters.signature_cache_hits.load(Ordering::Relaxed) > 0);
            assert!(receiver.disk.read_bytes >= 2 << 20);
        }
    }

    Ok(())
}

#[tokio::test]
async fn scenario_delta_checksum_compression_and_partial_resume() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    // Create a 1 MiB file (> DELTA_MIN_SIZE = 256 KiB) + small files for batch checksum
    let mut data = pseudo_bytes(1 << 20, 42);
    fs::write(src.join("big.bin"), &data).unwrap();
    fs::write(src.join("small.txt"), b"tiny content").unwrap();
    fs::write(src.join("text.log"), "hello repeated text\n".repeat(5000)).unwrap();
    fs::write(src.join("photo.jpg"), pseudo_bytes(300_000, 7)).unwrap();

    // Initial copy with zstd compression & fsync & bwlimit enabled
    let opts = SessionOptions {
        compress_level: Some(3),
        fsync: true,
        bwlimit: Some(100 << 20),
        ..Default::default()
    };
    let (_, r1) = sync_dirs(&src, true, &dst, true, opts.clone(), false)
        .await
        .unwrap();
    assert_eq!(r1.transfer.files, 4);
    assert_eq!(fs::read(dst.join("big.bin")).unwrap(), data);

    // Modify 200 bytes in the middle of big.bin and advance mtime
    data[500_000..500_200].fill(0xEE);
    fs::write(src.join("big.bin"), &data).unwrap();
    let future = srsync_proto::Timestamp {
        secs: 1_800_000_000,
        nanos: 0,
    };
    let src_root = SafeRoot::open(&src).unwrap();
    srsync_fs::utimens_at_nofollow(src_root.root_fd(), b"big.bin", future).unwrap();

    // Delta transfer: most bytes matched!
    let (_, r2) = sync_dirs(&src, true, &dst, true, opts.clone(), false)
        .await
        .unwrap();
    assert_eq!(r2.transfer.delta_files, 1);
    assert!(
        r2.transfer.matched_bytes > 900_000,
        "expected high delta match, got {}",
        r2.transfer.matched_bytes
    );
    assert_eq!(
        r2.transfer.matched_bytes + r2.transfer.literal_bytes,
        r2.transfer.logical_bytes
    );
    assert_eq!(fs::read(dst.join("big.bin")).unwrap(), data);

    // --checksum with different mtime but identical content (both big and small):
    // lazy materialisation rewrites nothing; batch returns Unchanged!
    let past = srsync_proto::Timestamp {
        secs: 1_600_000_000,
        nanos: 0,
    };
    srsync_fs::utimens_at_nofollow(src_root.root_fd(), b"big.bin", past).unwrap();
    srsync_fs::utimens_at_nofollow(src_root.root_fd(), b"small.txt", past).unwrap();
    let ino_before = fs::metadata(dst.join("big.bin")).unwrap().ino();
    let cksum_opts = SessionOptions {
        compare: CompareMode::Checksum,
        ..Default::default()
    };
    let (_, r3) = sync_dirs(&src, true, &dst, true, cksum_opts, false)
        .await
        .unwrap();
    let ino_after = fs::metadata(dst.join("big.bin")).unwrap().ino();
    assert_eq!(
        ino_before, ino_after,
        "lazy materialisation must not rewrite identical file"
    );
    assert!(r3.transfer.unchanged_after_check >= 2);

    // Partial resume: place a partial file containing first 700 KiB of a brand new 1 MiB file
    let resume_data = pseudo_bytes(1 << 20, 999);
    fs::write(src.join("resume.bin"), &resume_data).unwrap();
    fs::write(
        dst.join(".resume.bin.srsync-partial"),
        &resume_data[..700_000],
    )
    .unwrap();
    let (_, r4) = sync_dirs(&src, true, &dst, true, SessionOptions::default(), false)
        .await
        .unwrap();
    assert_eq!(r4.transfer.partials_used, 1);
    assert!(r4.transfer.matched_bytes > 550_000);
    assert_eq!(fs::read(dst.join("resume.bin")).unwrap(), resume_data);
    assert!(!dst.join(".resume.bin.srsync-partial").exists());
}

#[tokio::test]
async fn scenario_modifiers_type_replacements_batching_and_stale_cleanup() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    // Create source files with various sizes and timestamps
    fs::write(src.join("small.txt"), b"12345").unwrap();
    fs::write(src.join("medium.txt"), vec![b'm'; 500]).unwrap();
    fs::write(src.join("huge.txt"), vec![b'h'; 5000]).unwrap();
    symlink("target_new", src.join("sym_upd")).unwrap();
    symlink("target_dir", src.join("sym_over_dir")).unwrap();

    // Destination setup
    fs::write(dst.join("small.txt"), b"existing").unwrap();
    let future = srsync_proto::Timestamp {
        secs: 2_000_000_000,
        nanos: 0,
    };
    let dst_root = SafeRoot::open(&dst).unwrap();
    srsync_fs::utimens_at_nofollow(dst_root.root_fd(), b"small.txt", future).unwrap();
    symlink("target_old", dst.join("sym_upd")).unwrap();
    fs::create_dir_all(dst.join("sym_over_dir/inner")).unwrap();
    fs::write(dst.join("sym_over_dir/inner/f"), b"x").unwrap();

    // Stale temp file (> 24h old) and stale partial file
    fs::write(dst.join(".old.deadbeef.srsync-tmp"), b"stale").unwrap();
    srsync_fs::utimens_at_nofollow(
        dst_root.root_fd(),
        b".old.deadbeef.srsync-tmp",
        srsync_proto::Timestamp {
            secs: 1000,
            nanos: 0,
        },
    )
    .unwrap();
    fs::write(dst.join(".orphan.srsync-partial"), b"partial").unwrap();

    // 1. --ignore-existing + --min-size + --max-size
    let opts1 = SessionOptions {
        ignore_existing: true,
        min_size: Some(100),
        max_size: Some(1000),
        ..Default::default()
    };
    sync_dirs(&src, true, &dst, true, opts1, false)
        .await
        .unwrap();
    assert_eq!(fs::read(dst.join("small.txt")).unwrap(), b"existing");
    assert!(dst.join("medium.txt").exists());
    assert!(!dst.join("huge.txt").exists());
    assert!(
        !dst.join(".old.deadbeef.srsync-tmp").exists(),
        "stale temp file should be cleaned up"
    );

    // 2. --existing skips new files; -u skips newer-on-dest
    let opts2 = SessionOptions {
        existing_only: true,
        update_only: true,
        ..Default::default()
    };
    sync_dirs(&src, true, &dst, true, opts2, false)
        .await
        .unwrap();
    assert!(!dst.join("huge.txt").exists());
    assert_eq!(fs::read(dst.join("small.txt")).unwrap(), b"existing");

    // 3. --size-only skips same-size file even with different mtime; metadata-only chmod applied
    fs::write(dst.join("medium.txt"), vec![b'X'; 500]).unwrap();
    fs::set_permissions(src.join("medium.txt"), fs::Permissions::from_mode(0o640)).unwrap();
    let opts3 = SessionOptions {
        compare: CompareMode::SizeOnly,
        ..Default::default()
    };
    let (_, r3) = sync_dirs(&src, true, &dst, true, opts3, false)
        .await
        .unwrap();
    assert_eq!(fs::read(dst.join("medium.txt")).unwrap(), vec![b'X'; 500]);
    assert_eq!(
        fs::metadata(dst.join("medium.txt")).unwrap().mode() & 0o777,
        0o640
    );
    assert!(r3.decisions.meta_only >= 1);

    // 4. Replacing non-empty dir with symlink fails without --delete, succeeds WITH --delete
    let (_, r4) = sync_dirs(&src, true, &dst, true, SessionOptions::default(), false)
        .await
        .unwrap();
    assert!(r4.errors >= 1);
    assert!(dst.join("sym_over_dir").is_dir());

    // Now test replacing file with dir AND dir with file AND symlink over dir WITH --delete
    fs::write(src.join("dir_over_file_src"), b"").unwrap();
    fs::remove_file(src.join("dir_over_file_src")).unwrap();
    fs::create_dir(src.join("dir_over_file_src")).unwrap();
    fs::write(dst.join("dir_over_file_src"), b"was a file").unwrap();

    fs::write(src.join("file_over_dir"), b"now a file").unwrap();
    fs::create_dir_all(dst.join("file_over_dir/child")).unwrap();

    let opts_del = SessionOptions {
        delete: true,
        delete_excluded: true,
        ..Default::default()
    };
    sync_dirs(&src, true, &dst, true, opts_del, false)
        .await
        .unwrap();
    assert_eq!(
        fs::read_link(dst.join("sym_over_dir"))
            .unwrap()
            .to_str()
            .unwrap(),
        "target_dir"
    );
    assert!(dst.join("dir_over_file_src").is_dir());
    assert_eq!(fs::read(dst.join("file_over_dir")).unwrap(), b"now a file");
    assert!(!dst.join(".orphan.srsync-partial").exists());

    // 5. Multiple small files (> 260) exercising multi-batch splitting & IdMap with preserve owner/group
    let bsrc = tmp.path().join("bsrc");
    let bdst = tmp.path().join("bdst");
    fs::create_dir_all(&bsrc).unwrap();
    fs::create_dir_all(&bdst).unwrap();
    for i in 0..270 {
        fs::write(bsrc.join(format!("f_{i:03}.txt")), format!("content {i}")).unwrap();
    }
    let mut bopts = SessionOptions::default();
    bopts.preserve.owner = true;
    bopts.preserve.group = true;
    let (_, rb) = sync_dirs(&bsrc, true, &bdst, true, bopts, false)
        .await
        .unwrap();
    assert_eq!(rb.transfer.batch_files, 270);
    assert!(rb.transfer.batch_streams >= 2);
}

#[tokio::test]
async fn scenario_multi_source_duplicate_and_special_file_and_unreadable_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let s1 = tmp.path().join("s1");
    let s2 = tmp.path().join("s2");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&s1).unwrap();
    fs::create_dir_all(&s2).unwrap();
    fs::create_dir_all(&dst).unwrap();

    fs::write(s1.join("dup.txt"), b"from s1").unwrap();
    fs::write(s2.join("dup.txt"), b"from s2").unwrap();
    fs::write(s1.join("only1.txt"), b"one").unwrap();

    // Create a FIFO special file to exercise Special skipping & warning
    let fifo = s1.join("my_fifo");
    let _ = std::process::Command::new("mkfifo").arg(&fifo).status();

    let (sink, mut rx) = EventSink::new(EventLevel::Debug);
    let drain = tokio::spawn(async move {
        let mut events = Vec::new();
        while let Some(ev) = rx.recv().await {
            events.push(ev);
        }
        events
    });

    let opts = SessionOptions {
        whole_file: true,
        one_file_system: true,
        numeric_ids: true,
        ..Default::default()
    };
    let (_ss, _rs) = run_local_sync(
        vec![
            SourceSpec {
                root: Arc::new(SafeRoot::open(&s1).unwrap()),
                path: Vec::new(),
                trailing_slash: true,
            },
            SourceSpec {
                root: Arc::new(SafeRoot::open(&s2).unwrap()),
                path: Vec::new(),
                trailing_slash: true,
            },
        ],
        DestSpec {
            root: Arc::new(SafeRoot::open(&dst).unwrap()),
            path: Vec::new(),
            trailing_slash: true,
            protect_root: false,
        },
        Arc::new(opts),
        platform(),
        sink,
        CancellationToken::new(),
        EngineTuning::default(),
    )
    .await
    .unwrap();
    let events = drain.await.unwrap();
    assert_eq!(fs::read(dst.join("dup.txt")).unwrap(), b"from s2");
    assert!(!dst.join("my_fifo").exists());
    assert!(events.iter().any(|e| matches!(
        e,
        srsync_proto::Event::Warning {
            code: srsync_proto::WarnCode::DuplicateRootEntry,
            ..
        }
    )));
}

#[tokio::test]
async fn scenario_delete_filters_dry_run_hardlinks_and_protect_root() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(src.join("keep")).unwrap();
    fs::create_dir_all(src.join("build")).unwrap();
    fs::create_dir_all(dst.join("extra_dir")).unwrap();

    fs::write(src.join("keep/a.txt"), b"aaa").unwrap();
    fs::write(src.join("keep/ignore.o"), b"obj").unwrap();
    fs::write(src.join("build/out.bin"), b"build").unwrap();
    fs::hard_link(src.join("keep/a.txt"), src.join("keep/a_hard.txt")).unwrap();
    fs::write(dst.join("extra.txt"), b"bye").unwrap();
    fs::write(dst.join("extra_dir/nested.txt"), b"nested").unwrap();
    fs::write(dst.join("keep_excluded.o"), b"protected").unwrap();

    fs::set_permissions(&src, fs::Permissions::from_mode(0o750)).unwrap();
    fs::set_permissions(&dst, fs::Permissions::from_mode(0o700)).unwrap();

    let mut opts = SessionOptions {
        delete: true,
        filters: vec![
            FilterRule {
                action: FilterAction::Exclude,
                pattern: b"*.o".to_vec(),
            },
            FilterRule {
                action: FilterAction::Exclude,
                pattern: b"/build/".to_vec(),
            },
        ],
        ..Default::default()
    };
    opts.preserve.hard_links = true;

    // 1. Dry-run changes nothing
    let mut dry_opts = opts.clone();
    dry_opts.dry_run = true;
    let (_, rd) = sync_dirs(&src, true, &dst, true, dry_opts, true)
        .await
        .unwrap();
    assert!(dst.join("extra.txt").exists());
    assert!(!dst.join("keep/a.txt").exists());
    assert!(rd.deleted_files >= 1);

    // 2. --max-delete=1 refuses to delete anything
    let mut max_opts = opts.clone();
    max_opts.max_delete = Some(1);
    sync_dirs(&src, true, &dst, true, max_opts, true)
        .await
        .unwrap();
    assert!(dst.join("extra.txt").exists());
    assert!(dst.join("extra_dir/nested.txt").exists());

    // 3. Real run with protect_root = true
    let (_, r) = sync_dirs(&src, true, &dst, true, opts, true).await.unwrap();
    assert!(!dst.join("extra.txt").exists());
    assert!(!dst.join("extra_dir").exists());
    assert!(
        dst.join("keep_excluded.o").exists(),
        "excluded file protected without --delete-excluded"
    );
    assert!(!dst.join("keep/ignore.o").exists());
    assert!(!dst.join("build").exists());
    assert_eq!(fs::read(dst.join("keep/a.txt")).unwrap(), b"aaa");
    assert_eq!(
        fs::metadata(dst.join("keep/a.txt")).unwrap().ino(),
        fs::metadata(dst.join("keep/a_hard.txt")).unwrap().ino(),
        "hard link preserved"
    );
    assert_eq!(fs::metadata(&dst).unwrap().mode() & 0o777, 0o700);
    assert!(r.deleted_files >= 2);
}

#[test]
fn filter_rules_compress_error_and_metered_channels() {
    let rules = parse_filter_file(
        "# comment\n\n*.o\n/build/\ncache/\nsub/*.tmp\n",
        FilterAction::Exclude,
    );
    let mut all = vec![FilterRule {
        action: FilterAction::Include,
        pattern: b"keep.o".to_vec(),
    }];
    all.extend(rules);
    let fs = FilterSet::compile(&all).unwrap();
    assert!(!fs.is_empty());
    assert!(fs.is_included(b"keep.o", false));
    assert!(!fs.is_included(b"a/b/foo.o", false));
    assert!(!fs.is_included(b"build", true));
    assert!(fs.is_included(b"a/build", true));
    assert!(!fs.is_included(b"a/cache", true));
    assert!(fs.is_included(b"a/cache", false));
    assert!(!fs.is_included(b"x/sub/foo.tmp", false));
    assert!(fs.is_included(b"main.rs", false));

    assert!(!should_compress_name(b"photo.JPG", &[]));
    assert!(should_compress_name(b"source.rs", &[]));
    assert!(!should_compress_name(b"archive.custom", &["custom".into()]));
    assert!(should_compress_name(b"noext", &[]));

    // EngineError::is_enospc
    let enospc = EngineError::Io {
        op: "write",
        path: "a".into(),
        source: io::Error::from_raw_os_error(28),
    };
    assert!(enospc.is_enospc());
    assert!(!EngineError::Canceled.is_enospc());

    // MeteredSender & MeteredReceiver including backpressure & Closed
    let meter = StageMeter::new("test", 1);
    let (tx, rx) = crossbeam_channel::bounded::<u32>(1);
    let mtx = MeteredSender::new(tx, meter.clone()).clone();
    let mrx = MeteredReceiver::new(rx, meter.clone()).clone();
    mtx.send(1).unwrap();
    let mrx_t = mrx.clone();
    let handle = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(10));
        assert_eq!(mrx_t.recv().unwrap(), 1);
        assert_eq!(mrx_t.recv().unwrap(), 2);
    });
    mtx.send(2).unwrap(); // blocks briefly -> hits wait_out path
    handle.join().unwrap();
    drop(mtx);
    assert!(mrx.recv().is_err());
    let snap = meter.snapshot("local", 1_000_000);
    assert_eq!(snap.name, "test");

    // Bottleneck verdicts
    let make_side = |stage: &str, busy: f64, wi: f64, wo: f64| -> SideStats {
        SideStats {
            pipeline: vec![StageStats {
                name: stage.into(),
                location: "local".into(),
                busy_pct: busy,
                wait_in_pct: wi,
                wait_out_pct: wo,
                items: 100,
            }],
            ..Default::default()
        }
    };
    let s_net = make_side("read+delta", 10.0, 10.0, 80.0);
    let r_net = make_side("apply", 15.0, 80.0, 5.0);
    assert_eq!(
        attribute_bottleneck(&s_net, &r_net, None, 8).label,
        "NETWORK"
    );

    let lossy = NetStats {
        sent_packets: 1000,
        lost_packets: 50,
        ..Default::default()
    };
    assert_eq!(
        attribute_bottleneck(&s_net, &r_net, Some(&lossy), 8).label,
        "LOSSY NETWORK"
    );

    let blocked = NetStats {
        flow_blocked_frames: 500,
        ..Default::default()
    };
    assert_eq!(
        attribute_bottleneck(&s_net, &r_net, Some(&blocked), 8).label,
        "FLOW-CONTROL WINDOW"
    );

    let r_busy = make_side("apply", 85.0, 10.0, 5.0);
    assert_eq!(
        attribute_bottleneck(&s_net, &r_busy, None, 8).label,
        "RECEIVER"
    );

    let s_busy = make_side("read+delta", 85.0, 10.0, 5.0);
    assert_eq!(
        attribute_bottleneck(&s_busy, &r_net, None, 8).label,
        "SENDER"
    );

    let r_cmp = SideStats {
        pipeline: vec![
            StageStats {
                name: "apply".into(),
                wait_in_pct: 80.0,
                ..Default::default()
            },
            StageStats {
                name: "compare".into(),
                busy_pct: 85.0,
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    assert_eq!(
        attribute_bottleneck(&SideStats::default(), &r_cmp, None, 8).label,
        "DESTINATION METADATA"
    );

    let s_scan = make_side("scan", 85.0, 5.0, 10.0);
    assert_eq!(
        attribute_bottleneck(&s_scan, &r_net, None, 8).label,
        "SOURCE SCAN"
    );

    assert_eq!(
        attribute_bottleneck(&SideStats::default(), &SideStats::default(), None, 8).label,
        "BALANCED"
    );
}

#[tokio::test]
async fn bridge_zstd_channel_memlink_reset_stop_and_rate_limiter() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let payload = pseudo_bytes(1 << 20, 77);
    let expected = blake3::hash(&payload);
    let (mut w_pipe, mut r_pipe) = tokio::io::duplex(64 << 10);
    let (tx_out, rx_out) = tokio::sync::mpsc::channel(PUMP_QUEUE);
    let (tx_in, rx_in) = tokio::sync::mpsc::channel(PUMP_QUEUE);

    let p_out = tokio::spawn(async move {
        let lim = RateLimiter::new(500 << 20);
        pump_out(rx_out, &mut w_pipe, Some(&lim)).await.unwrap()
    });
    let p_in = tokio::spawn(async move { pump_in(&mut r_pipe, tx_in, PUMP_SLAB).await.unwrap() });

    let p_copy = payload.clone();
    let prod = tokio::task::spawn_blocking(move || {
        let mut enc =
            zstd::stream::write::Encoder::new(ChannelWriter::new(tx_out, 64 << 10), 1).unwrap();
        enc.write_all(&p_copy).unwrap();
        enc.finish().unwrap().flush().unwrap();
    });
    let cons = tokio::task::spawn_blocking(move || {
        let mut dec = zstd::stream::read::Decoder::new(ChannelReader::new(rx_in)).unwrap();
        let mut out = Vec::new();
        dec.read_to_end(&mut out).unwrap();
        blake3::hash(&out)
    });

    prod.await.unwrap();
    let got_hash = cons.await.unwrap();
    let _ = p_out.await.unwrap();
    let _ = p_in.await.unwrap();
    assert_eq!(got_hash, expected);

    // MemLink reset / stop / close behavior
    let (a, b) = MemLink::pair();
    let (mut aw, _ar) = a.open_bi().await.unwrap();
    let (_bw, mut br) = b.accept_bi().await.unwrap();
    aw.reset(1);
    let mut tmp = [0u8; 4];
    assert!(br.read(&mut tmp).await.is_err());

    let mut uw = a.open_uni().await.unwrap();
    let mut ur = b.accept_uni().await.unwrap();
    ur.stop(2);
    assert!(uw.write_all(b"fail").await.is_err());

    a.close(0, "bye");
    assert!(a.open_bi().await.is_err());
    assert!(a.open_uni().await.is_err());

    // Counters snapshot test
    let c = Counters::new();
    let g = c.start_active(
        b"a.bin".to_vec(),
        1000,
        srsync_proto::TransferMode::Whole,
        1,
    );
    g.set_done(500);
    let snap = c.snapshot();
    assert_eq!(snap.active.len(), 1);
    assert_eq!(snap.active[0].done, 500);
    drop(g);
    assert!(c.snapshot().active.is_empty());
    let _ = Ordering::Relaxed;
}

/// Regression: the receiver used to drop its `MemLink` half before `finish` was signaled, so the
/// sender's accept loop could see "peer closed" and fail a local sync that had fully completed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_sync_does_not_fail_when_receiver_finishes_before_sender() {
    let tmp = tempfile::tempdir().unwrap();
    let mut tasks = Vec::new();
    for i in 0..48u64 {
        let src = tmp.path().join(format!("src{i}"));
        let dst = tmp.path().join(format!("dst{i}"));
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::create_dir_all(&dst).unwrap();
        fs::write(src.join("a.txt"), b"hello").unwrap();
        fs::write(src.join("sub/b.bin"), pseudo_bytes(4096, i)).unwrap();
        tasks.push(tokio::spawn(async move {
            let res = sync_dirs(&src, true, &dst, true, SessionOptions::default(), false).await;
            (res, dst)
        }));
    }
    for task in tasks {
        let (res, dst) = task.await.unwrap();
        assert!(res.is_ok(), "local sync failed: {:?}", res.err());
        assert!(dst.join("sub/b.bin").exists());
    }
}
