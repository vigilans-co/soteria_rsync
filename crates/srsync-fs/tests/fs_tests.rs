use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::symlink;

use srsync_fs::*;
use srsync_proto::{EntryKind, Timestamp};

#[test]
fn safe_root_confinement_table_from_spec() {
    let tmp = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("outside");
    let module = tmp.path().join("module");
    fs::create_dir_all(module.join("a/b")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(module.join("a/b/file.txt"), b"inside").unwrap();
    fs::write(outside.join("secret"), b"top-secret").unwrap();

    // Symlinks: absolute escape, relative escape, inside link, link to module
    symlink(&outside, module.join("escape")).unwrap();
    symlink("../outside", module.join("escape-rel")).unwrap();
    symlink("a", module.join("inside")).unwrap();
    let link_to_mod = tmp.path().join("link-to-mod");
    symlink(&module, &link_to_mod).unwrap();

    let root = SafeRoot::open(&module).unwrap();

    // "", a/b, a/b/file.txt, a/b/missing
    assert!(matches!(root.locate(b"", None).unwrap(), Located::Root));
    assert!(matches!(
        root.locate(b"a/b", None).unwrap(),
        Located::Entry {
            kind: Some(EntryKind::Dir),
            ..
        }
    ));
    assert!(matches!(
        root.locate(b"a/b/file.txt", None).unwrap(),
        Located::Entry {
            kind: Some(EntryKind::File),
            ..
        }
    ));
    assert!(matches!(
        root.locate(b"a/b/missing", None).unwrap(),
        Located::Entry { kind: None, .. }
    ));

    // escape, inside as last component -> Symlink, not followed
    assert!(matches!(
        root.locate(b"escape", None).unwrap(),
        Located::Entry {
            kind: Some(EntryKind::Symlink),
            ..
        }
    ));
    assert!(matches!(
        root.locate(b"inside", None).unwrap(),
        Located::Entry {
            kind: Some(EntryKind::Symlink),
            ..
        }
    ));

    // Symlink as intermediate component -> error; nothing outside opened
    assert!(root.locate(b"escape/secret", None).is_err());
    assert!(root.locate(b"escape-rel/secret", None).is_err());
    assert!(root.locate(b"inside/b", None).is_err());

    // Diagnose walk distinguishes symlink vs regular file
    let (sub, is_link, _) = root.diagnose_walk(b"escape/secret").unwrap();
    assert_eq!(sub, b"escape");
    assert!(is_link);
    let (sub2, is_link2, _) = root.diagnose_walk(b"a/b/file.txt/x").unwrap();
    assert_eq!(sub2, b"a/b/file.txt");
    assert!(!is_link2);

    // open_dir with create through symlink fails and creates nothing outside
    assert!(root.open_dir(&[b"escape", b"made"], Some(0o700)).is_err());
    assert!(!outside.join("made").exists());

    // file in the way
    assert!(root.locate(b"a/b/file.txt/x", None).is_err());

    // Invalid relative paths rejected before any syscall
    for bad in [
        &b".."[..],
        b"a/../..",
        b"/etc",
        b"a//b",
        b"a/",
        b"./a",
        b"a\0b",
    ] {
        assert_eq!(
            root.locate(bad, None).err().unwrap().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    // Creating subdirs inside root works
    let _fd = root.open_dir(&[b"new", b"sub"], Some(0o755)).unwrap();
    assert!(module.join("new/sub").is_dir());
    let loc = root.locate(b"p/q/leaf", Some(0o755)).unwrap();
    assert!(matches!(loc, Located::Entry { kind: None, .. }));
    assert!(module.join("p/q").is_dir());

    // Opening SafeRoot via symlink to module works
    let root_via_link = SafeRoot::open(&link_to_mod).unwrap();
    assert!(matches!(
        root_via_link.locate(b"a/b/file.txt", None).unwrap(),
        Located::Entry {
            kind: Some(EntryKind::File),
            ..
        }
    ));

    // Renaming module after open keeps addressing original dir
    let renamed = tmp.path().join("module-renamed");
    fs::rename(&module, &renamed).unwrap();
    fs::create_dir(&module).unwrap();
    assert!(matches!(
        root.locate(b"a/b/file.txt", None).unwrap(),
        Located::Entry {
            kind: Some(EntryKind::File),
            ..
        }
    ));
}

#[test]
fn fd_operations_and_platform_fs() {
    let tmp = tempfile::tempdir().unwrap();
    let root = SafeRoot::open(tmp.path()).unwrap();
    let fs_impl = platform();

    // Temp file create, write, preallocate, advise, sync, chmod, futimens, rename
    let mut f = open_file_temp(root.root_fd(), b".hello.00000001.srsync-tmp").unwrap();
    fs_impl.preallocate(f.as_fd(), 4096).unwrap();
    fs_impl.advise_sequential(f.as_fd());
    f.write_all(b"hello world").unwrap();
    fchmod(f.as_fd(), 0o640).unwrap();
    let ts = Timestamp {
        secs: 1_700_000_000,
        nanos: 123_000_000,
    };
    futimens(f.as_fd(), ts).unwrap();
    fs_impl.sync(f.as_fd()).unwrap();
    drop(f);

    rename_at(
        root.root_fd(),
        b".hello.00000001.srsync-tmp",
        root.root_fd(),
        b"hello.txt",
    )
    .unwrap();
    let st = lstat_at(root.root_fd(), b"hello.txt").unwrap();
    assert_eq!(st.kind, EntryKind::File);
    assert_eq!(st.size, 11);
    assert_eq!(st.mode, 0o640);
    assert_eq!(st.mtime.secs, 1_700_000_000);

    // Copy range
    let src_f = open_file_ro(root.root_fd(), b"hello.txt").unwrap();
    let dst_f = open_file_temp(root.root_fd(), b".copy.00000001.srsync-tmp").unwrap();
    let copied = fs_impl
        .copy_range(src_f.as_fd(), 0, dst_f.as_fd(), 0, 11)
        .unwrap();
    assert_eq!(copied, 11);
    drop(src_f);
    drop(dst_f);
    rename_at(
        root.root_fd(),
        b".copy.00000001.srsync-tmp",
        root.root_fd(),
        b"copy.txt",
    )
    .unwrap();
    let mut content = String::new();
    open_file_ro(root.root_fd(), b"copy.txt")
        .unwrap()
        .read_to_string(&mut content)
        .unwrap();
    assert_eq!(content, "hello world");

    // Symlink + readlink + utimens_at_nofollow
    symlink_at(b"hello.txt", root.root_fd(), b"sym").unwrap();
    assert_eq!(readlink_at(root.root_fd(), b"sym").unwrap(), b"hello.txt");
    utimens_at_nofollow(root.root_fd(), b"sym", ts).unwrap();

    // Hard link
    link_at(root.root_fd(), b"hello.txt", root.root_fd(), b"hard").unwrap();
    let st_h = lstat_at(root.root_fd(), b"hard").unwrap();
    assert_eq!(st_h.ino, st.ino);

    // mkdir + remove_dir_tree
    mkdir_at(root.root_fd(), b"sub", 0o755).unwrap();
    let sub_fd = open_dir_at(root.root_fd(), b"sub").unwrap();
    let mut sf = open_file_temp(sub_fd.as_fd(), b"f").unwrap();
    sf.write_all(b"x").unwrap();
    drop(sf);
    drop(sub_fd);

    // read_dir agrees with expected entries
    let mut entries = Vec::new();
    fs_impl.read_dir(root.root_fd(), &mut entries).unwrap();
    let names: Vec<Vec<u8>> = {
        let mut v: Vec<_> = entries.iter().map(|e| e.name.clone()).collect();
        v.sort();
        v
    };
    assert_eq!(
        names,
        vec![
            b"copy.txt".to_vec(),
            b"hard".to_vec(),
            b"hello.txt".to_vec(),
            b"sub".to_vec(),
            b"sym".to_vec()
        ]
    );

    let root_st = fstat(root.root_fd()).unwrap();
    let (mut df, mut dd) = (0, 0);
    remove_dir_tree(root.root_fd(), b"sub", root_st.dev, &mut df, &mut dd).unwrap();
    assert_eq!(df, 1);
    assert_eq!(dd, 1);

    // probe
    let caps = fs_impl.probe(root.root_fd()).unwrap();
    assert!(caps.mtime_granularity_ns >= 1);

    // xattrs (best effort; works on tmpfs/ext4 if user_xattr supported)
    let f = open_file_ro(root.root_fd(), b"hello.txt").unwrap();
    let _ = fs_impl.list_xattrs(f.as_fd());

    // rusage + nofile
    let _ = rusage_stats();
    raise_nofile_limit();
}

#[test]
fn names_and_idmap() {
    let cs = FsCaps {
        case_sensitive: true,
        normalization_sensitive: true,
        ..Default::default()
    };
    let ci = FsCaps {
        case_sensitive: false,
        normalization_sensitive: false,
        ..Default::default()
    };
    let ni = FsCaps {
        case_sensitive: true,
        normalization_sensitive: false,
        ..Default::default()
    };

    assert_ne!(match_key(b"Makefile", cs), match_key(b"makefile", cs));
    assert_eq!(match_key(b"Makefile", ci), match_key(b"makefile", ci));
    // NFC vs NFD
    let nfc = "caf\u{00e9}".as_bytes();
    let nfd = "cafe\u{0301}".as_bytes();
    assert_ne!(match_key(nfc, cs), match_key(nfd, cs));
    assert_eq!(match_key(nfc, ni), match_key(nfd, ni));
    assert_eq!(match_key(nfc, ci), match_key(nfd, ci));
    // Non-UTF8 stays raw bytes
    assert_eq!(match_key(b"\xff\xfe", ci), MatchKey(b"\xff\xfe".to_vec()));

    let tmp_n = temp_name_for(b"photo.jpg");
    assert!(is_temp_name(&tmp_n));
    assert!(is_reserved_name(&tmp_n));
    assert!(!is_partial_name(&tmp_n));

    let part_n = partial_name_for(b"photo.jpg");
    assert!(is_partial_name(&part_n));
    assert!(is_reserved_name(&part_n));
    assert!(!is_temp_name(&part_n));

    assert!(!is_reserved_name(b"normal.txt"));
    assert_eq!(escape_display(b"a\x1b[31mb\nc"), "a\\u{1b}[31mb\\nc");

    // IdCache resolves current user/group
    let cache = IdCache::new();
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    if let Some(u) = cache.user_name(uid) {
        assert_eq!(cache.user_name(uid).as_deref(), Some(u.as_str()));
        assert_eq!(cache.uid_by_name(&u), Some(uid));
        assert_eq!(cache.uid_by_name(&u), Some(uid));
    }
    if let Some(g) = cache.group_name(gid) {
        assert_eq!(cache.group_name(gid).as_deref(), Some(g.as_str()));
        assert_eq!(cache.gid_by_name(&g), Some(gid));
        assert_eq!(cache.gid_by_name(&g), Some(gid));
    }
    assert_eq!(cache.uid_by_name("srsync_nonexistent_user_999999"), None);
    assert_eq!(cache.gid_by_name("srsync_nonexistent_group_999999"), None);
}
