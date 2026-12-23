// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `join_beneath` refuses every escape before the filesystem sees the name.

use super::{serial, tmpfs, tmpfs_h, vfs};
use vfs::{FsErr, MAX_PATH, O_CREAT, O_RDONLY, O_RDWR, O_WRONLY};

fn join(root: &[u8], rel: &[u8]) -> Result<Vec<u8>, FsErr> {
    let mut out = [0u8; MAX_PATH];
    vfs::join_beneath(root, rel, &mut out).map(|n| out[..n].to_vec())
}

/// **Canary.** Make `join_beneath` keep `.` components: `./a` joins as `/fat/./a`.
#[test]
fn a_relative_name_joins_beneath_its_directory() {
    assert_eq!(join(b"/fat", b"CONFIG.INI").unwrap(), b"/fat/CONFIG.INI");
    assert_eq!(join(b"/", b"fat/CONFIG.INI").unwrap(), b"/fat/CONFIG.INI");
    assert_eq!(join(b"/fat", b"./a//b/").unwrap(), b"/fat/a/b");
    assert_eq!(join(b"/fat", b"a/../b").unwrap(), b"/fat/b", "a `..` that stays inside is resolved");
    assert_eq!(join(b"/fat", b"a/b/../../c").unwrap(), b"/fat/c");
    assert_eq!(join(b"/fat/LOGS", b"x").unwrap(), b"/fat/LOGS/x");
    assert_eq!(join(b"//fat//LOGS/", b"x").unwrap(), b"/fat/LOGS/x", "the root is normalised too");
    assert_eq!(join(b"/fat", b"a/..").unwrap(), b"/fat", "the directory itself");
    assert_eq!(join(b"/", b"a/..").unwrap(), b"/", "the root itself");
}

/// **Canary.** Let `..` at depth 0 pop the root: `../fatx/F` joins as `/fatx/F`, and the first assert fails.
#[test]
fn no_dotdot_escapes_the_directory() {
    for rel in [&b".."[..], b"../fatx/F", b"a/../..", b"a/../../fat/F", b"../", b"./..", b"a/b/../../..", b".//.."] {
        assert_eq!(join(b"/fat", rel), Err(FsErr::Invalid), "{:?} escaped /fat", String::from_utf8_lossy(rel));
    }
    // The root has nothing above it either.
    assert_eq!(join(b"/", b".."), Err(FsErr::Invalid));
    // A name that only looks like `..` is a name.
    assert_eq!(join(b"/fat", b"...").unwrap(), b"/fat/...");
    assert_eq!(join(b"/fat", b"..a").unwrap(), b"/fat/..a");
}

/// **Canary.** Strip a leading `/` instead of refusing it: `/etc/x` joins as `/fat/etc/x` and the first assert fails.
#[test]
fn an_absolute_or_malformed_name_is_refused() {
    assert_eq!(join(b"/fat", b"/etc/x"), Err(FsErr::Invalid), "absolute");
    assert_eq!(join(b"/fat", b"//x"), Err(FsErr::Invalid), "absolute with a doubled slash");
    assert_eq!(join(b"/fat", b""), Err(FsErr::Invalid), "empty");
    assert_eq!(join(b"/fat", b"a\0b"), Err(FsErr::Invalid), "NUL inside");
    assert_eq!(join(b"fat", b"x"), Err(FsErr::Invalid), "a relative directory");
    assert_eq!(join(b"", b"x"), Err(FsErr::Invalid), "no directory");
    assert_eq!(join(b"/fat/..", b"x"), Err(FsErr::Invalid), "`..` in the directory");
    assert_eq!(join(b"/fat/./x", b"y"), Err(FsErr::Invalid), "`.` in the directory");
}

/// A truncated path would name a different file.
#[test]
fn a_join_past_the_path_limit_is_refused() {
    let long = vec![b'a'; MAX_PATH];
    assert_eq!(join(b"/fat", &long), Err(FsErr::NameTooLong));
    let fits = vec![b'a'; MAX_PATH - 6];
    assert_eq!(join(b"/fat", &fits).unwrap().len(), MAX_PATH - 1);
    let just = vec![b'a'; MAX_PATH - 5];
    assert_eq!(join(b"/fat", &just).unwrap().len(), MAX_PATH, "exactly the limit fits");
    let over = vec![b'a'; MAX_PATH - 4];
    assert_eq!(join(b"/fat", &over), Err(FsErr::NameTooLong));
}

/// `/cd` is the mount other suites assert is absent until they mount it.
fn mount_tmp() {
    super::vfs_open_close::vfs_once();
    super::mounted_anew(b"/cd", &tmpfs::TMPFS_TMP);
}

fn clear_tmp() {
    tmpfs_h::clear();
}

/// **Canary.** Skip `join_beneath` in `vfs_open_at` (open `root` + `/` + `rel` by plain concatenation): `../cd/live` from `/fat` opens, and the escape assert fails.
#[test]
fn an_open_at_a_directory_stays_beneath_it() {
    let _g = serial();
    mount_tmp();
    clear_tmp();
    tmpfs_h::write(b"live", b"data").unwrap();
    let mut t = vfs::ScratchFds::new();
    let fd = vfs::vfs_open_at(&mut t, b"/cd", b"live", O_RDONLY);
    assert!(fd >= 0, "a relative open under /cd");
    let mut b = [0u8; 8];
    assert_eq!(vfs::vfs_read(&mut t, fd, b.as_mut_ptr(), 8), 4);
    assert_eq!(&b[..4], b"data");
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);

    let fd = vfs::vfs_open_at(&mut t, b"/", b"cd/live", O_RDONLY);
    assert!(fd >= 0, "the same file from the root");
    vfs::vfs_close(&mut t, fd);

    assert_eq!(vfs::vfs_open_at(&mut t, b"/fat", b"../cd/live", O_RDONLY), -1, "climbing out of /fat");
    assert_eq!(vfs::vfs_open_at(&mut t, b"/cd", b"/cd/live", O_RDONLY), -1, "an absolute name");
    assert_eq!(vfs::vfs_open_at(&mut t, b"/cd", b"../cd/live", O_RDONLY), -1,
        "a `..` out and back in is still an escape");
}

/// **Canary.** As above: with the join skipped the create lands in `/cd`.
#[test]
fn an_escaping_create_leaves_no_file() {
    let _g = serial();
    mount_tmp();
    clear_tmp();
    let mut t = vfs::ScratchFds::new();
    assert_eq!(vfs::vfs_open_at(&mut t, b"/fat", b"../cd/made", O_WRONLY | O_CREAT), -1);
    assert_eq!(tmpfs_h::size(b"made"), None, "the escaping create reached the filesystem");
    let fd = vfs::vfs_open_at(&mut t, b"/cd", b"made", O_WRONLY | O_CREAT);
    assert!(fd >= 0, "a create beneath its directory");
    vfs::vfs_close(&mut t, fd);
    assert_eq!(tmpfs_h::size(b"made"), Some(0));
}

/// **Canary** `dir-opens-as-file-canary`: the backends' directory check is skipped, an open of the directory answers a descriptor, and the first assert fails.
#[test]
fn a_directory_beneath_a_cap_dir_never_opens_as_a_file() {
    use vfs::{O_APPEND, O_TRUNC};
    let _g = serial();
    mount_tmp();
    clear_tmp();
    let _ = vfs::vfs_mkdir(b"/cd/sub");
    tmpfs_h::write(b"keep", b"kept").unwrap();
    let mut t = vfs::ScratchFds::new();
    for (root, name) in [(&b"/cd"[..], &b"."[..]), (b"/cd", b"sub/.."), (b"/cd", b"sub"), (b"/", b"cd"), (b"/cd/sub", b".")] {
        for flags in [O_RDONLY, O_WRONLY, O_RDWR, O_RDWR | O_CREAT, O_WRONLY | O_TRUNC, O_WRONLY | O_CREAT | O_APPEND] {
            let fd = vfs::vfs_open_at(&mut t, root, name, flags);
            if fd >= 0 {
                vfs::vfs_close(&mut t, fd);
            }
            assert_eq!(fd, -1, "{}/{} opened as a file (flags {flags:#x})", String::from_utf8_lossy(root), String::from_utf8_lossy(name));
        }
    }
    assert!(vfs::vfs_stat(b"/cd/sub").is_some_and(|s| s.is_dir), "the refused opens left the directory");
    assert_eq!(tmpfs_h::size(b"keep"), Some(4), "and what it holds");
}

#[test]
fn the_kernel_open_is_the_open_at_the_root() {
    let _g = serial();
    mount_tmp();
    clear_tmp();
    tmpfs_h::write(b"live", b"x").unwrap();
    let mut t = vfs::ScratchFds::new();
    for path in [&b"/cd/live"[..], b"/cd/nofile", b"/nodir/x"] {
        let (a, b) = (
            vfs::vfs_open(&mut t, path, O_RDWR),
            vfs::vfs_open_at(&mut t, vfs::ROOT_DIR, &path[1..], O_RDWR),
        );
        assert_eq!(a >= 0, b >= 0, "{:?}", String::from_utf8_lossy(path));
        for fd in [a, b] {
            vfs::vfs_close(&mut t, fd);
        }
    }
    assert_eq!(vfs::vfs_open(&mut t, b"/../cd/live", O_RDONLY), -1, "even the kernel's root has nothing above it");
    assert_eq!(vfs::vfs_open(&mut t, b"/", O_RDONLY), -1, "no name");
}

/// **What a join answers is beneath its root, and nothing else is.**
///
/// **Canary** `open-unchecked-join-canary` covers the open; here, drop the `plain` test in `is_beneath`: `/fat/../cd/x` passes.
#[test]
fn only_a_join_is_beneath() {
    use azos_common::path::is_beneath;
    for (root, rel) in [(&b"/fat"[..], &b"a/b"[..]), (b"/", b"fat/x"), (b"//fat//LOGS/", b"x"), (b"/fat", b"a/.."), (b"/", b".")] {
        assert!(is_beneath(root, &join(root, rel).unwrap()), "{:?}", String::from_utf8_lossy(rel));
    }
    let long = [&b"/fat/"[..], vec![b'a'; MAX_PATH - 5].as_slice()].concat();
    assert!(is_beneath(b"/fat", &long), "the longest join");
    let past = [&long[..], b"a"].concat();
    for path in [&b"/fat/../cd/x"[..], b"/fat/./x", b"/fat//x", b"/fat/x/", b"/fatx/F", b"/cd/x", b"/", b"fat/x", b"", b"/fat/a\0b", past.as_slice()] {
        assert!(!is_beneath(b"/fat", path), "{:?}", String::from_utf8_lossy(&path[..path.len().min(20)]));
    }
    assert!(!is_beneath(b"", b"/x"), "no directory");
}

/// **An open of a joined path refuses one that is not beneath the root it is given.** The join is the caller's; the check that it was made is
/// here, so a seam that forgets it opens nothing.
///
/// **Canary** `open-unchecked-join-canary`: the check is skipped and `/cd/live` opens through `/fat`.
#[test]
fn a_joined_open_is_checked() {
    let _g = serial();
    mount_tmp();
    clear_tmp();
    tmpfs_h::write(b"live", b"data").unwrap();
    let mut t = vfs::ScratchFds::new();
    for root in [&b"/cd"[..], b"/"] {
        let fd = vfs::vfs_open_beneath(&mut t, root, b"/cd/live", O_RDONLY).unwrap();
        assert!(fd >= 0, "a path beneath its root");
        vfs::vfs_close(&mut t, fd);
    }
    for path in [&b"/cd/live"[..], b"/fat/../cd/live"] {
        assert_eq!(vfs::vfs_open_beneath(&mut t, b"/fat", path, O_RDONLY), Err(vfs::FsErr::Invalid), "{:?}", String::from_utf8_lossy(path));
    }
}

/// The kernel opens a normal path of any length, and one it has to join only when the join is short.
#[test]
fn long_normal_paths_open() {
    let _g = serial();
    mount_tmp();
    clear_tmp();
    let mut dir = String::from("/cd");
    while dir.len() <= 4 * vfs::OWN_PATH_MAX {
        dir.push_str("/d23456789012345678901234567890123456789012345678901234567");
        assert_eq!(vfs::vfs_mkdir(dir.as_bytes()), Ok(()), "{}", dir.len());
    }
    let file = format!("{dir}/f");
    let mut t = vfs::ScratchFds::new();
    let fd = vfs::vfs_open(&mut t, file.as_bytes(), O_WRONLY | O_CREAT);
    assert!(fd >= 0, "{} bytes", file.len());
    vfs::vfs_close(&mut t, fd);
    let fd = vfs::vfs_open_beneath(&mut t, b"/cd", file.as_bytes(), O_RDONLY).unwrap();
    assert!(fd >= 0);
    vfs::vfs_close(&mut t, fd);
    assert_eq!(vfs::vfs_open(&mut t, format!("/{file}").as_bytes(), O_RDONLY), -1, "a long path that needs a join");
    clear_tmp();
}

/// The only public open of a resolved path is the one that checks it is a join, so nothing outside can skip it.
#[test]
fn only_the_joined_opens_are_public() {
    let src = [
        include_str!("../../../../crates/fs/src/vfs.rs"),
        include_str!("../../../../crates/fs/src/vfs_fdio.rs"),
    ]
    .concat();
    let public: Vec<&str> = src
        .lines()
        .filter(|l| l.starts_with("pub fn vfs_open") || l.starts_with("pub fn open_"))
        .map(|l| l.split('<').next().unwrap())
        .collect();
    assert_eq!(public, ["pub fn vfs_open_beneath", "pub fn vfs_open_at", "pub fn vfs_open"], "{public:?}");
    assert!(src.contains("\nfn open_resolved<"), "open_resolved must stay private");
    assert!(src.contains("\nfn vfs_open_inner<"), "vfs_open_inner must stay private");
}

#[test]
fn the_native_open_flags_become_the_vfs_word() {
    use azos_abi::fs::OpenFlags as F;
    use vfs::{O_APPEND, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY};
    for (access, mode) in [(F::READ, O_RDONLY), (F::WRITE, O_WRONLY), (F::READ_WRITE, O_RDWR)] {
        for bits in 0..8u32 {
            let mut f = access;
            let mut want = mode;
            for (i, native, word) in [(0, F::CREATE, O_CREAT), (1, F::TRUNCATE, O_TRUNC), (2, F::APPEND, O_APPEND)] {
                if bits & 1 << i != 0 {
                    f = f | native;
                    want |= word;
                }
            }
            assert_eq!(vfs::native_open_word(f), want, "{f:?}");
        }
    }
}

/// No rights on the record: the caller's trees fill them.
#[test]
fn an_entry_becomes_its_native_record() {
    use azos_abi::fs::NodeKind;
    let mut f = vfs::FileStat::file(4096, 0);
    f.mtime = 9;
    let n = f.native();
    assert_eq!((n.kind, n.size, n.mtime, n.rights), (NodeKind::File, 4096, 9, azos_abi::cap::CapPerms::NONE));
    assert_eq!(vfs::FileStat::dir(0).native().kind, NodeKind::Dir);
    let mut dev = vfs::FileStat::file(0, 0);
    dev.mode = vfs::S_IFCHR | 0o620;
    assert_eq!(dev.native().kind, NodeKind::Stream);
}
