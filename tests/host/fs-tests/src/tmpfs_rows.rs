// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `State::free_slot` answering the last slot instead of `NoSpace` on a full table (cargo feature `tmpfs-bound-canary`, a gate row): `a_full_entry_table_refuses_and_the_other_mount_is_unaffected` red (the next create succeeds over a live entry).
//! `State::put` without the byte bound: `a_write_past_the_byte_bound_is_refused` red.
//! `backend_for_path` answering the first matching mount instead of the longest: `root_and_tmp_are_two_file_systems` red (`/tmp/x` lands in `/`).

#![cfg(test)]

use super::{pagecache::FsPageBacking, serial, tmpfs, tmpfs_h, vfs};
use azos_mm::pager::{PageBacking, PageKey};
use vfs::{DirEnt, FsErr, ScratchFds, O_APPEND, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, SEEK_SET};

fn put(path: &[u8], data: &[u8]) -> bool {
    let mut t = ScratchFds::new();
    let fd = vfs::vfs_open(&mut t, path, O_WRONLY | O_CREAT | O_TRUNC);
    if fd < 0 { return false; }
    let n = vfs::vfs_write(&mut t, fd, data.as_ptr(), data.len());
    vfs::vfs_close(&mut t, fd);
    n == data.len() as i32
}

fn get(path: &[u8]) -> Option<Vec<u8>> {
    let mut t = ScratchFds::new();
    let fd = vfs::vfs_open(&mut t, path, O_RDONLY);
    if fd < 0 { return None; }
    let mut out = vec![0u8; 4096];
    let n = vfs::vfs_read(&mut t, fd, out.as_mut_ptr(), out.len());
    vfs::vfs_close(&mut t, fd);
    out.truncate(n.max(0) as usize);
    Some(out)
}

fn names(dir: &[u8]) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let (mut cookie, mut e) = (0, DirEnt::new());
    while let Some(next) = vfs::vfs_readdir(dir, cookie, &mut e).expect("readdir") {
        out.push((String::from_utf8_lossy(e.name()).into_owned(), e.is_dir));
        cookie = next;
    }
    out
}

fn setup() {
    super::vfs_open_close::vfs_once();
    tmpfs_h::clear();
}

fn tree_on(base: &str) {
    let p = |rest: &str| format!("{base}{rest}").into_bytes();
    assert_eq!(vfs::vfs_mkdir(&p("")), Ok(()));
    assert_eq!(vfs::vfs_mkdir(&p("")), Err(FsErr::Exists));
    assert_eq!(vfs::vfs_mkdir(&p("/d")), Ok(()));
    assert_eq!(vfs::vfs_mkdir(&p("/no/deeper")), Err(FsErr::NotFound), "a missing parent");

    assert!(put(&p("/d/f"), b"hello"));
    assert!(put(&p("/top"), b"top"));
    assert_eq!(get(&p("/d/f")).as_deref(), Some(&b"hello"[..]));
    assert_eq!(vfs::vfs_stat(&p("/d/f")).map(|s| (s.size, s.is_dir)), Some((5, false)));
    assert_eq!(vfs::vfs_stat(&p("/d")).map(|s| (s.size, s.is_dir)), Some((1, true)), "a directory's size is its entries");
    assert_eq!(vfs::vfs_stat(&p("/d//f")).map(|s| s.size), Some(5), "an empty component is skipped");
    assert_eq!(names(&p("")), [("d".to_string(), true), ("top".to_string(), false)]);
    assert_eq!(names(&p("/d")), [("f".to_string(), false)]);

    assert!(!put(&p("/top/x"), b"x"), "a file is not a directory");
    let mut t = ScratchFds::new();
    assert!(vfs::vfs_open(&mut t, &p("/d"), O_RDONLY) < 0, "a directory is not opened as a file");

    assert_eq!(vfs::vfs_rename(&p("/d/f"), &p("/d/g")), Ok(()));
    assert_eq!(vfs::vfs_rename(&p("/d/g"), &p("/top")), Ok(()), "a file replaces a file");
    assert_eq!(get(&p("/top")).as_deref(), Some(&b"hello"[..]));
    assert!(vfs::vfs_stat(&p("/d/g")).is_none());
    assert_eq!(vfs::vfs_rename(&p("/none"), &p("/x")), Err(FsErr::NotFound));
    assert_eq!(vfs::vfs_rename(&p("/top"), &p("/d")), Err(FsErr::IsDir), "a file onto a directory");
    assert_eq!(vfs::vfs_mkdir(&p("/d/sub")), Ok(()));
    assert_eq!(vfs::vfs_rename(&p("/d"), &p("/d/sub/in")), Err(FsErr::Invalid), "a directory into itself");
    assert_eq!(vfs::vfs_rename(&p("/d"), &p("/e")), Ok(()), "a directory moves with what it holds");
    assert!(vfs::vfs_stat(&p("/e/sub")).is_some_and(|s| s.is_dir));
    assert!(vfs::vfs_stat(&p("/d")).is_none());

    assert_eq!(vfs::vfs_unlink(&p("/e")), Err(FsErr::IsDir));
    assert_eq!(vfs::vfs_rmdir(&p("/top")), Err(FsErr::NotDir));
    assert_eq!(vfs::vfs_rmdir(&p("/e")), Err(FsErr::NotEmpty));
    assert_eq!(vfs::vfs_unlink(&p("/top")), Ok(()));
    assert_eq!(vfs::vfs_unlink(&p("/top")), Err(FsErr::NotFound));
    assert_eq!(vfs::vfs_rmdir(&p("/e/sub")), Ok(()));
    assert_eq!(vfs::vfs_rmdir(&p("/e")), Ok(()));
    assert_eq!(vfs::vfs_rmdir(&p("")), Ok(()));
    assert!(vfs::vfs_stat(&p("")).is_none());
}

#[test]
fn directories_work_on_root_and_on_tmp() {
    let _g = serial();
    setup();
    tree_on("/rows");
    tree_on("/tmp/rows");
}

#[test]
fn root_and_tmp_are_two_file_systems() {
    let _g = serial();
    setup();
    assert!(put(b"/same", b"root"));
    assert!(put(b"/tmp/same", b"tmp"));
    assert_eq!(get(b"/same").as_deref(), Some(&b"root"[..]));
    assert_eq!(get(b"/tmp/same").as_deref(), Some(&b"tmp"[..]));
    assert_eq!(tmpfs_h::size(b"same"), Some(3), "/tmp/same is the /tmp instance's");
    assert_eq!(vfs::vfs_rename(b"/same", b"/tmp/moved"), Err(FsErr::CrossDevice), "no rename across mounts");
    assert_eq!(vfs::vfs_unlink(b"/same"), Ok(()));
    assert_eq!(vfs::vfs_unlink(b"/tmp/same"), Ok(()));
    assert_eq!(vfs::vfs_statfs(b"/").unwrap().fs_type, tmpfs::FS_TYPE_TMPFS);
    assert_eq!(vfs::vfs_statfs(b"/tmp/x").unwrap().fs_type, tmpfs::FS_TYPE_TMPFS);
    // A path that merely starts like a mount point is not under it.
    assert!(put(b"/tmpx", b"x"));
    assert_eq!(tmpfs_h::size(b"x"), None);
    assert_eq!(vfs::vfs_unlink(b"/tmpx"), Ok(()));
}

#[test]
fn a_full_entry_table_refuses_and_the_other_mount_is_unaffected() {
    let _g = serial();
    setup();
    assert_eq!(vfs::vfs_mkdir(b"/tmp/full"), Ok(()));
    for i in 0..tmpfs::TMPFS_MAX_FILES - 1 {
        assert!(put(format!("/tmp/full/f{i}").as_bytes(), b"."), "file {i} fits");
    }
    assert_eq!(vfs::vfs_statfs(b"/tmp").unwrap().files_free, 0);
    assert!(!put(b"/tmp/full/over", b"."), "the open that would create it is refused");
    assert_eq!(vfs::vfs_mkdir(b"/tmp/full/dir"), Err(FsErr::NoSpace));
    assert_eq!(vfs::vfs_statfs(b"/tmp").unwrap().files_free, 0, "nothing was evicted for it");
    assert_eq!(vfs::vfs_stat(b"/tmp/full/f0").map(|s| s.size), Some(1));

    assert!(put(b"/rootside", b"root still has room"));
    assert_eq!(vfs::vfs_unlink(b"/rootside"), Ok(()));

    assert_eq!(vfs::vfs_unlink(b"/tmp/full/f0"), Ok(()));
    assert!(put(b"/tmp/full/over", b"."), "a freed slot is reusable");
    tmpfs_h::clear();
}

#[test]
fn a_write_past_the_byte_bound_is_refused() {
    let _g = serial();
    setup();
    let max = tmpfs::TMPFS_MAX_BYTES;
    assert!(!put(b"/tmp/big", &vec![1u8; max + 1]), "one file cannot pass the bound");
    assert!(put(b"/tmp/big", &vec![1u8; max]), "the bound itself fits");
    assert_eq!(vfs::vfs_stat(b"/tmp/big").map(|s| s.size), Some(max as u64));

    let mut t = ScratchFds::new();
    let fd = vfs::vfs_open(&mut t, b"/tmp/big", O_WRONLY | O_APPEND);
    assert!(fd >= 0);
    assert_eq!(vfs::vfs_write(&mut t, fd, b"!".as_ptr(), 1), -1);
    vfs::vfs_close(&mut t, fd);
    assert_eq!(vfs::vfs_stat(b"/tmp/big").map(|s| s.size), Some(max as u64));

    assert_eq!(vfs::vfs_mkdir(b"/tmp/keep"), Ok(()));
    assert!(put(b"/tmp/second", &vec![2u8; max / 2]));
    assert!(vfs::vfs_stat(b"/tmp/big").is_none(), "the oldest file made room");
    assert!(vfs::vfs_stat(b"/tmp/keep").is_some_and(|s| s.is_dir));
    let sf = vfs::vfs_statfs(b"/tmp").unwrap();
    assert_eq!(sf.blocks - sf.blocks_free, (max / 2) as u64);
    tmpfs_h::clear();
}

/// **Canary.** `TMPFS_ROOT` built with `evicts` true: the second root write succeeds and the first file is gone.
#[test]
fn only_tmp_evicts_and_root_refuses() {
    let _g = serial();
    setup();
    let max = tmpfs::TMPFS_MAX_BYTES;
    for base in ["/tmp", ""] {
        let (first, second) = (format!("{base}/older"), format!("{base}/newer"));
        assert!(put(first.as_bytes(), &vec![1u8; max * 3 / 4]));
        let wrote = put(second.as_bytes(), &vec![2u8; max / 2]);
        if base.is_empty() {
            assert!(!wrote, "/ refused the write that does not fit");
            assert_eq!(vfs::vfs_stat(first.as_bytes()).map(|s| s.size), Some((max * 3 / 4) as u64),
                "/ kept the older file whole");
            let mut t = ScratchFds::new();
            let fd = vfs::vfs_open(&mut t, second.as_bytes(), O_WRONLY | O_CREAT | O_TRUNC);
            assert!(fd >= 0);
            assert_eq!(vfs::vfs_write(&mut t, fd, vec![2u8; max / 2].as_ptr(), max / 2), -1);
            vfs::vfs_close(&mut t, fd);
            assert_eq!(vfs::vfs_unlink(second.as_bytes()), Ok(()));
        } else {
            assert!(wrote, "/tmp evicted to make room");
            assert!(vfs::vfs_stat(first.as_bytes()).is_none(), "the oldest file was the one evicted");
            assert_eq!(vfs::vfs_unlink(second.as_bytes()), Ok(()));
        }
        if base.is_empty() { assert_eq!(vfs::vfs_unlink(first.as_bytes()), Ok(())); }
    }
    let root = vfs::vfs_statfs(b"/").unwrap();
    assert_eq!(root.blocks_free, root.blocks, "nothing is left on /");
    tmpfs_h::clear();
}

/// Another open cuts or grows the file: the end is where the file ends now.
/// Canary `seek-end-cached-canary`: a write after `lseek(0, SEEK_END)` leaves a hole.
#[test]
fn seek_finds_the_current_end() {
    let _g = serial();
    setup();
    let mut t = ScratchFds::new();
    assert!(put(b"/tmp/e", b"0123456789"));
    let fd = vfs::vfs_open(&mut t, b"/tmp/e", O_RDWR);
    assert_eq!(vfs::vfs_lseek(&mut t, fd, 0, vfs::SEEK_END), 10);
    assert_eq!(vfs::vfs_truncate(b"/tmp/e", 4), Ok(()));
    assert_eq!(vfs::vfs_lseek(&mut t, fd, 0, vfs::SEEK_END), 4, "cut by its name");
    let other = vfs::vfs_open(&mut t, b"/tmp/e", vfs::O_WRONLY | vfs::O_APPEND);
    assert_eq!(vfs::vfs_write(&mut t, other, b"abc".as_ptr(), 3), 3);
    assert_eq!(vfs::vfs_lseek(&mut t, fd, -1, vfs::SEEK_END), 6, "grown by another open");
    vfs::vfs_close(&mut t, other);
    vfs::vfs_close(&mut t, fd);
    assert_eq!(vfs::vfs_unlink(b"/tmp/e"), Ok(()));
}

/// **Canary.** `State::remove` freeing a file that is still open: the descriptor's write after the unlink fails and its bytes are gone.
#[test]
fn a_descriptor_follows_the_file_not_the_name() {
    let _g = serial();
    setup();
    let mut t = ScratchFds::new();
    let used = || {
        let sf = vfs::vfs_statfs(b"/tmp").unwrap();
        (sf.blocks - sf.blocks_free, sf.files - sf.files_free)
    };

    assert!(put(b"/tmp/o", b"hello"));
    let fd = vfs::vfs_open(&mut t, b"/tmp/o", O_RDWR);
    assert!(fd >= 0);
    assert_eq!(vfs::vfs_unlink(b"/tmp/o"), Ok(()));
    assert!(vfs::vfs_stat(b"/tmp/o").is_none());
    assert!(vfs::vfs_open(&mut t, b"/tmp/o", O_RDONLY) < 0, "the name is gone");
    assert_eq!(used(), (5, 1), "the open file still holds its bytes");
    assert_eq!(vfs::vfs_lseek(&mut t, fd, 0, vfs::SEEK_END), 5);
    assert_eq!(vfs::vfs_write(&mut t, fd, b"!".as_ptr(), 1), 1, "a write through the descriptor works");
    assert!(vfs::vfs_stat(b"/tmp/o").is_none(), "and does not make the name again");
    assert!(put(b"/tmp/o", b"new"), "the name is free for another file");
    assert_eq!(vfs::vfs_lseek(&mut t, fd, 0, SEEK_SET), 0);
    let mut b = [0u8; 16];
    assert_eq!(vfs::vfs_read(&mut t, fd, b.as_mut_ptr(), 16), 6);
    assert_eq!(&b[..6], b"hello!", "the descriptor still reads its own file");
    assert_eq!(get(b"/tmp/o").as_deref(), Some(&b"new"[..]));
    assert_eq!(used(), (9, 2));
    vfs::vfs_close(&mut t, fd);
    assert_eq!(used(), (3, 1), "the last close destroys the unlinked file");
    assert_eq!(get(b"/tmp/o").as_deref(), Some(&b"new"[..]));
    assert_eq!(vfs::vfs_unlink(b"/tmp/o"), Ok(()));

    assert!(put(b"/tmp/a", b"AAA") && put(b"/tmp/b", b"BBB"));
    let fd = vfs::vfs_open(&mut t, b"/tmp/b", O_RDONLY);
    assert_eq!(vfs::vfs_rename(b"/tmp/a", b"/tmp/b"), Ok(()));
    assert_eq!(get(b"/tmp/b").as_deref(), Some(&b"AAA"[..]));
    assert_eq!(vfs::vfs_read(&mut t, fd, b.as_mut_ptr(), 16), 3);
    assert_eq!(&b[..3], b"BBB", "the replaced file is still the descriptor's");
    vfs::vfs_close(&mut t, fd);
    assert_eq!(used(), (3, 1));
    let fd = vfs::vfs_open(&mut t, b"/tmp/b", O_RDWR);
    assert_eq!(vfs::vfs_rename(b"/tmp/b", b"/tmp/c"), Ok(()));
    assert_eq!(vfs::vfs_write(&mut t, fd, b"Z".as_ptr(), 1), 1);
    vfs::vfs_close(&mut t, fd);
    assert!(vfs::vfs_stat(b"/tmp/b").is_none(), "a write after a rename does not make the old name");
    assert_eq!(get(b"/tmp/c").as_deref(), Some(&b"ZAA"[..]), "it reached the renamed file");

    let fd = vfs::vfs_open(&mut t, b"/tmp/c", O_RDWR);
    assert!(!put(b"/tmp/big", &vec![0u8; tmpfs::TMPFS_MAX_BYTES]), "only an open file stands in the way");
    assert_eq!(vfs::vfs_stat(b"/tmp/c").map(|s| s.size), Some(3));
    assert_eq!(vfs::vfs_write(&mut t, fd, b"x".as_ptr(), 1), 1);
    vfs::vfs_close(&mut t, fd);
    assert!(put(b"/tmp/big", &vec![0u8; tmpfs::TMPFS_MAX_BYTES]), "closed, it is evicted");
    assert!(vfs::vfs_stat(b"/tmp/c").is_none());
    tmpfs_h::clear();
}

/// **Canary.** `State::cut` keeping the capacity: the heap stays at 100,000.
#[test]
fn a_shrinking_truncate_releases_the_heap() {
    let _g = serial();
    setup();
    let heap = || tmpfs::TMPFS_TMP.heap_bytes();
    assert!(put(b"/tmp/t", &vec![7u8; 100_000]));
    assert_eq!(heap(), 100_000);
    assert_eq!(vfs::vfs_truncate(b"/tmp/t", 10), Ok(()));
    assert_eq!(heap(), 10, "the allocation follows the size down");
    assert_eq!(get(b"/tmp/t").as_deref(), Some(&[7u8; 10][..]), "what is left is intact");
    assert_eq!(vfs::vfs_truncate(b"/tmp/t", 1000), Ok(()));
    assert_eq!(get(b"/tmp/t").map(|v| v.iter().filter(|&&b| b == 0).count()), Some(990), "growth is zeros");
    assert_eq!(vfs::vfs_truncate(b"/tmp/t", 0), Ok(()));
    assert_eq!(heap(), 0);
    tmpfs_h::clear();
}

/// **Canary.** `State::split` bounding the path by the key length (64): the deep file is refused.
#[test]
fn names_have_a_bound_and_paths_are_the_vfs_limit() {
    let _g = serial();
    setup();
    let ok = "n".repeat(tmpfs::TMPFS_NAME_LEN - 1);
    let long = "n".repeat(tmpfs::TMPFS_NAME_LEN);
    assert_eq!(vfs::vfs_mkdir(format!("/tmp/{ok}").as_bytes()), Ok(()));
    assert_eq!(vfs::vfs_mkdir(format!("/tmp/{long}").as_bytes()), Err(FsErr::NameTooLong));
    assert_eq!(vfs::vfs_mkdir(format!("/tmp/{ok}/{ok}").as_bytes()), Ok(()), "two long names in a path");

    let comp = "d".repeat(60);
    let mut dir = String::from("/tmp");
    for _ in 0..8 {
        dir.push('/');
        dir.push_str(&comp);
        assert_eq!(vfs::vfs_mkdir(dir.as_bytes()), Ok(()), "{} bytes", dir.len());
    }
    let file = format!("{dir}/f");
    assert!(file.len() - "/tmp".len() > 64 * 7, "{} bytes in the mount", file.len() - 4);
    assert!(put(file.as_bytes(), b"deep"), "a file 8 directories down");
    assert_eq!(get(file.as_bytes()).as_deref(), Some(&b"deep"[..]));
    assert_eq!(vfs::vfs_stat(file.as_bytes()).map(|s| s.size), Some(4));
    let over = format!("/tmp{}", format!("/{comp}").repeat(vfs::MAX_PATH / (comp.len() + 1) + 1));
    assert!(over.len() - "/tmp".len() > vfs::MAX_PATH);
    assert_eq!(vfs::vfs_mkdir(over.as_bytes()), Err(FsErr::NameTooLong));
    assert!(!put(format!("{over}/f").as_bytes(), b"x"));
    assert_eq!(vfs::vfs_rename(file.as_bytes(), over.as_bytes()), Err(FsErr::NameTooLong));
    tmpfs_h::clear();
}

/// **Canary.** Match mounts by bytes again (`path_starts_with` alone).
#[test]
fn a_doubled_slash_routes_to_the_same_mount() {
    let _g = serial();
    setup();
    assert_eq!(vfs::vfs_mkdir(b"//tmp/dd"), Ok(()));
    assert!(vfs::vfs_stat(b"/tmp/dd").is_some_and(|s| s.is_dir), "made in /tmp");
    assert!(put(b"/tmp//dd///f", b"x"));
    assert_eq!(get(b"///tmp/dd/f").as_deref(), Some(&b"x"[..]));
    assert_eq!(vfs::vfs_rename(b"//tmp/dd/f", b"/tmp/dd/g"), Ok(()));
    assert_eq!(vfs::vfs_unlink(b"/tmp//dd/g"), Ok(()));
    assert_eq!(vfs::vfs_rmdir(b"//tmp//dd"), Ok(()));
    // Nothing went into `/`'s own `tmp` directory (the one the mount shadows).
    let mut e = DirEnt::new();
    assert_eq!(vfs::entry_from(&tmpfs::TMPFS_ROOT, b"tmp", 0, 0, &mut e), Ok(None));
    tmpfs_h::clear();
}

/// **Canary.** `FsPageBacking::pin` doing nothing: the unlink destroys the file under the mapping.
#[test]
fn a_mapping_keeps_a_tmpfs_file_like_an_open_does() {
    use vfs::FileSystem as _;
    let _g = serial();
    setup();
    let back = FsPageBacking::new(&tmpfs::TMPFS_TMP);
    let k = tmpfs_h::make(b"pin");
    tmpfs::TMPFS_TMP.write_at(&k, 0, b"hello").unwrap();
    let pk = PageKey(k.bytes);
    back.pin(&pk);
    assert_eq!(vfs::vfs_unlink(b"/tmp/pin"), Ok(()));
    assert!(vfs::vfs_stat(b"/tmp/pin").is_none());
    assert!(!back.gone(&pk), "the mapping keeps the file");
    let mut b = [0u8; 8];
    assert_eq!(back.read_page(&pk, 0, &mut b), Ok(5));
    back.write_page(&pk, 1, b"E").unwrap();
    assert_eq!(back.read_page(&pk, 0, &mut b), Ok(5));
    assert_eq!(&b[..5], b"hEllo", "a page the mapping dirtied still reaches the file");

    let k2 = tmpfs_h::make(b"pin2");
    tmpfs::TMPFS_TMP.write_at(&k2, 0, b"x").unwrap();
    let pk2 = PageKey(k2.bytes);
    back.pin(&pk2);
    assert!(!put(b"/tmp/big", &vec![0u8; tmpfs::TMPFS_MAX_BYTES]), "only mapped files stand in the way");
    assert_eq!(vfs::vfs_stat(b"/tmp/pin2").map(|s| s.size), Some(1));

    back.unpin(&pk);
    assert!(back.gone(&pk), "the last region's end destroys the unlinked file");
    assert_eq!(back.read_page(&pk, 0, &mut b), Ok(0));
    back.unpin(&pk2);
    assert!(!back.gone(&pk2), "a named file stays");
    assert!(put(b"/tmp/big", &vec![0u8; tmpfs::TMPFS_MAX_BYTES]), "unmapped, it is evictable again");
    tmpfs_h::clear();
}

#[test]
fn the_root_lists_the_other_mount_points() {
    let _g = serial();
    setup();
    let root = names(b"/");
    assert!(root.contains(&("tmp".to_string(), true)), "{root:?}");
    assert!(!root.iter().any(|e| e.0 == "dev"), "{root:?}");
}

/// **Canary.** `fd-skip-stdio-canary` skips 0, 1 and 2 again: the descriptors read 3, 4 and 5.
#[test]
fn three_files_open_on_descriptors_0_1_and_2() {
    let _g = serial();
    setup();
    let mut t = ScratchFds::new();
    let names = [&b"/tmp/f0"[..], b"/tmp/f1", b"/tmp/f2"];
    let fds: Vec<i32> = names.iter().map(|p| vfs::vfs_open(&mut t, p, O_WRONLY | O_CREAT | O_TRUNC)).collect();
    assert_eq!(fds, [0, 1, 2]);
    for (i, &fd) in fds.iter().enumerate() {
        let body = [b'a' + i as u8; 3];
        assert_eq!(vfs::vfs_write(&mut t, fd, body.as_ptr(), body.len()), 3);
    }
    for &fd in &fds {
        vfs::vfs_close(&mut t, fd);
    }
    assert_eq!(get(b"/tmp/f0").as_deref(), Some(&b"aaa"[..]));
    assert_eq!(get(b"/tmp/f1").as_deref(), Some(&b"bbb"[..]));
    assert_eq!(get(b"/tmp/f2").as_deref(), Some(&b"ccc"[..]));
    tmpfs_h::clear();
}

/// The console is a `Cap<Console>` handle, so nothing mounts or creates `/dev`.
#[test]
fn there_is_no_dev_tree() {
    let _g = serial();
    setup();
    let mut t = ScratchFds::new();
    assert!(vfs::vfs_open(&mut t, b"/dev/stdout", O_WRONLY) < 0, "no /dev/stdout");
    assert!(vfs::vfs_open(&mut t, b"/dev/stdin", O_RDONLY) < 0, "no /dev/stdin");
    assert!(vfs::vfs_open(&mut t, b"/dev/null", O_WRONLY | O_CREAT) < 0, "no /dev to create in");
    assert!(vfs::vfs_stat(b"/dev").is_none());
}

/// Every instance counts in one budget: what one holds the other cannot take, `/tmp` makes room only from its own files and never
/// takes the last eighth, which stays for `/`, and a file that shrinks, goes or is not written gives its bytes back.
///
/// Mutants `tmpfs-total-ignored`, `tmpfs-total-kept`, `tmpfs-scratch-takes-all`, `tmpfs-inside-write-counted`.
#[test]
fn instances_share_one_total() {
    use vfs::FileSystem;
    const KB: usize = 1024;
    static BUDGET: tmpfs::Budget = tmpfs::Budget::new(160 * KB);
    static KEEPS: tmpfs::TmpFs = tmpfs::TmpFs::sharing(false, &BUDGET);
    static SCRATCH: tmpfs::TmpFs = tmpfs::TmpFs::sharing(true, &BUDGET);
    let write = |fs: &tmpfs::TmpFs, name: &[u8], at: usize, len: usize| -> Result<usize, FsErr> {
        let key = fs.key_for(name).unwrap();
        fs.create(&key)?;
        fs.write_at(&fs.key_for(name).unwrap(), at as u64, &vec![7u8; len])
    };
    let gone = |fs: &tmpfs::TmpFs, name: &[u8]| fs.unlink(&fs.key_for(name).unwrap()).unwrap();
    let blocks = || (KEEPS.statfs().unwrap().blocks as usize / KB, SCRATCH.statfs().unwrap().blocks as usize / KB);
    let free = || (KEEPS.statfs().unwrap().blocks_free as usize / KB, SCRATCH.statfs().unwrap().blocks_free as usize / KB);
    assert_eq!((blocks(), free()), ((160, 140), (160, 140)), "less than one instance's own bound");

    assert_eq!(write(&KEEPS, b"a", 0, 100 * KB), Ok(100 * KB));
    assert_eq!(free(), (60, 40));
    assert_eq!(write(&SCRATCH, b"x", 0, 41 * KB), Err(FsErr::NoSpace), "the other instance holds the rest");
    assert_eq!(write(&SCRATCH, b"x", 0, 30 * KB), Ok(30 * KB));
    assert_eq!(write(&KEEPS, b"b", 0, 31 * KB), Err(FsErr::NoSpace), "scratch files are not evicted for /");
    assert_eq!(write(&SCRATCH, b"y", 0, 40 * KB), Ok(40 * KB), "its own oldest file made room");
    assert_eq!(SCRATCH.stat(&SCRATCH.key_for(b"x").unwrap()).err(), Some(FsErr::NotFound));

    // `/tmp` is full, and `/` still has its share.
    assert_eq!(free(), (20, 0));
    assert_eq!(write(&KEEPS, b"b", 0, 20 * KB), Ok(20 * KB), "a full /tmp blocks /");
    assert_eq!(free(), (0, 0));

    // A write inside a file takes nothing, one that grows it does.
    assert_eq!(write(&KEEPS, b"a", 10, KB), Ok(KB));
    assert_eq!(write(&SCRATCH, b"y", 10, KB), Ok(KB), "the total is past what /tmp may bring it to, and this adds nothing");
    assert_eq!(write(&KEEPS, b"a", 100 * KB, 1), Err(FsErr::NoSpace));
    KEEPS.truncate(&KEEPS.key_for(b"a").unwrap(), 20 * KB as u64).unwrap();
    assert_eq!(free(), (80, 60));
    gone(&KEEPS, b"a");
    gone(&KEEPS, b"b");
    gone(&SCRATCH, b"y");
    assert_eq!(free(), (160, 140));
}
