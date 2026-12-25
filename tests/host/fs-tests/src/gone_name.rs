// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What an open FAT32 file is after its name goes: `Stale` after an unlink or a replace, the same file after a rename. Nothing
//! written through it makes the name again or lands in a later file of that name.
//!
//! Canary `gone-name-comes-back-canary` (an open file keeps its path, and a write makes the name): `unlinked_file_is_stale` and
//! `open_file_follows_its_name` go red.

#[path = "new_name.rs"]
mod new_name;

use super::vfs::{self, FileSystem, FsErr, ScratchFds, O_CREAT, O_RDWR};
use super::{fat32, l11b, serial};

fn setup() {
    super::truncate_grow::mount_big_volume();
    super::vfs_open_close::vfs_once();
}

fn open(t: &mut ScratchFds, path: &[u8], flags: u32) -> i32 {
    let fd = vfs::vfs_open(t, path, flags);
    assert!(fd >= 0, "{}", String::from_utf8_lossy(path));
    fd
}

/// The count, or the error's word.
fn put(t: &mut ScratchFds, fd: i32, data: &[u8]) -> i32 {
    vfs::vfs_write(t, fd, data.as_ptr(), data.len())
}

fn make(path: &[u8], data: &[u8]) {
    let mut t = ScratchFds::new();
    let fd = open(&mut t, path, O_RDWR | O_CREAT);
    assert_eq!(put(&mut t, fd, data), data.len() as i32);
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);
}

fn read(path: &[u8]) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 8192];
    match vfs::vfs_read_whole(path, &mut buf, 4096, &mut |_| {}) {
        vfs::WholeFile::Read(n) => { buf.truncate(n); Some(buf) }
        vfs::WholeFile::Absent => None,
        _ => panic!("{} does not read", String::from_utf8_lossy(path)),
    }
}

const STALE: i32 = FsErr::Stale.errno() as i32;

/// `f` with the page cache and without.
fn each_way(f: impl Fn()) {
    let _g = serial();
    for cached in [false, true] {
        setup();
        let _c = cached.then(|| l11b::install(1024, 64));
        f();
    }
}

#[test]
fn unlinked_file_is_stale() {
    each_way(|| {
        make(b"/fat/A.BIN", b"first");
        let mut t = ScratchFds::new();
        let fd = open(&mut t, b"/fat/A.BIN", O_RDWR);
        assert_eq!(put(&mut t, fd, b"dirty"), 5);
        assert_eq!(vfs::vfs_unlink(b"/fat/A.BIN"), Ok(()));
        assert_eq!(put(&mut t, fd, b"after"), STALE);
        let mut b = [0u8; 4];
        assert_eq!(vfs::vfs_read(&mut t, fd, b.as_mut_ptr(), 4), STALE);
        assert!(vfs::fd_file_backing(&t, fd).is_none(), "it can still be mapped");
        assert_eq!(read(b"/fat/A.BIN"), None, "the write made the name again");

        make(b"/fat/A.BIN", b"another file");
        assert_eq!(put(&mut t, fd, b"XX"), STALE);
        assert_eq!(vfs::vfs_close(&mut t, fd), 0);
        assert_eq!(read(b"/fat/A.BIN").as_deref(), Some(&b"another file"[..]));
        assert_eq!(vfs::vfs_unlink(b"/fat/A.BIN"), Ok(()));
    });
}

#[test]
fn open_file_follows_its_name() {
    each_way(|| {
        make(b"/fat/FROM.BIN", b"moved ");
        make(b"/fat/TO.BIN", b"replaced");
        let mut t = ScratchFds::new();
        let from = open(&mut t, b"/fat/FROM.BIN", O_RDWR);
        let to = open(&mut t, b"/fat/TO.BIN", O_RDWR);
        assert_eq!(vfs::vfs_rename(b"/fat/FROM.BIN", b"/fat/TO.BIN"), Ok(()));
        assert_eq!(vfs::vfs_lseek(&mut t, from, 6, vfs::SEEK_SET), 6);
        assert_eq!(put(&mut t, from, b"file"), 4);
        assert_eq!(put(&mut t, to, b"lost"), STALE);
        assert_eq!((read(b"/fat/TO.BIN").as_deref(), read(b"/fat/FROM.BIN")), (Some(&b"moved file"[..]), None));

        assert_eq!(vfs::vfs_replace_file(b"/fat/TO.BIN", b"whole"), Ok(()));
        assert_eq!(put(&mut t, from, b"lost"), STALE);
        assert_eq!(read(b"/fat/TO.BIN").as_deref(), Some(&b"whole"[..]));
        for fd in [from, to] { assert_eq!(vfs::vfs_close(&mut t, fd), 0); }
    });
}

/// The files under a directory go along with it. A name next to it that begins the same does not.
///
/// Mutant: `rename-dir-forgets-children`.
#[test]
fn open_file_follows_its_directory() {
    each_way(|| {
        for d in [&b"/fat/D"[..], b"/fat/DD"] { assert_eq!(vfs::vfs_mkdir(d), Ok(())); }
        make(b"/fat/D/F.BIN", b"in");
        make(b"/fat/DD/F.BIN", b"by");
        let mut t = ScratchFds::new();
        let (inside, beside) = (open(&mut t, b"/fat/D/F.BIN", O_RDWR), open(&mut t, b"/fat/DD/F.BIN", O_RDWR));
        assert_eq!(vfs::vfs_rename(b"/fat/D", b"/fat/E"), Ok(()));
        for fd in [inside, beside] {
            assert_eq!(vfs::vfs_lseek(&mut t, fd, 2, vfs::SEEK_SET), 2);
            assert_eq!(put(&mut t, fd, b"!"), 1);
            assert_eq!(vfs::vfs_close(&mut t, fd), 0);
        }
        assert_eq!(read(b"/fat/E/F.BIN").as_deref(), Some(&b"in!"[..]));
        assert_eq!(read(b"/fat/DD/F.BIN").as_deref(), Some(&b"by!"[..]));
    });
}

/// What every file system that takes writes owes the page cache ([`FileSystem::write_inside`]): the write-back of a page leaves the
/// file its size, before and after a cut, and makes no file. `name` is free in `fs`.
pub(super) fn page_write_contract(fs: &dyn FileSystem, name: &[u8]) {
    let named = || fs.key_for(name).expect("a legal name");
    assert!(matches!(fs.write_inside(&named(), 0, &[1; 512]), Err(FsErr::NotFound | FsErr::Stale)));
    assert!(fs.write_at(&named(), 0, &[1; 512]).is_err());
    assert!(fs.stat(&named()).is_err(), "a write made the file");
    assert_eq!(fs.create(&named()), Ok(()));
    let k = named();
    assert_eq!(fs.write_at(&k, 0, &[1; 100]), Ok(100));
    for (len, byte) in [(100usize, 2u8), (40, 3)] {
        assert_eq!(fs.truncate(&k, len as u64), Ok(()));
        assert_eq!(fs.write_inside(&k, 0, &[byte; 512]), Ok(512));
        assert_eq!(fs.write_inside(&k, 4096, &[9; 512]), Ok(512));
        assert_eq!(fs.stat(&k).map(|s| s.size), Ok(len as u64), "a write-back lengthened the file");
        let mut got = vec![0u8; len];
        assert_eq!(fs.read_at(&k, 0, &mut got), Ok(len));
        assert_eq!(got, vec![byte; len]);
    }
    assert_eq!(fs.unlink(&k), Ok(()));
    assert!(matches!(fs.write_inside(&k, 0, &[1; 512]), Err(FsErr::NotFound | FsErr::Stale)));
    assert!(fs.stat(&named()).is_err(), "a write-back brought the file back");
}

/// Mutants: `fat-page-write-lengthens`, `tmpfs-page-write-lengthens`.
#[test]
fn page_write_never_lengthens() {
    let _g = serial();
    setup();
    page_write_contract(&fat32::FAT32_FS, b"PAGE.BIN");
    page_write_contract(&super::tmpfs::TMPFS_TMP, b"page.bin");
}
