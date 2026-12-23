// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A write to a FAT32 file after its name went or moved. FAT32 knows a file by its name only: the write must not make the name again,
//! and must not land in whatever file has it next.

use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

use super::pagecache::FsPageBacking;
use super::vfs::{self, FileSystem, FsErr, InodeKey, PageCacheHooks, ScratchFds, O_CREAT, O_RDWR};
use super::{fat32, l11b, serial, vfs_open_close};
use azos_mm::pager::PageBacking as _;

const FAT: &fat32::Fat32Fs = &fat32::FAT32_FS;

fn key(name: &[u8]) -> InodeKey {
    FAT.key_for(name).expect("a legal name")
}

fn open(t: &mut ScratchFds, path: &[u8]) -> i32 {
    let fd = vfs::vfs_open(t, path, O_RDWR | O_CREAT);
    assert!(fd >= 0, "{}", String::from_utf8_lossy(path));
    fd
}

/// The count, or the error's word.
fn put(t: &mut ScratchFds, fd: i32, data: &[u8]) -> i32 {
    vfs::vfs_write(t, fd, data.as_ptr(), data.len())
}

fn stale() -> i32 {
    FsErr::Stale.errno() as i32
}

fn make(path: &[u8], data: &[u8]) {
    let mut t = ScratchFds::new();
    let fd = open(&mut t, path);
    assert_eq!(put(&mut t, fd, data), data.len() as i32);
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);
}

fn holds(name: &[u8], data: &[u8]) {
    assert_eq!(vfs::page_cache_flush_file(FAT, &key(name)), Ok(()));
    assert_eq!(vfs_open_close::on_disk(name), data, "{}", String::from_utf8_lossy(name));
}

fn absent(name: &[u8]) -> bool {
    FAT.stat(&key(name)) == Err(FsErr::NotFound)
}

/// `f` with the page cache and without.
fn each_way(f: impl Fn()) {
    let _g = serial();
    for cached in [false, true] {
        vfs_open_close::fresh_volume();
        let _c = cached.then(|| l11b::install(1024, 64));
        f();
    }
}

/// Neither a write nor the write-back of a page makes a file. The page has nowhere to go, which is no failure of the volume.
///
/// **Canary** `gone-name-comes-back-canary`: the file is there. Mutant `page-of-a-gone-file-fails`.
#[test]
fn write_makes_no_file() {
    each_way(|| {
        let k = key(b"late.bin");
        assert_eq!(FAT.write_at(&k, 600, b"late"), Err(FsErr::Stale));
        assert_eq!(FsPageBacking::new(FAT).write_page(&FsPageBacking::page_key(&k), 0, b"page"), Ok(()));
        assert!(absent(b"late.bin"), "the name came back");
    });
}

/// Mutant: `unlink-tells-nobody`.
#[test]
fn unlinked_file_takes_no_write() {
    each_way(|| {
        make(b"/fat/LATE.BIN", b"first");
        let mut t = ScratchFds::new();
        let fd = open(&mut t, b"/fat/LATE.BIN");
        let adds = vfs::vfs_open(&mut t, b"/fat/LATE.BIN", vfs::O_WRONLY | vfs::O_APPEND);
        assert_eq!(put(&mut t, fd, b"FI"), 2);
        assert_eq!(vfs::vfs_unlink(b"/fat/LATE.BIN"), Ok(()));
        assert_eq!((put(&mut t, fd, b"after"), put(&mut t, adds, b"after")), (stale(), stale()));
        assert!(absent(b"late.bin"), "the name came back");

        make(b"/fat/LATE.BIN", b"another file");
        assert_eq!(put(&mut t, fd, b"XX"), stale());
        holds(b"late.bin", b"another file");
        for fd in [fd, adds] { assert_eq!(vfs::vfs_close(&mut t, fd), 0); }
    });
}

/// A log that is renamed while its writer has it open: what is written later is in the renamed file, and the file that was there is gone.
///
/// Mutant: `rename-tells-nobody`.
#[test]
fn open_file_follows_rename() {
    each_way(|| {
        make(b"/fat/LOG.BIN", b"old ");
        make(b"/fat/OLD.BIN", b"replaced");
        let mut t = ScratchFds::new();
        let (log, replaced) = (open(&mut t, b"/fat/LOG.BIN"), open(&mut t, b"/fat/OLD.BIN"));
        assert_eq!(vfs::vfs_rename(b"/fat/LOG.BIN", b"/fat/OLD.BIN"), Ok(()));
        assert_eq!(vfs::vfs_lseek(&mut t, log, 4, vfs::SEEK_SET), 4);
        assert_eq!(put(&mut t, log, b"record"), 6);
        assert_eq!(put(&mut t, replaced, b"lost"), stale());
        assert!(absent(b"log.bin"), "the name came back");
        holds(b"old.bin", b"old record");
        for fd in [log, replaced] { assert_eq!(vfs::vfs_close(&mut t, fd), 0); }
    });
}

/// A file under a directory goes along with it, and one next to it whose name begins the same does not.
///
/// Mutant: `rename-dir-tells-no-child`.
#[test]
fn child_follows_its_directory() {
    each_way(|| {
        for d in [&b"/fat/LOG"[..], b"/fat/LOGS"] { assert_eq!(vfs::vfs_mkdir(d), Ok(())); }
        make(b"/fat/LOG/A.BIN", b"a");
        make(b"/fat/LOGS/A.BIN", b"s");
        let mut t = ScratchFds::new();
        let (under, beside) = (open(&mut t, b"/fat/LOG/A.BIN"), open(&mut t, b"/fat/LOGS/A.BIN"));
        assert_eq!(vfs::vfs_rename(b"/fat/LOG", b"/fat/KEPT"), Ok(()));
        assert_eq!(vfs::vfs_mkdir(b"/fat/LOG"), Ok(()));
        make(b"/fat/LOG/A.BIN", b"another file");
        assert_eq!((put(&mut t, under, b"mine"), put(&mut t, beside, b"next")), (4, 4));
        for (name, data) in [(&b"kept/a.bin"[..], &b"mine"[..]), (b"logs/a.bin", b"next"), (b"log/a.bin", b"another file")] { holds(name, data); }
        for fd in [under, beside] { assert_eq!(vfs::vfs_close(&mut t, fd), 0); }
    });
}

/// A rename queues before the append, while the descriptor still has the old name.
/// When the append's turn comes it must ask for the file's name again.
///
/// Mutant: `append-keeps-the-old-name`.
#[test]
fn waiting_append_follows_rename() {
    let _g = serial();
    let _wt = crate::write_through();
    vfs_open_close::fresh_volume();
    make(b"/fat/LOG.BIN", b"old ");
    let mut t = ScratchFds::new();
    let fd = vfs::vfs_open(&mut t, b"/fat/LOG.BIN", vfs::O_WRONLY | vfs::O_APPEND);
    assert!(fd >= 0);
    let name = key(b"log.bin");
    let turn = vfs::vfs_write_turn(FAT, &name).expect("a file turn");
    let queued = |count| {
        let since = std::time::Instant::now();
        while vfs::vfs_writers_of(FAT, &name) < count && since.elapsed().as_secs() < 5 {
            std::thread::yield_now();
        }
        vfs::vfs_writers_of(FAT, &name) >= count
    };
    let (renamed, landed, premise) = std::thread::scope(|s| {
        let rename = s.spawn(|| vfs::vfs_rename(b"/fat/LOG.BIN", b"/fat/OLD.BIN"));
        let first = queued(2);
        let append = s.spawn(move || {
            let n = put(&mut t, fd, b"mine");
            assert_eq!(vfs::vfs_close(&mut t, fd), 0);
            n
        });
        let both = queued(3);
        drop(turn);
        (rename.join().unwrap(), append.join().unwrap(), first && both)
    });
    assert!(premise, "rename and append queued behind the file turn");
    assert_eq!((renamed, landed), (Ok(()), 4));
    assert!(absent(b"log.bin"));
    holds(b"old.bin", b"old mine");
}

/// Mutant: `replace-tells-nobody`.
#[test]
fn replaced_file_takes_no_write() {
    each_way(|| {
        make(b"/fat/CONF.BIN", b"first");
        let mut t = ScratchFds::new();
        let fd = open(&mut t, b"/fat/CONF.BIN");
        assert_eq!(vfs::vfs_replace_file(b"/fat/CONF.BIN", b"whole"), Ok(()));
        assert_eq!(put(&mut t, fd, b"XX"), stale());
        holds(b"conf.bin", b"whole");
        assert_eq!(vfs::vfs_close(&mut t, fd), 0);
    });
}

static ARMED: AtomicBool = AtomicBool::new(false);
static NAME_FREE: AtomicBool = AtomicBool::new(false);
static NEXT_OPENED: AtomicBool = AtomicBool::new(false);

fn made_at_once(_: &'static dyn FileSystem, _: Option<&InodeKey>, _: u64) {
    if absent(b"late.bin") && ARMED.swap(false, SeqCst) {
        NAME_FREE.store(true, SeqCst);
        let since = std::time::Instant::now();
        while vfs::vfs_writers_of(FAT, &key(b"late.bin")) < 2
            && !NEXT_OPENED.load(SeqCst) && since.elapsed().as_secs() < 5
        {
            std::thread::yield_now();
        }
    }
}

static AT_ONCE: PageCacheHooks = PageCacheHooks {
    read: |_, _, _, _, _, _| None,
    write: |_, _, _, _, _, _| None,
    writeback: |_, _| Ok(()),
    flush_fs: |_| Ok(()),
    drop: made_at_once,
    expire: made_at_once_expire,
    rekey: |_, _| {},
    capacity_pages: || 1,
    domain: || 0,
    domain_budget: |_| usize::MAX,
    now_ms: || 1,
    wake: || {},
};

fn made_at_once_expire(fs: &'static dyn FileSystem, key: Option<&InodeKey>) {
    made_at_once(fs, key, 0);
}

/// The open of a new file of the name is not taken for one of the file that went.
#[test]
fn next_file_is_not_gone() {
    let _g = serial();
    vfs_open_close::fresh_volume();
    make(b"/fat/LATE.BIN", b"first");
    NAME_FREE.store(false, SeqCst);
    NEXT_OPENED.store(false, SeqCst);
    ARMED.store(true, SeqCst);
    vfs::vfs_page_cache_hooks(Some(&AT_ONCE));
    let (unlinked, (mut t, fd)) = std::thread::scope(|s| {
        let next = s.spawn(|| {
            let since = std::time::Instant::now();
            while !NAME_FREE.load(SeqCst) && since.elapsed().as_secs() < 5 {
                std::thread::yield_now();
            }
            assert!(NAME_FREE.load(SeqCst));
            let mut t = ScratchFds::new();
            let fd = open(&mut t, b"/fat/LATE.BIN");
            NEXT_OPENED.store(true, SeqCst);
            (t, fd)
        });
        (vfs::vfs_unlink(b"/fat/LATE.BIN"), next.join().unwrap())
    });
    vfs::vfs_page_cache_hooks(None);
    assert_eq!(unlinked, Ok(()));
    assert_eq!(put(&mut t, fd, b"mine"), 4);
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);
    holds(b"late.bin", b"mine");
}
