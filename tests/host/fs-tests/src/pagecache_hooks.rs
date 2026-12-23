// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Canary: `page_cache_installed` answering `true` always (or the install
//! not storing the table) -> red.
//! Canary: `fat32_read` passing `retain: true` -> the installed half red.

#![cfg(test)]

use super::{fat32, image::Geom, serial, vfs, vfs_open_close};
use fs_test_drivers::disk_stats;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use vfs::{FileSystem, FsErr, InodeKey, PageCacheHooks};

/// A table whose cache serves nothing: the install is what is under test.
static NONE: PageCacheHooks = PageCacheHooks {
    read: |_, _, _, _, _, _| None,
    write: |_, _, _, _, _, _| None,
    writeback: |_, _| -> Result<(), FsErr> { Ok(()) },
    flush_fs: |_| Ok(()),
    drop: |_, _: Option<&InodeKey>, _| {},
    expire: |_, _: Option<&InodeKey>| {},
    rekey: |_, _: &dyn Fn(&InodeKey) -> Option<InodeKey>| {},
    capacity_pages: || 1,
    domain: || 0,
    domain_budget: |_| usize::MAX,
    now_ms: || 1,
    wake: || {},
};

#[test]
fn installing_and_removing_the_hooks_is_what_page_cache_installed_says() {
    let _g = serial();
    vfs::vfs_page_cache_hooks(None);
    assert!(!vfs::page_cache_installed(), "no kernel, no cache");
    vfs::vfs_page_cache_hooks(Some(&NONE));
    assert!(vfs::page_cache_installed());
    vfs::vfs_page_cache_hooks(None);
    assert!(!vfs::page_cache_installed(), "removed again");
}

fn handle_read(name: &[u8], len: usize) -> Vec<u8> {
    let h = fat32::fat32_open(fat32::Volume::assume_mounted(), name, fat32::open_flags::READ).expect("open");
    let mut buf = vec![0u8; len];
    assert_eq!(fat32::fat32_read(h, &mut buf), Ok(len));
    assert_eq!(fat32::fat32_close(h), Ok(()));
    buf
}

#[test]
fn the_handle_api_retains_nothing_when_a_page_cache_is_installed() {
    let _g = serial();
    let data: Vec<u8> = (0..4096usize).map(|p| (p % 251 + 1) as u8).collect();
    vfs_open_close::fresh_volume();
    assert_eq!(crate::root_io::write_file(b"HND     BIN", &data), Ok(()));
    assert_eq!(fat32::fat32_sync(), Ok(()));
    let total = Geom::default().total_sectors as u32;

    for installed in [true, false] {
        for s in 0..total { fat32::fat32_cache_invalidate(s); }
        vfs::vfs_page_cache_hooks(installed.then_some(&NONE));
        assert_eq!(handle_read(b"/HND.BIN", data.len()), data);
        let (r1, _) = disk_stats();
        assert_eq!(handle_read(b"/HND.BIN", data.len()), data);
        let again = disk_stats().0 - r1;
        vfs::vfs_page_cache_hooks(None);
        if installed {
            assert!(again > 0, "with a page cache the block cache retains no file data read through the handle API");
        } else {
            assert_eq!(again, 0, "without one it keeps the data, as before");
        }
    }
}

static RENAMES: AtomicBool = AtomicBool::new(false);
static NAME_REUSED: AtomicBool = AtomicBool::new(false);
static DROPPED: AtomicBool = AtomicBool::new(false);
static EXPIRED: AtomicBool = AtomicBool::new(false);
static IN_TURN: AtomicBool = AtomicBool::new(false);

fn log_key() -> InodeKey {
    fat32::FAT32_FS.key_for(b"log.bin").expect("a legal name")
}

/// Another task runs while a write through a handle has the file's pages written back, before it has its turn: it renames the file and
/// makes a new one under the old name.
fn renamed_meanwhile(_: &'static dyn FileSystem, _: &InodeKey) -> Result<(), FsErr> {
    if RENAMES.swap(false, SeqCst) {
        assert_eq!(fat32::FAT32_FS.rename(b"log.bin", b"old.bin"), Ok(()));
        assert_eq!(fat32::FAT32_FS.create(&log_key()), Ok(()));
        NAME_REUSED.store(true, SeqCst);
    }
    Ok(())
}

fn note_drop(_: &'static dyn FileSystem, key: Option<&InodeKey>, _: u64) {
    if NAME_REUSED.load(SeqCst) && key == Some(&log_key()) { DROPPED.store(true, SeqCst); }
}

fn note_expire(_: &'static dyn FileSystem, key: Option<&InodeKey>) {
    if key.is_some() {
        EXPIRED.store(true, SeqCst);
        IN_TURN.store(!fat32::fat32_locks_available(), SeqCst);
    }
}

static REUSE: PageCacheHooks = PageCacheHooks {
    read: |_, _, _, _, _, _| None,
    write: |_, _, _, _, _, _| None,
    writeback: renamed_meanwhile,
    flush_fs: |_| Ok(()),
    drop: note_drop,
    expire: note_expire,
    rekey: |_, _: &dyn Fn(&InodeKey) -> Option<InodeKey>| {},
    capacity_pages: || 1,
    domain: || 0,
    domain_budget: |_| usize::MAX,
    now_ms: || 1,
    wake: || {},
};

/// A write whose handle ended while it waited fails, and the dirty pages of the file that has the name now stay. One that lands marks its
/// own as old while it has the volume's turn, and drops no page by name.
///
/// Mutants: `fat-failed-write-forgets`, `fat-write-expires-out-of-turn`.
#[test]
fn failed_handle_write_drops_nothing() {
    use fat32::{fat32_open, fat32_write, open_flags, Volume};
    let _g = serial();
    vfs_open_close::fresh_volume();
    assert_eq!(fat32::FAT32_FS.create(&log_key()), Ok(()));
    let open = || fat32_open(Volume::assume_mounted(), b"/LOG.BIN", open_flags::WRITE).expect("open");
    let ended = open();
    NAME_REUSED.store(false, SeqCst);
    DROPPED.store(false, SeqCst);
    EXPIRED.store(false, SeqCst);
    RENAMES.store(true, SeqCst);
    vfs::vfs_page_cache_hooks(Some(&REUSE));
    let failed = fat32_write(ended, b"late");
    let lost = EXPIRED.load(SeqCst);
    let landed = fat32_write(open(), b"record");
    let (own, in_turn) = (EXPIRED.load(SeqCst), IN_TURN.load(SeqCst));
    vfs::vfs_page_cache_hooks(None);
    assert!(NAME_REUSED.load(SeqCst), "premise: the name changed hands during the write");
    assert!(failed.is_err(), "{failed:?}");
    assert!(!lost, "the new file's dirty pages were dropped");
    assert_eq!((landed, own), (Ok(6), true), "a write that lands leaves the file's pages old");
    assert!(in_turn, "the name could be another file's by the time its pages are chosen");
    assert!(!DROPPED.load(SeqCst), "pages dropped by name");
}
