// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Two writers of one data sector, which is read, changed and written: the page cache's write-back and a caller. The first to
//! read it is stopped before its bytes land, and the second must not end meanwhile, or the first undoes it. The file's turn
//! (`file_writers`) does not help, since a write-back takes none: the volume's turn does.
//!
//! Mutants `fat-append-out-of-turn`, `fat-page-write-out-of-turn`: a write takes no turn of the volume, and the bytes of the
//! second writer are gone. The other two tests go red with the same edit.

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::{Duration, Instant};

use super::pagecache::FsPageBacking;
use super::vfs::{self, FileSystem as _, InodeKey, ScratchFds};
use super::{fat32, vfs_open_close};
use azos_mm::pager::PageBacking as _;

static STOPPED: AtomicBool = AtomicBool::new(false);
static SECOND_DONE: AtomicBool = AtomicBool::new(false);
thread_local!(static FIRST: Cell<bool> = const { Cell::new(false) });

/// The first writer's first device write waits for the second writer, for a while: with the claim, that one waits for it.
fn stop_first() {
    if !FIRST.with(|f| f.replace(false)) { return; }
    STOPPED.store(true, SeqCst);
    let t = Instant::now();
    while !SECOND_DONE.load(SeqCst) && t.elapsed() < Duration::from_millis(300) {
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn key() -> InodeKey {
    fat32::FAT32_FS.key_for(b"race.bin").expect("a legal name")
}

/// What the flusher does with a page whose file is `bytes` long.
fn write_back(bytes: &[u8]) {
    let back = FsPageBacking::new(&fat32::FAT32_FS);
    assert_eq!(back.write_page(&FsPageBacking::page_key(&key()), 0, bytes), Ok(()));
}

fn write_at(at: u64, bytes: &[u8]) {
    assert_eq!(fat32::FAT32_FS.write_at(&key(), at, bytes), Ok(bytes.len()));
}

fn append(bytes: &[u8]) {
    let mut t = ScratchFds::new();
    let fd = vfs::vfs_open(&mut t, b"/fat/RACE.BIN", vfs::O_WRONLY | vfs::O_APPEND);
    assert!(fd >= 0, "open");
    assert_eq!(vfs::vfs_write(&mut t, fd, bytes.as_ptr(), bytes.len()), bytes.len() as i32);
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);
}

/// The file, `before` ones long, after `second` ran while `first` had read the sector and not written it.
fn after(before: usize, first: impl FnOnce() + Send, second: impl FnOnce() + Send) -> Vec<u8> {
    let _g = super::serial();
    let _wt = super::write_through();
    vfs_open_close::fresh_volume();
    assert_eq!(fat32::FAT32_FS.create(&key()), Ok(()));
    write_at(0, &vec![1; before]);
    STOPPED.store(false, SeqCst);
    SECOND_DONE.store(false, SeqCst);
    fs_test_drivers::disk_before_write(Some(stop_first));
    let stopped = std::thread::scope(|s| {
        s.spawn(|| {
            FIRST.with(|f| f.set(true));
            first();
        });
        let t = Instant::now();
        while !STOPPED.load(SeqCst) && t.elapsed() < Duration::from_secs(5) { std::thread::yield_now(); }
        let stopped = STOPPED.load(SeqCst);
        second();
        SECOND_DONE.store(true, SeqCst);
        stopped
    });
    fs_test_drivers::disk_before_write(None);
    assert!(stopped, "the first writer reaches the device");
    vfs_open_close::on_disk(b"race.bin")
}

#[test]
fn append_outlives_page_write() {
    let got = after(300, || write_back(&[2; 300]), || append(&[3; 100]));
    assert_eq!(got, [vec![2; 300], vec![3; 100]].concat());
}

#[test]
fn page_write_outlives_append() {
    let got = after(300, || append(&[3; 100]), || write_back(&[2; 300]));
    assert_eq!(got, [vec![2; 300], vec![3; 100]].concat());
}

/// The zeros between the old end and a write past it begin in the sector of the old end.
#[test]
fn page_write_outlives_hole() {
    let got = after(300, || write_at(350, &[3; 50]), || write_back(&[2; 300]));
    assert_eq!(got, [vec![2; 300], vec![0; 50], vec![3; 50]].concat());
}

/// A whole sector is not read before it is written, and waits all the same.
#[test]
fn whole_sector_outlives_part() {
    let got = after(512, || write_at(0, &[3; 100]), || write_back(&[2; 512]));
    assert_eq!(got, vec![2; 512]);
}
