// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A file of a device is made longer by one caller at a time. Else one that is still writing bytes past the old end meets another's
//! new end, a reader caches the page between them as zeros, and nothing drops it once the bytes land.
//!
//! **Canary** `append-unclaimed-canary`: nobody waits.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::vfs::{self, FileStat, FileSystem, FsErr, InodeKey, ScratchFds};

/// One file, on a device whose writes stop at a gate.
struct Dev;

static DEV: Dev = Dev;
static DATA: Mutex<Vec<u8>> = Mutex::new(Vec::new());
static GATE: AtomicBool = AtomicBool::new(true);
static AT_GATE: AtomicUsize = AtomicUsize::new(0);

impl FileSystem for Dev {
    fn fs_type(&self) -> u32 { 0x4743 }
    fn mount(&self) -> Result<(), FsErr> { Ok(()) }
    fn sync(&self) -> Result<(), FsErr> { Ok(()) }
    fn follows_links(&self) -> bool { false }
    fn streaming(&self) -> bool { true }
    fn key_for(&self, name: &[u8]) -> Option<InodeKey> {
        let mut k = vfs::ZEROED_KEY;
        k.bytes[..name.len()].copy_from_slice(name);
        Some(k)
    }
    fn stat(&self, _: &InodeKey) -> Result<FileStat, FsErr> { Ok(FileStat::file(DATA.lock().unwrap().len() as u64, 0)) }
    fn read_all(&self, k: &InodeKey, _: &FileStat, dst: &mut [u8]) -> Result<usize, FsErr> { self.read_at(k, 0, dst) }
    fn write_all(&self, _: &InodeKey, _: &[u8]) -> Result<(), FsErr> { Err(FsErr::Io) }
    fn unlink(&self, _: &InodeKey) -> Result<(), FsErr> { Err(FsErr::Io) }
    fn read_at(&self, _: &InodeKey, _: u64, _: &mut [u8]) -> Result<usize, FsErr> { Err(FsErr::Io) }
    fn write_at(&self, _: &InodeKey, off: u64, src: &[u8]) -> Result<usize, FsErr> {
        AT_GATE.fetch_add(1, SeqCst);
        wait_for(|| GATE.load(SeqCst));
        let mut data = DATA.lock().unwrap();
        let end = off as usize + src.len();
        if data.len() < end { data.resize(end, 0); }
        data[off as usize..end].copy_from_slice(src);
        Ok(src.len())
    }
    fn write_inside(&self, k: &InodeKey, off: u64, src: &[u8]) -> Result<usize, FsErr> { self.write_at(k, off, src) }
    fn truncate(&self, _: &InodeKey, len: u64) -> Result<(), FsErr> {
        DATA.lock().unwrap().resize(len as usize, 0);
        Ok(())
    }
}

/// Whether `cond` came true in time.
fn wait_for(cond: impl Fn() -> bool) -> bool {
    let t = Instant::now();
    while !cond() {
        if t.elapsed() > Duration::from_secs(10) { return false; }
        std::thread::sleep(Duration::from_micros(100));
    }
    true
}

fn write(at: i64, bytes: &[u8]) {
    let mut t = ScratchFds::new();
    let fd = vfs::vfs_open(&mut t, b"/fake/f", vfs::O_RDWR);
    assert!(fd >= 0, "open");
    assert_eq!(vfs::vfs_lseek(&mut t, fd, at, vfs::SEEK_SET), at);
    assert_eq!(vfs::vfs_write(&mut t, fd, bytes.as_ptr(), bytes.len()), bytes.len() as i32);
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);
}

/// Runs `other` while a writer of 300 bytes at the start of the file, `before` long, is in the device. `early`: `other` did not wait. The caller holds `serial` until it has read `DATA`.
fn beside_a_writer(before: usize, other: impl Fn() + Sync, early: impl Fn(bool) -> bool + Sync) -> bool {
    super::vfs_root_once();
    *DATA.lock().unwrap() = vec![9; before];
    AT_GATE.store(0, SeqCst);
    GATE.store(false, SeqCst);
    vfs::vfs_mount_fs(b"/fake", &DEV).expect("the mount table has room");
    let seen = std::thread::scope(|s| {
        s.spawn(|| write(0, &[1; 300]));
        let first = wait_for(|| AT_GATE.load(SeqCst) == 1);
        let b = s.spawn(&other);
        // It has nothing to say that it waits: give it time to go wrong.
        let t = Instant::now();
        while t.elapsed() < Duration::from_millis(300) && !early(b.is_finished()) { std::thread::yield_now(); }
        let seen = early(b.is_finished());
        GATE.store(true, SeqCst);
        assert!(first, "the first writer reaches the device");
        seen
    });
    vfs::vfs_unmount(b"/fake", false).expect("unmount");
    seen
}

#[test]
fn growing_writes_take_turns() {
    let _g = super::serial();
    let early = beside_a_writer(0, || write(5000, &[2; 100]), |_| AT_GATE.load(SeqCst) == 2);
    assert!(!early, "two writes past the end were in the device at once");
    let data = DATA.lock().unwrap();
    assert_eq!((data.len(), &data[..300], &data[5000..]), (5100, &[1; 300][..], &[2; 100][..]));
}

#[test]
fn growing_truncate_waits_its_turn() {
    let _g = super::serial();
    let early = beside_a_writer(0, || assert_eq!(vfs::vfs_truncate(b"/fake/f", 5000), Ok(())), |done| done);
    assert!(!early, "the file got longer under a write past its end");
    let data = DATA.lock().unwrap();
    assert_eq!((data.len(), &data[..300]), (5000, &[1; 300][..]));
}
