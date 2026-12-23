// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `fd_transfer_run` between the file's memory and the caller's, whose pages come and go.
//!
//! Canary `file-io-bounce-always-canary` (no direct copy): `cached_runs_never_bounce` goes red.

#![cfg(test)]

use std::cell::RefCell;
use std::sync::Mutex;

use super::transfer_run::{close, contents, forget, make, open_rw, path, pattern, setup, Kind, KINDS, STEP};
use super::{l11b, serial, vfs};
use azos_abi::fs::Place;
use azos_common::caller_mem::CallerMem;
use vfs::ScratchFds;

const PAGE: usize = 4096;
/// The caller's buffer does not start on a page, so a step spans two.
const SKEW: usize = 100;

struct Caller {
    data: Vec<u8>,
    /// Which pages are there.
    here: Vec<bool>,
    /// Every page goes away after each copy.
    fleeting: bool,
    /// Where the bounce goes on.
    at: usize,
    bounces: usize,
    /// The bytes whose page was asked for.
    asked: Vec<usize>,
}

fn page_of(at: usize) -> usize {
    (SKEW + at) / PAGE
}

/// The first byte of the caller's page `p`.
fn first_of(p: usize) -> usize {
    p * PAGE - SKEW
}

impl Caller {
    fn new(data: Vec<u8>) -> Self {
        let here = vec![true; page_of(data.len()) + 1];
        Caller { data, here, fleeting: false, at: 0, bounces: 0, asked: Vec::new() }
    }

    fn part(&mut self, write: bool, at: usize, part: &mut [u8]) {
        let mine = &mut self.data[at..at + part.len()];
        if write { part.copy_from_slice(mine) } else { mine.copy_from_slice(part) }
    }
}

type Missing<'a> = &'a mut dyn FnMut(&RefCell<Caller>, usize) -> bool;

struct Direct<'a> {
    who: &'a RefCell<Caller>,
    write: bool,
    table: &'a Mutex<ScratchFds>,
    missing: Missing<'a>,
}

impl CallerMem for Direct<'_> {
    fn copy(&mut self, at: usize, part: &mut [u8]) -> usize {
        let mut c = self.who.borrow_mut();
        let mut done = 0;
        while done < part.len() && c.here[page_of(at + done)] {
            let n = (PAGE - (SKEW + at + done) % PAGE).min(part.len() - done);
            c.part(self.write, at + done, &mut part[done..done + n]);
            done += n;
        }
        if c.fleeting { c.here.fill(false); }
        done
    }

    fn resolve(&mut self, at: usize) -> bool {
        assert!(self.table.try_lock().is_ok(), "a fault is resolved with the table released");
        self.who.borrow_mut().asked.push(at);
        (self.missing)(self.who, at)
    }

    fn settle(&mut self, moved: usize) {
        self.who.borrow_mut().at = moved;
    }
}

/// A run of all of `who`'s bytes. `missing` answers for a page that is not there.
fn run(table: &Mutex<ScratchFds>, fd: i32, place: Place, write: bool, who: &RefCell<Caller>, missing: Missing<'_>) -> i64 {
    let with = |f: &mut dyn FnMut(&mut ScratchFds)| f(&mut table.lock().unwrap());
    let total = who.borrow().data.len();
    let mut direct = Direct { who, write, table, missing };
    let mut bounce = vec![0u8; STEP];
    vfs::fd_transfer_run(table.lock().unwrap(), &with, || (), fd, place, write, total, Some(&mut direct), &mut bounce, &mut || true, &mut |b: &mut [u8]| {
        let mut c = who.borrow_mut();
        let at = c.at;
        c.part(write, at, b);
        c.at += b.len();
        c.bounces += 1;
        b.len()
    })
}

fn bring_in(who: &RefCell<Caller>, at: usize) -> bool {
    who.borrow_mut().here[page_of(at)] = true;
    true
}

fn never(_: &RefCell<Caller>, at: usize) -> bool {
    panic!("nothing is missing at {at}")
}

/// `f` with the file made, the page cache installed and a read-write descriptor on it.
fn cached(data: &[u8], f: impl Fn(Kind, &Mutex<ScratchFds>, i32)) {
    let _g = serial();
    setup();
    for k in KINDS {
        make(k, data);
        let cache = l11b::install(PAGE, 64);
        let table = Mutex::new(ScratchFds::new());
        let fd = open_rw(k, &table);
        f(k, &table, fd);
        close(&table, &[fd]);
        drop(cache);
        forget(k);
    }
}

/// A file the page cache holds is copied once each way, to the last byte.
#[test]
fn cached_runs_never_bounce() {
    let data = pattern(5 * STEP + 17);
    cached(&data, |k, table, fd| {
        let who = RefCell::new(Caller::new(vec![0; data.len()]));
        assert_eq!(run(table, fd, Place::Cursor, false, &who, &mut never), data.len() as i64, "{k:?}");
        assert_eq!((who.borrow().bounces, &who.borrow().data), (0, &data), "{k:?}");
        assert_eq!(run(table, fd, Place::Cursor, false, &who, &mut never), 0, "{k:?}: the end of the file");

        let new: Vec<u8> = pattern(3 * STEP + 5).iter().map(|b| !b).collect();
        let who = RefCell::new(Caller::new(new.clone()));
        assert_eq!(run(table, fd, Place::At(STEP as u64), true, &who, &mut never), new.len() as i64, "{k:?}");
        assert_eq!(who.borrow().bounces, 0, "{k:?}");
        let mut want = data.clone();
        want[STEP..STEP + new.len()].copy_from_slice(&new);
        assert_eq!(contents(k), want, "{k:?}");
    });
}

/// A page missing in the middle ends the step there. It is brought in and the run goes on from that very byte.
#[test]
fn missing_page_is_resolved() {
    let data = pattern(4 * STEP);
    cached(&data, |k, table, fd| {
        for write in [false, true] {
            let who = RefCell::new(Caller::new(if write { data.clone() } else { vec![0; data.len()] }));
            who.borrow_mut().here[2] = false;
            assert_eq!(run(table, fd, Place::At(0), write, &who, &mut bring_in), data.len() as i64, "{k:?} {write}");
            assert_eq!((who.borrow().bounces, &who.borrow().asked), (0, &vec![first_of(2)]), "{k:?} {write}");
            assert_eq!(who.borrow().data, data, "{k:?} {write}");
        }
        assert_eq!(contents(k), data, "{k:?}");
    });
}

/// Pages taken away after every copy: each is brought in again, no byte is lost and none is moved twice.
#[test]
fn pages_taken_between_steps() {
    let data = pattern(4 * STEP);
    cached(&data, |k, table, fd| {
        let who = RefCell::new(Caller::new(vec![0; data.len()]));
        who.borrow_mut().fleeting = true;
        assert_eq!(run(table, fd, Place::Cursor, false, &who, &mut bring_in), data.len() as i64, "{k:?}");
        let c = who.borrow();
        assert_eq!((c.bounces, &c.data), (0, &data), "{k:?}");
        assert!(c.asked.windows(2).all(|w| w[0] < w[1]), "{k:?}: every round moved bytes: {:?}", c.asked);
    });
}

/// A page taken back before the copy, every time: after a few rounds the step goes through the kernel's buffer, and the run ends.
///
/// Mutant: `file-direct-rounds-unbounded`.
#[test]
fn stolen_page_bounces() {
    let data = pattern(3 * STEP);
    cached(&data, |k, table, fd| {
        let who = RefCell::new(Caller::new(vec![0; data.len()]));
        who.borrow_mut().here[1] = false;
        let mut rounds = 0;
        let ret = run(table, fd, Place::Cursor, false, &who, &mut |_, _| {
            rounds += 1;
            assert!(rounds < 100, "no progress");
            true
        });
        assert_eq!((ret, &who.borrow().data), (data.len() as i64, &data), "{k:?}");
        let bounces = who.borrow().bounces;
        assert!((1..=2).contains(&bounces), "{k:?}: the steps that touch the page: {bounces}");
    });
}

/// A page that is not the caller's to use ends the run at the byte before it, and the cursor stands there.
#[test]
fn refused_page_ends_the_run() {
    let data = pattern(4 * STEP);
    cached(&data, |k, table, fd| {
        let who = RefCell::new(Caller::new(vec![0; data.len()]));
        who.borrow_mut().here[2] = false;
        let got = run(table, fd, Place::Cursor, false, &who, &mut |_, _| false);
        assert_eq!(got, first_of(2) as i64, "{k:?}");
        let rest = RefCell::new(Caller::new(vec![0; 10]));
        assert_eq!(run(table, fd, Place::Cursor, false, &rest, &mut never), 10, "{k:?}");
        assert_eq!(rest.borrow().data, data[first_of(2)..][..10], "{k:?}");
    });
}

/// The file changes while a page is brought in: what was delivered stays, the run goes on with the file as it is now and stops at
/// its new end.
#[test]
fn file_changed_between_steps() {
    let data = pattern(4 * STEP);
    cached(&data, |k, table, fd| {
        let who = RefCell::new(Caller::new(vec![0; data.len()]));
        who.borrow_mut().here[2] = false;
        let got = run(table, fd, Place::Cursor, false, &who, &mut |who, at| {
            let mut other = ScratchFds::new();
            let w = vfs::vfs_open(&mut other, path(k), vfs::O_RDWR);
            assert_eq!(vfs::vfs_lseek(&mut other, w, 2 * STEP as i64, vfs::SEEK_SET), 2 * STEP as i64);
            assert_eq!(vfs::vfs_write(&mut other, w, [0xA5u8; STEP].as_ptr(), STEP), STEP as i32);
            assert_eq!(vfs::vfs_close(&mut other, w), 0);
            vfs::vfs_truncate(path(k), 3 * STEP as u64).expect("cut");
            bring_in(who, at)
        });
        assert_eq!(got, 3 * STEP as i64, "{k:?}");
        let c = who.borrow();
        assert_eq!(c.bounces, 0, "{k:?}");
        assert_eq!(c.data[..2 * STEP], data[..2 * STEP], "{k:?}");
        assert_eq!(c.data[2 * STEP..3 * STEP], [0xA5; STEP], "{k:?}");
        assert_eq!(c.data[3 * STEP..], [0; STEP], "{k:?}: nothing past the new end");
    });
}

/// Steps cut at the caller's pages begin and end anywhere in the file's: the page a step leaves half new, across the old end
/// too, answers the new bytes.
///
/// Canary `cache-old-end-canary` (the page before the old end keeps its old bytes).
#[test]
fn cut_steps_discard_old_pages() {
    let data = pattern(2 * STEP + 100);
    cached(&data, |k, table, fd| {
        assert_eq!(contents(k), data, "{k:?}: every page is cached");
        let new: Vec<u8> = pattern(3 * STEP).iter().map(|b| !b).collect();
        let who = RefCell::new(Caller::new(new.clone()));
        who.borrow_mut().here.fill(false);
        assert_eq!(run(table, fd, Place::At(0), true, &who, &mut bring_in), new.len() as i64, "{k:?}");
        assert_eq!(who.borrow().bounces, 0, "{k:?}");
        assert_eq!(contents(k), new, "{k:?}");
    });
}

/// `f` with a descriptor on a file of `data` in `/tmp` and no page cache.
fn uncached_tmpfs(data: &[u8], f: impl Fn(&Mutex<ScratchFds>, i32)) {
    let _g = serial();
    setup();
    make(Kind::Tmp, data);
    let table = Mutex::new(ScratchFds::new());
    let fd = open_rw(Kind::Tmp, &table);
    f(&table, fd);
    close(&table, &[fd]);
    forget(Kind::Tmp);
}

/// tmpfs hands out its own memory: no cache is needed for one copy, nor to grow a file.
///
/// Mutant: `tmpfs-keeps-the-bounce`.
#[test]
fn tmpfs_runs_never_bounce() {
    let data = pattern(2 * STEP + 17);
    uncached_tmpfs(&data, |table, fd| {
        let who = RefCell::new(Caller::new(vec![0; data.len()]));
        assert_eq!(run(table, fd, Place::Cursor, false, &who, &mut never), data.len() as i64);
        assert_eq!((who.borrow().bounces, &who.borrow().data), (0, &data));
        let who = RefCell::new(Caller::new(pattern(3 * STEP)));
        assert_eq!(run(table, fd, Place::At(data.len() as u64), true, &who, &mut never), 3 * STEP as i64);
        assert_eq!(who.borrow().bounces, 0);
        assert_eq!(contents(Kind::Tmp), [data.clone(), pattern(3 * STEP)].concat());
    });
}

/// A write that grows the file and meets a page it may not use leaves the file ending at the last byte it got, a hole before the
/// first byte included.
///
/// Mutant: `tmpfs-short-write-keeps-size`.
#[test]
fn short_growth_ends_at_bytes() {
    let data = pattern(100);
    uncached_tmpfs(&data, |table, fd| {
        let who = RefCell::new(Caller::new(vec![9; 2 * STEP]));
        who.borrow_mut().here[0] = false;
        assert!(run(table, fd, Place::At(5000), true, &who, &mut |_, _| false) < 0);
        assert_eq!(contents(Kind::Tmp), data, "nothing was written, not even the hole");

        let who = RefCell::new(Caller::new(vec![9; 2 * STEP]));
        who.borrow_mut().here[1] = false;
        assert_eq!(run(table, fd, Place::At(200), true, &who, &mut |_, _| false), first_of(1) as i64);
        let want = [data.clone(), vec![0; 100], vec![9; first_of(1)]].concat();
        assert_eq!(contents(Kind::Tmp), want);
    });
}

/// A FAT file grows past the page cache with one copy, the caller's page straddling a sector included.
///
/// Mutant: `fat-growth-keeps-the-bounce`.
#[test]
fn fat_growth_never_bounces() {
    let data = pattern(STEP + 17);
    cached(&data, |k, table, fd| {
        if k == Kind::Tmp { return; }
        let more = pattern(3 * STEP + 300);
        let who = RefCell::new(Caller::new(more.clone()));
        who.borrow_mut().here[1] = false;
        assert_eq!(run(table, fd, Place::At(data.len() as u64), true, &who, &mut bring_in), more.len() as i64);
        assert_eq!((who.borrow().bounces, &who.borrow().asked), (0, &vec![first_of(1)]));
        assert_eq!(contents(k), [data.clone(), more].concat());
    });
}

/// A sector the caller gives short is not written: the file ends at the sector before it, and what an overwrite did not reach
/// is as it was.
///
/// Mutant: `fat-writes-the-short-sector`.
#[test]
fn fat_short_sector_unwritten() {
    let _g = serial();
    setup();
    let data = pattern(2 * STEP);
    make(Kind::Fat, &data);
    let table = Mutex::new(ScratchFds::new());
    let fd = open_rw(Kind::Fat, &table);
    let who = RefCell::new(Caller::new(vec![9; 2 * STEP]));
    who.borrow_mut().here[1] = false;
    let kept = first_of(1) / 512 * 512;
    for (place, base) in [(Place::At(0), 0), (Place::At(2 * STEP as u64), 2 * STEP)] {
        assert_eq!(run(&table, fd, place, true, &who, &mut |_, _| false), kept as i64, "{place:?}");
        let now = contents(Kind::Fat);
        assert_eq!(now[base..base + kept], vec![9; kept], "{place:?}");
        if base == 0 { assert_eq!(now[kept..], data[kept..]); } else { assert_eq!(now.len(), base + kept); }
    }
    let none = RefCell::new(Caller::new(vec![9; STEP]));
    none.borrow_mut().here[0] = false;
    let len = contents(Kind::Fat).len();
    assert!(run(&table, fd, Place::At(5 * STEP as u64), true, &none, &mut |_, _| false) < 0);
    assert_eq!(contents(Kind::Fat).len(), len, "nothing was written, not even the hole");
    close(&table, &[fd]);
}

fn fat_free() -> u64 {
    use vfs::FileSystem as _;
    super::fat32::FAT32_FS.statfs().expect("statfs").blocks_free
}

/// The caller's page is asked for with the volume as it was: no hole filled, no cluster taken that a second writer could go on in
/// and lose when it goes back. The same at each later cluster.
///
/// Mutant: `fat-links-before-the-bytes`.
#[test]
fn missing_bytes_link_no_cluster() {
    let _g = serial();
    for data in [vec![], pattern(700)] {
        // A new volume: nothing of the last round waits to be freed.
        setup();
        make(Kind::Fat, &data);
        let table = Mutex::new(ScratchFds::new());
        let fd = open_rw(Kind::Fat, &table);
        let more = pattern(2 * STEP);
        let who = RefCell::new(Caller::new(more.clone()));
        who.borrow_mut().here[0] = false;
        who.borrow_mut().here[1] = false;
        let before = (fat_free(), contents(Kind::Fat));
        let at = 3 * STEP;
        let mut asked = 0;
        let got = run(&table, fd, Place::At(at as u64), true, &who, &mut |who, byte| {
            // Every cluster is one sector: the file has what it was given, whole sectors, and no more.
            let gave = byte / 512 * 512;
            let taken = if gave == 0 { 0 } else { ((at + gave).div_ceil(512) - before.1.len().div_ceil(512)) as u64 };
            assert_eq!(fat_free(), before.0 - taken, "at byte {byte}");
            asked += 1;
            bring_in(who, byte)
        });
        assert_eq!((got, asked), (more.len() as i64, 2));
        assert_eq!(contents(Kind::Fat), [before.1, vec![0; at - data.len()], more].concat());
        close(&table, &[fd]);
    }
}

/// A record that spans a page the caller does not have yet is one append: nothing of another writer's lands inside it.
///
/// Mutant: `append-copies-direct`.
#[test]
fn appended_step_lands_whole() {
    let data = pattern(100);
    uncached_tmpfs(&data, |table, fd| {
        let who = RefCell::new(Caller::new(vec![7; STEP]));
        who.borrow_mut().here[1] = false;
        let got = run(table, fd, Place::End, true, &who, &mut |who, at| {
            let mut other = ScratchFds::new();
            let w = vfs::vfs_open(&mut other, path(Kind::Tmp), vfs::O_WRONLY | vfs::O_APPEND);
            assert_eq!(vfs::vfs_write(&mut other, w, [8u8; 10].as_ptr(), 10), 10);
            assert_eq!(vfs::vfs_close(&mut other, w), 0);
            bring_in(who, at)
        });
        assert_eq!(got, STEP as i64);
        assert_eq!(contents(Kind::Tmp), [data.clone(), vec![7; STEP]].concat());
        assert_eq!(who.borrow().bounces, 1);
    });
}

/// A write past the byte bound that gets no byte frees no file to make room.
///
/// Mutant: `tmpfs-evicts-for-no-bytes`.
#[test]
fn no_bytes_evict_nothing() {
    use super::tmpfs::{TMPFS_MAX_BYTES, TMPFS_TMP};
    use vfs::FileSystem as _;
    uncached_tmpfs(&pattern(100), |table, fd| {
        let old = TMPFS_TMP.key_for(b"/old.bin").expect("a legal name");
        assert_eq!(TMPFS_TMP.create(&old), Ok(()));
        assert_eq!(TMPFS_TMP.truncate(&old, (TMPFS_MAX_BYTES - 200) as u64), Ok(()));
        let who = RefCell::new(Caller::new(vec![9; STEP]));
        who.borrow_mut().here[0] = false;
        assert!(run(table, fd, Place::At(100), true, &who, &mut |_, _| false) < 0);
        assert!(TMPFS_TMP.stat(&old).is_ok(), "a failed write evicted a file");
        assert_eq!(run(table, fd, Place::At(100), true, &who, &mut bring_in), STEP as i64);
        assert!(TMPFS_TMP.stat(&old).is_err(), "control: the same write with its bytes does need the room");
    });
}

/// Without a page cache a FAT read comes from the device into a buffer: every step goes through the kernel's, and the bytes are the same.
#[test]
fn fat_device_read_bounces() {
    let _g = serial();
    setup();
    let data = pattern(3 * STEP);
    make(Kind::Fat, &data);
    let table = Mutex::new(ScratchFds::new());
    let fd = open_rw(Kind::Fat, &table);
    let who = RefCell::new(Caller::new(vec![0; data.len()]));
    assert_eq!(run(&table, fd, Place::Cursor, false, &who, &mut never), data.len() as i64);
    assert_eq!((who.borrow().bounces, &who.borrow().data), (3, &data));
    close(&table, &[fd]);
}
