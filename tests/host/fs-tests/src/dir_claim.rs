// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Canary: `--features fat-dir-unserialised-canary` (the claim excludes
//! nothing and a handle's entry update does not re-check the name): every
//! test here fails.

#![cfg(test)]

use super::image::*;
use super::{fat32, serial};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
use std::time::{Duration, Instant};

const EOC: u32 = 0x0FFF_FFFF;
const JOURNAL_STATE_PENDING: u8 = 1;

static PARK_ON_PENDING: AtomicBool = AtomicBool::new(false);
/// Park at A's n-th write instead (0: off).
static PARK_AT_WRITE: AtomicU32 = AtomicU32::new(0);
static TIMED_OUT: AtomicBool = AtomicBool::new(false);
static ARMED: AtomicBool = AtomicBool::new(false);
static PARKED: AtomicBool = AtomicBool::new(false);
static B_DONE: AtomicBool = AtomicBool::new(false);
static B_SEEN: AtomicBool = AtomicBool::new(false);
static B_FOUND_PENDING: AtomicBool = AtomicBool::new(false);
static A_WRITES: AtomicU32 = AtomicU32::new(0);
std::thread_local!(static IS_A: core::cell::Cell<bool> = const { core::cell::Cell::new(false) });
std::thread_local!(static IS_B: core::cell::Cell<bool> = const { core::cell::Cell::new(false) });

fn journal_pending() -> bool {
    fs_test_drivers::disk_peek(fat32::JOURNAL_SECTOR as u64).is_some_and(|s| s[4] == JOURNAL_STATE_PENDING)
}

/// A's write after its journal record (its first write, with `PARK_ON_PENDING` off) parks until B is done or 300 ms pass.
/// Without the claim, B ran its whole operation inside A's window. With the claim, B waits for A's claim. B's first write notes whether a record is pending on the medium.
fn hook() {
    if IS_A.with(|a| a.get()) {
        let n = A_WRITES.fetch_add(1, SeqCst) + 1;
        let at = PARK_AT_WRITE.load(SeqCst);
        let ready = if at != 0 { n == at } else { !PARK_ON_PENDING.load(SeqCst) || journal_pending() };
        if ready && ARMED.swap(false, SeqCst) {
            PARKED.store(true, SeqCst);
            let t0 = Instant::now();
            while !B_DONE.load(SeqCst) && t0.elapsed() < Duration::from_millis(300) {
                std::thread::sleep(Duration::from_millis(1));
            }
            TIMED_OUT.store(!B_DONE.load(SeqCst), SeqCst);
        }
    } else if IS_B.with(|b| b.get()) && !B_SEEN.swap(true, SeqCst) {
        B_FOUND_PENDING.store(journal_pending(), SeqCst);
    }
}

pub(crate) fn race<RA: Send + 'static, RB: Send + 'static>(
    park_on_pending: bool,
    a: impl FnOnce() -> RA + Send + 'static,
    b: impl FnOnce() -> RB + Send + 'static,
) -> (RA, RB) {
    PARK_ON_PENDING.store(park_on_pending, SeqCst);
    PARKED.store(false, SeqCst);
    B_DONE.store(false, SeqCst);
    B_SEEN.store(false, SeqCst);
    B_FOUND_PENDING.store(false, SeqCst);
    A_WRITES.store(0, SeqCst);
    TIMED_OUT.store(false, SeqCst);
    ARMED.store(true, SeqCst);
    fs_test_drivers::disk_before_write(Some(hook));
    let ta = std::thread::spawn(move || { IS_A.with(|x| x.set(true)); a() });
    let t0 = Instant::now();
    while !PARKED.load(SeqCst) {
        assert!(t0.elapsed() < Duration::from_secs(5), "precondition: A never reached its parking write");
        std::thread::sleep(Duration::from_millis(1));
    }
    let tb = std::thread::spawn(move || { IS_B.with(|x| x.set(true)); let r = b(); B_DONE.store(true, SeqCst); r });
    let rb = tb.join().expect("thread B");
    let ra = ta.join().expect("thread A");
    fs_test_drivers::disk_before_write(None);
    ARMED.store(false, SeqCst);
    (ra, rb)
}

fn mount_volume() -> Geom {
    let g = Geom::default();
    let mut img = build(&g);
    set_fat(&mut img, &g, 2, EOC);
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()), "the fixture must mount");
    g
}

fn n83(name: &str) -> [u8; 11] {
    let (b, e) = name.split_once('.').unwrap_or((name, ""));
    let mut r = [b' '; 11];
    r[..b.len()].copy_from_slice(b.as_bytes());
    r[8..8 + e.len()].copy_from_slice(e.as_bytes());
    r
}

/// Live root entries named `name` on the medium.
fn root_entries_named(g: &Geom, name: &str) -> usize {
    let want = n83(name);
    let sec = fs_test_drivers::disk_peek(cluster_sector(g, 2) as u64).expect("root sector");
    (0..SECTOR / 32).filter(|i| sec[i * 32] != 0xE5 && sec[i * 32..i * 32 + 11] == want).count()
}

fn vol() -> fat32::Volume {
    fat32::Volume::assume_mounted()
}

fn create_flags() -> u32 {
    fat32::open_flags::WRITE | fat32::open_flags::CREATE
}

#[test]
fn two_creators_in_one_directory_keep_both_names() {
    let _g = serial();
    let _wt = crate::write_through();
    mount_volume();
    let (a, b) = race(
        false,
        || fat32::fat32_open(vol(), b"/A.TXT", create_flags()),
        || fat32::fat32_open(vol(), b"/B.TXT", create_flags()),
    );
    let (a, b) = (a.expect("A creates"), b.expect("B creates"));
    assert!(fat32::fat32_lookup_root(&n83("A.TXT")).is_ok(), "A's name was replaced by B's entry");
    assert!(fat32::fat32_lookup_root(&n83("B.TXT")).is_ok(), "B's name was replaced by A's entry");
    assert_eq!(fat32::fat32_close(a), Ok(()));
    assert_eq!(fat32::fat32_close(b), Ok(()));
}

#[test]
fn two_creators_of_one_name_make_one_entry() {
    let _g = serial();
    let _wt = crate::write_through();
    let g = mount_volume();
    let name = n83("SAME.TXT");
    let (a, b) = race(
        true,
        move || crate::root_io::write_file(&name, b"from A"),
        move || crate::root_io::write_file(&name, b"from B"),
    );
    assert_eq!((a, b), (Ok(()), Ok(())));
    assert_eq!(root_entries_named(&g, "SAME.TXT"), 1, "one name, one entry");
}

#[test]
fn a_second_journaled_op_never_starts_over_a_pending_record() {
    let _g = serial();
    let _wt = crate::write_through();
    mount_volume();
    for (n, d) in [("X.TXT", "xx"), ("Y.TXT", "yy"), ("P.TXT", "pp"), ("Q.TXT", "qq")] {
        assert_eq!(crate::root_io::write_file(&n83(n), d.as_bytes()), Ok(()));
    }
    let (a, b) = race(
        true,
        || crate::root_io::rename(&n83("X.TXT"), &n83("Y.TXT")),
        || crate::root_io::rename(&n83("P.TXT"), &n83("Q.TXT")),
    );
    assert_eq!((a, b), (Ok(()), Ok(())));
    assert!(!B_FOUND_PENDING.load(SeqCst), "B wrote its record over A's pending one");
}

#[test]
fn a_handle_of_an_unlinked_file_does_not_update_the_entry_that_reused_its_slot() {
    let _g = serial();
    let _wt = crate::write_through();
    mount_volume();
    let f = fat32::fat32_open(vol(), b"/F.TXT", create_flags()).expect("create F");
    assert_eq!(fat32::fat32_write(f, b"data of F"), Ok(9));
    assert_eq!(crate::root_io::unlink_root(&n83("F.TXT")), Ok(()));
    let g = fat32::fat32_open(vol(), b"/G.TXT", create_flags()).expect("create G in F's slot");
    assert_eq!(fat32::fat32_close(g), Ok(()));
    assert!(fat32::fat32_close(f).is_err(), "the entry the handle named is gone");
    assert_eq!(fat32::fat32_lookup_root(&n83("G.TXT")), Ok((0, 0)), "G keeps its own cluster and size");
}

#[test]
fn an_overwrite_writes_its_data_before_it_takes_the_volume_claim() {
    let _g = serial();
    let _wt = crate::write_through();
    mount_volume();
    assert_eq!(crate::root_io::write_file(&n83("OLD.TXT"), b"old"), Ok(()));
    PARK_AT_WRITE.store(3, SeqCst); // two FAT copies of the allocation, then the data
    let (a, b) = race(
        false,
        || crate::root_io::write_file(&n83("OLD.TXT"), b"new contents"),
        || crate::root_io::write_file(&n83("OTHER.TXT"), b"other"),
    );
    PARK_AT_WRITE.store(0, SeqCst);
    assert_eq!((a, b), (Ok(()), Ok(())));
    assert!(!TIMED_OUT.load(SeqCst), "B waited for A's claim while A wrote its data");
}

/// The record reads COMMITTED while the operation that wrote it is about to clear it. A sync waits for it.
///
/// Mutant: `fat-settle-takes-no-claim`.
#[test]
fn sync_waits_for_last_step() {
    let _g = serial();
    let _wt = crate::write_through();
    mount_volume();
    assert_eq!(crate::root_io::write_file(&n83("OLD.TXT"), b"old"), Ok(()));
    PARK_AT_WRITE.store(7, SeqCst); // the allocation (two FAT copies), the data, the record, the entry, COMMITTED, and the clear
    let (a, (state, synced)) = race(
        false,
        || crate::root_io::write_file(&n83("OLD.TXT"), b"new contents"),
        || (fs_test_drivers::disk_peek(fat32::JOURNAL_SECTOR as u64).map(|s| s[4]), fat32::fat32_sync()),
    );
    PARK_AT_WRITE.store(0, SeqCst);
    assert_eq!((a, synced), (Ok(()), Ok(())));
    assert_eq!(state, Some(2), "premise: A is about to clear its record");
    assert!(TIMED_OUT.load(SeqCst), "the sync went on under A's claim");
}
