// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The TID lookup against a pool whose other CPU writes between the two passes. Canary `tid-noconfirm-canary` (the match is not read again): `a_reallocated_slot_never_matches` goes red.

use crate::tid_scan::{find, live_after, read_held, Slots};
use std::cell::Cell;

const SLOTS: usize = 4;
const RACED: usize = 2;

/// The first read of slot `RACED`'s TID is followed at once by the other CPU's write of `after` into it.
struct Pool {
    live: [bool; SLOTS],
    tid: [Cell<u32>; SLOTS],
    after: Option<u32>,
    raced: Cell<bool>,
}

impl Pool {
    fn new(held: [u32; SLOTS], after: Option<u32>) -> Self {
        Pool { live: [true; SLOTS], tid: held.map(Cell::new), after, raced: Cell::new(false) }
    }
}

impl Slots for Pool {
    fn live(&self, idx: usize) -> bool {
        self.live[idx]
    }
    fn tid(&self, idx: usize) -> u32 {
        let seen = self.tid[idx].get();
        if let Some(next) = self.after {
            if idx == RACED && !self.raced.replace(true) {
                self.tid[idx].set(next);
            }
        }
        seen
    }
}

#[test]
fn a_reallocated_slot_never_matches() {
    for hint in [2, usize::MAX] {
        // The slot is freed and claimed again (its sentinel 0) after the first read named the dead TID.
        let pool = Pool::new([0, 0, 7, 0], Some(0));
        assert!(find(&pool, hint, 7, SLOTS).is_none(), "hint {hint}: the dead TID matched a slot that no longer holds it");
        // Or the next occupant's TID is already in.
        let pool = Pool::new([0, 0, 7, 0], Some(9));
        assert!(find(&pool, hint, 7, SLOTS).is_none(), "hint {hint}: the dead TID matched the next occupant");
    }
}

#[test]
fn a_stable_slot_matches() {
    let pool = Pool::new([5, 6, 7, 8], None);
    let by_hint = find(&pool, 2, 7, SLOTS).expect("hinted");
    assert_eq!((by_hint.idx, by_hint.scanned), (2, false));
    for hint in [0, usize::MAX] {
        let by_scan = find(&pool, hint, 7, SLOTS).expect("scanned");
        assert_eq!((by_scan.idx, by_scan.scanned), (2, true), "hint {hint}: a wrong hint costs the scan, not the answer");
    }
}

#[test]
fn zero_and_dead_never_match() {
    let mut pool = Pool::new([0, 7, 0, 0], None);
    assert!(find(&pool, 0, 0, SLOTS).is_none(), "TID 0 is the sentinel, never a task");
    pool.live[1] = false;
    assert!(find(&pool, 1, 7, SLOTS).is_none(), "a slot not live holds no task");
}

/// Mutant `tid-live-without-second-look`: the dead TID reads as live on the next task's cleared mark.
#[test]
fn reused_slot_is_not_live() {
    // The slot goes to the next task after the lookup and before the mark is read: its claim, or its TID, is in.
    for next in [0, 9] {
        let pool = Pool::new([0, 0, 7, 0], None);
        let found = find(&pool, 2, 7, SLOTS).expect("held when it was looked up").idx;
        let cleared = |i: usize| {
            pool.tid[i].set(next);
            false
        };
        assert!(!live_after(&pool, found, 7, cleared), "TID 7 ended and its slot holds {next}");
    }
    let pool = Pool::new([0, 0, 7, 0], None);
    assert!(live_after(&pool, 2, 7, |_| false));
    assert!(!live_after(&pool, 2, 7, |_| true), "it has begun to exit");
}

/// **What is read of a slot is its task's, or nothing**: the slot freed and claimed again under the read gives none of the next occupant's.
///
/// **Canary (mutant `slot-read-not-confirmed`).** A record of the task that is gone names the launch of the one that has its slot.
#[test]
fn reused_slot_answers_for_nobody() {
    let pool = Pool::new([5, 6, 7, 8], None);
    assert_eq!(read_held(&pool, 2, 7, |i| i * 10), Some(20));
    for next in [0, 9] {
        let read = |i: usize| {
            pool.tid[i].set(next);
            "the next one's"
        };
        assert_eq!(read_held(&pool, 2, 7, read), None, "TID {next} is in by the end of the read");
        pool.tid[2].set(7);
    }
}
