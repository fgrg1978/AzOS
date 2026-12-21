// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The TID lookup against a pool whose other CPU writes between the two passes. Canary `tid-noconfirm-canary` (the match is not read again): `a_reallocated_slot_never_matches` goes red.

use crate::tid_scan::{find, Slots};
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
