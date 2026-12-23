// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A count per Domain of the tasks that are ready or running, kept from a record per task of the Domain it is counted under.

use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

/// The key of no Domain: a record holding it counts nothing.
pub const NONE: u32 = 0;

/// Re-accounts of one task that look again after a swap before they give up.
const TRIES: usize = 4;

/// Where [`Runnable::reaccount_at`] lets another CPU in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Point {
    AfterRead,
    AfterSwap,
}

/// `T` tasks, `D` Domain slots. `slot` maps a key to its slot.
pub struct Runnable<const T: usize, const D: usize> {
    count: [AtomicU32; D],
    record: [AtomicU32; T],
    slot: fn(u32) -> usize,
}

impl<const T: usize, const D: usize> Runnable<T, D> {
    pub const fn new(slot: fn(u32) -> usize) -> Self {
        Self { count: [const { AtomicU32::new(0) }; D], record: [const { AtomicU32::new(NONE) }; T], slot }
    }

    /// Records that task `idx` is counted under `new`, and returns what it was counted under. The move of the count is a separate step ([`Self::apply`]).
    pub fn swap_record(&self, idx: usize, new: u32) -> u32 {
        self.record[idx].swap(new, Relaxed)
    }

    pub fn recorded(&self, idx: usize) -> u32 {
        self.record[idx].load(Relaxed)
    }

    /// Takes one from `old`'s count and gives one to `new`'s.
    pub fn apply(&self, old: u32, new: u32) {
        if old != NONE {
            self.count[(self.slot)(old)].fetch_sub(1, Relaxed);
        }
        if new != NONE {
            self.count[(self.slot)(new)].fetch_add(1, Relaxed);
        }
    }

    /// After a write that can change what `idx` counts under. `want` answers what it should count under now; it is asked again after the swap, and the swap repeated while the answer moved, so a write that landed between the first answer and the swap cannot leave the record behind. A few tries: a task whose state changes faster than that is corrected by its next write.
    #[inline(always)]
    pub fn reaccount(&self, idx: usize, want: impl Fn() -> u32) {
        self.reaccount_at(idx, want, |_| {});
    }

    /// [`Self::reaccount`] that calls `at` where another CPU can enter: after the answer is read, and after the record is swapped and before the count moves.
    pub fn reaccount_at(&self, idx: usize, want: impl Fn() -> u32, mut at: impl FnMut(Point)) {
        for _ in 0..TRIES {
            let new = want();
            at(Point::AfterRead);
            let old = self.swap_record(idx, new);
            at(Point::AfterSwap);
            if old != new {
                self.apply(old, new);
            }
            if want() == new {
                return;
            }
        }
    }

    /// [`Self::reaccount`] for two tasks of a hand-off. In one Domain the leaving and the joining cancel and no count is touched.
    pub fn reaccount_pair(&self, a: usize, b: usize, want_a: impl Fn() -> u32, want_b: impl Fn() -> u32) {
        let (na, nb) = (want_a(), want_b());
        let (oa, ob) = (self.swap_record(a, na), self.swap_record(b, nb));
        if !(oa == nb && ob == na) {
            if oa != na {
                self.apply(oa, na);
            }
            if ob != nb {
                self.apply(ob, nb);
            }
        }
        if want_a() != na {
            self.reaccount(a, want_a);
        }
        if want_b() != nb {
            self.reaccount(b, want_b);
        }
    }

    /// The count of the Domain `key` names. The add and the subtract of two moves of one record are separate steps, so a reader can see the subtract first: that is a count below zero, and reads as zero.
    pub fn read(&self, key: u32) -> u32 {
        (self.count[(self.slot)(key)].load(Relaxed) as i32).max(0) as u32
    }

    /// The raw count, for a walk that compares.
    pub fn raw(&self, key: u32) -> u32 {
        self.count[(self.slot)(key)].load(Relaxed)
    }
}
