// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! How many task-served calls and replies the register fast path finished, and how many calls took the ordinary path.
//! One word per task slot, written only by the task running in that slot: a load and a store, no atomic read-modify-write, no line shared between CPUs. A read sums the slots.

use core::sync::atomic::{AtomicU32, Ordering};

/// What the slots add up to since boot.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Totals {
    /// Calls handed straight to a parked server.
    pub fast_calls: u64,
    /// Replies handed straight to a parked caller.
    pub fast_replies: u64,
    /// Calls that were queued or served the ordinary way.
    pub slow_calls: u64,
}

pub struct PathCounts<const N: usize> {
    fast_calls: [AtomicU32; N],
    fast_replies: [AtomicU32; N],
    slow_calls: [AtomicU32; N],
}

#[inline(always)]
fn bump<const N: usize>(words: &[AtomicU32; N], slot: usize) {
    if let Some(w) = words.get(slot) {
        w.store(w.load(Ordering::Relaxed).wrapping_add(1), Ordering::Relaxed);
    }
}

fn sum<const N: usize>(words: &[AtomicU32; N]) -> u64 {
    words.iter().map(|w| u64::from(w.load(Ordering::Relaxed))).sum()
}

impl<const N: usize> PathCounts<N> {
    pub const fn new() -> Self {
        Self {
            fast_calls: [const { AtomicU32::new(0) }; N],
            fast_replies: [const { AtomicU32::new(0) }; N],
            slow_calls: [const { AtomicU32::new(0) }; N],
        }
    }

    /// The task in `slot` finished a call by the fast path.
    #[inline(always)]
    pub fn fast_call(&self, slot: usize) {
        bump(&self.fast_calls, slot);
    }

    /// The task in `slot` finished a reply by the fast path.
    #[inline(always)]
    pub fn fast_reply(&self, slot: usize) {
        bump(&self.fast_replies, slot);
    }

    /// The task in `slot` waits on a call that went the ordinary way.
    #[inline(always)]
    pub fn slow_call(&self, slot: usize) {
        bump(&self.slow_calls, slot);
    }

    /// `(calls, replies)` the fast path finished for the tasks that ran in `slot`.
    pub fn fast_of(&self, slot: usize) -> (u32, u32) {
        match (self.fast_calls.get(slot), self.fast_replies.get(slot)) {
            (Some(c), Some(r)) => (c.load(Ordering::Relaxed), r.load(Ordering::Relaxed)),
            _ => (0, 0),
        }
    }

    pub fn totals(&self) -> Totals {
        Totals { fast_calls: sum(&self.fast_calls), fast_replies: sum(&self.fast_replies), slow_calls: sum(&self.slow_calls) }
    }
}

impl<const N: usize> Default for PathCounts<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_each_reads_one_one() {
        let c = PathCounts::<4>::new();
        c.fast_call(1);
        c.slow_call(2);
        assert_eq!(c.totals(), Totals { fast_calls: 1, fast_replies: 0, slow_calls: 1 });
    }

    #[test]
    fn slots_sum_and_stay_apart() {
        let c = PathCounts::<4>::new();
        for slot in 0..3 {
            c.fast_call(slot);
            c.fast_reply(slot);
        }
        c.fast_call(1);
        assert_eq!(c.fast_of(1), (2, 1));
        assert_eq!(c.fast_of(3), (0, 0));
        assert_eq!(c.totals(), Totals { fast_calls: 4, fast_replies: 3, slow_calls: 0 });
    }

    #[test]
    fn past_the_table_counts_nothing() {
        let c = PathCounts::<2>::new();
        c.fast_call(2);
        c.slow_call(usize::MAX);
        assert_eq!(c.totals(), Totals::default());
        assert_eq!(c.fast_of(9), (0, 0));
    }
}
