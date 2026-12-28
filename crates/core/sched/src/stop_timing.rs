// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! On-CPU time from one Stop loop iteration to the next, including preempted iterations.

use core::sync::atomic::AtomicU64;
use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};

pub(crate) struct Timing {
    last_turn: AtomicU64,
    entered: AtomicU64,
    ran: AtomicU64,
    shortest: AtomicU64,
    longest: AtomicU64,
}

const EMPTY: u64 = u64::MAX;

impl Timing {
    pub(crate) const fn new() -> Self {
        Self {
            last_turn: AtomicU64::new(EMPTY),
            entered: AtomicU64::new(0),
            ran: AtomicU64::new(0),
            shortest: AtomicU64::new(EMPTY),
            longest: AtomicU64::new(0),
        }
    }

    pub(crate) fn enter(&self, now: u64) {
        self.entered.store(now, Relaxed);
    }

    pub(crate) fn leave(&self, now: u64) {
        let slice = now.saturating_sub(self.entered.load(Relaxed));
        self.ran.store(self.ran.load(Relaxed).saturating_add(slice), Relaxed);
    }

    pub(crate) fn turn(&self, now: u64) {
        let last = self.last_turn.swap(now, Relaxed);
        if last != EMPTY {
            self.leave(now);
            self.longest.fetch_max(self.ran.load(Relaxed), Relaxed);
            self.shortest.fetch_min(now.saturating_sub(last), Release);
        }
        self.ran.store(0, Relaxed);
        self.enter(now);
    }

    pub(crate) fn observed(&self) -> Option<(u64, u64)> {
        let period = self.shortest.load(Acquire);
        (period != EMPTY).then(|| (period, self.longest.load(Relaxed)))
    }

    pub(crate) fn clear(&self) {
        self.last_turn.store(EMPTY, Relaxed);
        self.shortest.store(EMPTY, Relaxed);
        self.longest.store(0, Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stop_turns_exclude_sleep() {
        let task = Timing::new();
        task.turn(10);
        task.leave(14);
        task.enter(50);
        task.leave(55);
        task.enter(90);
        task.turn(91);
        assert_eq!(task.observed(), Some((81, 10)));
        task.turn(93);
        assert_eq!(task.observed(), Some((2, 10)));
        task.clear();
        task.turn(100);
        assert_eq!(task.observed(), None);
        task.turn(101);
        assert_eq!(task.observed(), Some((1, 1)));
    }
}
