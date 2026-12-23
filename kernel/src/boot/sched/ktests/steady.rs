// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Time a host took from a virtual CPU, kept out of what a test measures. A loop that does nothing but read the counter sees the reads far
//! apart when its CPU was stopped. No kernel state: the host suite includes this file.

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// The reads of one loop.
pub struct Stalls {
    last: u64,
    gap: u64,
    lost: u64,
}

impl Stalls {
    /// Two reads more than `gap` ticks apart are a stop.
    pub fn new(now: u64, gap: u64) -> Self {
        Self { last: now, gap, lost: 0 }
    }

    /// Ticks the CPU was stopped for, up to this read.
    pub fn look(&mut self, now: u64) -> u64 {
        let apart = now.saturating_sub(self.last);
        self.last = now;
        if apart > self.gap {
            self.lost += apart;
        }
        self.lost
    }
}

/// The turns tasks of one CPU take, timed by the reads all of them make. A turn the CPU was stopped in is not counted, nor the one after it:
/// a stop at the switch comes after the next tick was set, so it leaves the next turn short. All reads come from that CPU with interrupts off, so they do not interleave.
pub struct Turns {
    last: AtomicU64,
    began: AtomicU64,
    who: AtomicU64,
    /// Turns still to leave out, the one in progress first.
    skip: AtomicU64,
    ticks: AtomicU64,
    count: AtomicU64,
    longest: AtomicU64,
    stops: AtomicU64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timed {
    /// What the counted turns lasted together.
    pub ticks: u64,
    pub count: u64,
    pub longest: u64,
    pub stops: u64,
}

impl Turns {
    pub const fn new() -> Self {
        Self {
            last: AtomicU64::new(0),
            began: AtomicU64::new(0),
            who: AtomicU64::new(0),
            skip: AtomicU64::new(0),
            ticks: AtomicU64::new(0),
            count: AtomicU64::new(0),
            longest: AtomicU64::new(0),
            stops: AtomicU64::new(0),
        }
    }

    pub fn reset(&self) {
        for w in [&self.last, &self.began, &self.who, &self.skip, &self.ticks, &self.count, &self.longest, &self.stops] {
            w.store(0, Relaxed);
        }
    }

    /// Task `who` (not 0) runs at `now`. Reads more than `gap` ticks apart are a stop.
    pub fn look(&self, who: u64, now: u64, gap: u64) {
        let last = self.last.swap(now, Relaxed);
        let was = self.who.swap(who, Relaxed);
        if was == 0 {
            // The first turn began before the other tasks were there.
            self.skip.store(1, Relaxed);
            return;
        }
        if now.saturating_sub(last) > gap {
            self.stops.fetch_add(1, Relaxed);
            self.skip.store(2, Relaxed);
        }
        if was == who {
            return;
        }
        let turn = now.saturating_sub(self.began.swap(now, Relaxed));
        let skip = self.skip.load(Relaxed);
        if skip != 0 {
            self.skip.store(skip - 1, Relaxed);
            return;
        }
        self.ticks.fetch_add(turn, Relaxed);
        self.count.fetch_add(1, Relaxed);
        self.longest.fetch_max(turn, Relaxed);
    }

    pub fn timed(&self) -> Timed {
        Timed {
            ticks: self.ticks.load(Relaxed),
            count: self.count.load(Relaxed),
            longest: self.longest.load(Relaxed),
            stops: self.stops.load(Relaxed),
        }
    }
}

impl Timed {
    /// More turns than halfway between one every `slow` ticks and one every `fast`.
    pub fn beats(&self, slow: u64, fast: u64) -> bool {
        self.count > (self.ticks / slow.max(1) + self.ticks / fast.max(1)) / 2
    }
}
