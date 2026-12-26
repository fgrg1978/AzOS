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

/// The first of `slices` two of which fit in `tick`: with it, a trade at the end of a slice is told from one at the tick.
pub fn two_in_a_tick(tick: u64, slices: [u64; 2]) -> Option<usize> {
    slices.iter().position(|&s| s != 0 && 2 * s < tick)
}

/// How long a CPU ran another task past the instant a sleeper of its own was due. The other task reads the counter with interrupts off.
pub struct Overtime {
    due: AtomicU64,
    last: AtomicU64,
    ran: AtomicU64,
}

/// What one wake says of the scheduler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wake {
    OnTime,
    /// The CPU ran the other task instead.
    Late,
    /// Late by the clock, and the CPU did not run the other task for that long.
    Unknown,
}

impl Overtime {
    pub const fn new() -> Self {
        Self { due: AtomicU64::new(0), last: AtomicU64::new(0), ran: AtomicU64::new(0) }
    }

    /// The sleeper is due at `at`.
    pub fn due(&self, at: u64) {
        self.due.store(at, Relaxed);
        self.ran.store(0, Relaxed);
    }

    /// The other task runs at `now`. Reads more than `gap` ticks apart are a stop. `owed`: the timer event has passed and its interrupt
    /// has not come, which is the machine's delay.
    pub fn look(&self, now: u64, gap: u64, owed: bool) {
        let last = self.last.swap(now, Relaxed);
        if !owed && now.saturating_sub(last) <= gap {
            self.ran.fetch_add(now.saturating_sub(last.max(self.due.load(Relaxed))), Relaxed);
        }
    }

    /// The sleeper woke `after` ticks from the instant it was due.
    pub fn wake(&self, after: u64, bound: u64) -> Wake {
        if after <= bound {
            Wake::OnTime
        } else if self.ran.load(Relaxed) > bound {
            Wake::Late
        } else {
            Wake::Unknown
        }
    }
}

/// How a call came back whose server ran on the budget of its caller, on the caller's CPU.
#[derive(Clone, Copy, Debug)]
pub struct LentCall {
    /// The server took the call before it came back.
    pub served: bool,
    /// The server ran to its own end first.
    pub ended: bool,
    /// The caller is not declared any more.
    pub demoted: bool,
    /// The call ended by its deadline or by the order to stop, whichever was set.
    pub as_told: bool,
    pub wake: Wake,
}

impl LentCall {
    /// `Ok(true)`: the caller had its CPU back when it was due. `Ok(false)`: this call says nothing, for the host stopped the CPU. A budget
    /// and the end of a run are wall time, so they accuse the scheduler only when the server was seen to run on.
    pub fn says(self) -> Result<bool, &'static str> {
        if self.wake == Wake::Late {
            return Err(if self.ended {
                "the call returned only after its server had ended"
            } else if self.demoted {
                "the caller lost its declaration to a server it had stopped waiting for"
            } else {
                "the server ran on for ticks after its caller was due"
            });
        }
        if self.served && !self.ended && !self.as_told {
            return Err("the call did not end by its deadline or by the order to stop");
        }
        Ok(self.served && !self.ended && !self.demoted && self.wake == Wake::OnTime)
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

/// The reads two tasks of one CPU make, against what the scheduler charged them. All reads come from that CPU with interrupts off.
/// A stop is charged to the task it fell in, so what each task got is the charge, not the work it did.
pub struct Shares {
    last: AtomicU64,
    who: AtomicU64,
    /// Ticks each task saw pass while it ran.
    ran: [AtomicU64; 2],
    longest: AtomicU64,
}

/// What a window says of the shares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Share {
    Right,
    Wrong,
    /// A task ran for longer than it was charged: the charges prove nothing.
    Uncharged,
    /// Off by no more than the longest stop explains.
    Unknown,
}

impl Shares {
    pub const fn new() -> Self {
        Self { last: AtomicU64::new(0), who: AtomicU64::new(0), ran: [const { AtomicU64::new(0) }; 2], longest: AtomicU64::new(0) }
    }

    /// The window starts here.
    pub fn open(&self) {
        for w in [&self.ran[0], &self.ran[1], &self.longest] {
            w.store(0, Relaxed);
        }
    }

    /// Task `who` (0 or 1) runs at `now`. Reads more than `gap` ticks apart are not time it is known to have run.
    pub fn look(&self, who: usize, now: u64, gap: u64) {
        let apart = now.saturating_sub(self.last.swap(now, Relaxed));
        let was = self.who.swap(who as u64, Relaxed);
        self.longest.fetch_max(apart, Relaxed);
        if was == who as u64 && apart <= gap {
            self.ran[who].fetch_add(apart, Relaxed);
        }
    }

    /// The longest the CPU was away from both tasks.
    pub fn longest(&self) -> u64 {
        self.longest.load(Relaxed)
    }

    /// Whether `charged` stands as `weights` do, within `points` hundredths of the whole. The scheduler makes up for a stop after it,
    /// so one just before the window ends leaves the shares up to its length apart.
    pub fn says(&self, charged: [u64; 2], weights: [u64; 2], points: u64) -> Share {
        // A quarter over: a read counts the interrupts that came in it, and a run is charged at the tick.
        if (0..2).any(|k| self.ran[k].load(Relaxed) > charged[k] + charged[k] / 4) {
            return Share::Uncharged;
        }
        let whole = charged[0] + charged[1];
        let off = charged[0].abs_diff(whole * weights[0] / (weights[0] + weights[1]).max(1));
        let bound = whole * points / 100;
        if off <= bound {
            Share::Right
        } else if off > bound + self.longest() {
            Share::Wrong
        } else {
            Share::Unknown
        }
    }
}
