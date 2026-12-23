// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! How long a Domain waits for memory, as pressure-stall accounting does it: wall-clock time, not a sum of waits. "Some" counts while at least one task of the Domain waits (a failed allocation asleep for reclaim, a restore backing off); "full" while every non-idle task of the Domain does (none is ready or running), so nothing of it can make progress. The scheduler gives the count of the others at each edge and at each window; a task that wakes between two of them is seen at the next. Times are in the caller's ticks.
//! The reclaim task closes a window once per poll: the share of the window spent in each state, in per mille, is averaged over several windows, and told only when it moved by a step (or between zero and not zero), so a port's queue is not a clock.

use azos_sync::SpinLock;

/// A window shorter than this is refused: events tied to it would only be noise.
pub const MIN_WINDOW_MS: u64 = 500;

/// The largest share.
pub const PERMILLE_MAX: u16 = 1000;

/// The shares of the last window, in per mille, averaged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Share {
    pub some: u16,
    pub full: u16,
}

#[derive(Default)]
struct Acc {
    waiting: u32,
    /// Tasks of the Domain besides the waiting ones that are ready or running, as of the last edge.
    others: u32,
    /// A Domain that took the slot over starts again: a wait that began before is not its own.
    epoch: u32,
    since: u64,
    some: u64,
    full: u64,
    mark: u64,
    mark_some: u64,
    mark_full: u64,
    avg: Share,
    told: Share,
}

impl Acc {
    const fn new() -> Self {
        Acc {
            waiting: 0,
            others: 0,
            epoch: 0,
            since: 0,
            some: 0,
            full: 0,
            mark: 0,
            mark_some: 0,
            mark_full: 0,
            avg: Share { some: 0, full: 0 },
            told: Share { some: 0, full: 0 },
        }
    }

    fn accumulate(&mut self, now: u64) {
        let dt = now.saturating_sub(self.since);
        self.since = now;
        if cfg!(feature = "stall-not-counted-canary") || self.waiting == 0 {
            return;
        }
        self.some += dt;
        if self.others == 0 {
            self.full += dt;
        }
    }
}

/// The wait a task began: the Domain it was counted for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seat(u32);

/// One Domain's stall time.
pub struct Stall {
    acc: SpinLock<Acc>,
}

impl Stall {
    pub const fn new() -> Self {
        Stall { acc: SpinLock::new(Acc::new()) }
    }

    /// A task of the Domain starts waiting for memory. `others`: the Domain's other tasks that are ready or running now.
    pub fn enter(&self, now: u64, others: u32) -> Seat {
        let mut a = self.acc.lock();
        a.accumulate(now);
        a.waiting += 1;
        a.others = others;
        Seat(a.epoch)
    }

    /// The task stops waiting. `running`: the Domain's tasks ready or running now, this one among them. A seat of a Domain that has left the slot is not counted against the one in it now.
    pub fn leave(&self, now: u64, running: u32, seat: Seat) {
        let mut a = self.acc.lock();
        if a.epoch != seat.0 && !cfg!(feature = "stall-old-seat-canary") {
            return;
        }
        a.accumulate(now);
        a.waiting = a.waiting.saturating_sub(1);
        a.others = running;
    }

    /// Ticks spent in "some" and in "full" since boot, up to `now`.
    pub fn totals(&self, now: u64) -> (u64, u64) {
        let mut a = self.acc.lock();
        a.accumulate(now);
        (a.some, a.full)
    }

    /// The averaged shares as of the last closed window.
    pub fn share(&self) -> Share {
        self.acc.lock().avg
    }

    /// Forget everything: a new Domain in the slot.
    pub fn reset(&self) {
        let mut a = self.acc.lock();
        let epoch = a.epoch.wrapping_add(1);
        *a = Acc::new();
        a.epoch = epoch;
    }

    /// Is a window due? Cheap: the caller counts the Domain's tasks only when it is.
    pub fn due(&self, now: u64, window: u64) -> bool {
        let a = self.acc.lock();
        a.mark == 0 || now.saturating_sub(a.mark) >= window
    }

    /// The reclaim task, once per poll. `others` is how many of the Domain's tasks are ready or running now. Closes a window of at least `window` ticks (`min_window`, the floor below which a window is refused, in ticks too) and averages its share over `windows` windows. `Some`: the average moved by `step` or more per mille, or between zero and not zero, since it was last told.
    pub fn window(&self, now: u64, others: u32, window: u64, min_window: u64, windows: u32, step: u16) -> Option<Share> {
        if window < min_window {
            return None;
        }
        let mut a = self.acc.lock();
        a.accumulate(now);
        a.others = others;
        let wall = now.saturating_sub(a.mark);
        if a.mark == 0 {
            a.mark = now;
            return None;
        }
        if wall < window {
            return None;
        }
        let share = |part: u64| (part.saturating_mul(1000) / wall).min(PERMILLE_MAX as u64) as i64;
        let n = i64::from(windows.max(1));
        // A step is at least one per mille toward the sample, so an average that is not zero reaches zero.
        let blend = |avg: u16, sample: i64| {
            let d = sample - i64::from(avg);
            let step = if cfg!(feature = "stall-average-stalls-canary") { d / n } else { d.signum() * (d.abs() + n - 1) / n };
            (i64::from(avg) + step).clamp(0, 1000) as u16
        };
        let (some, full) = (share(a.some - a.mark_some), share(a.full - a.mark_full));
        a.avg = Share { some: blend(a.avg.some, some), full: blend(a.avg.full, full) };
        a.mark = now;
        a.mark_some = a.some;
        a.mark_full = a.full;
        let (avg, told) = (a.avg, a.told);
        let moved = |new: u16, old: u16| new.abs_diff(old) >= step.max(1) || (new == 0) != (old == 0);
        if moved(avg.some, told.some) || moved(avg.full, told.full) {
            a.told = avg;
            return Some(avg);
        }
        None
    }
}

impl Default for Stall {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for Stall {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let a = self.acc.lock();
        f.debug_struct("Stall").field("waiting", &a.waiting).field("some", &a.some).field("full", &a.full).finish()
    }
}
