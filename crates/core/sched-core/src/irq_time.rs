// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Whose time an interrupt is: the task's that serves the line, out of its own reservation, and never the interrupted task's.
//! One instant is charged once: a run is charged up to the start of the interrupt it is in, and its stamp moves past it when it ends.

#[cfg(target_has_atomic = "64")]
use core::sync::atomic::{AtomicU64, Ordering};

/// Move the stamp of when a run began to `to(stamp)`, and answer the old one. A stamp of 0 (the task is queued, or not timed) stays 0, one
/// that becomes 0 meanwhile too: another CPU queues a task that is blocked and not switched out yet, and takes its stamp then.
#[cfg(target_has_atomic = "64")]
pub fn move_stamp(since: &AtomicU64, to: impl FnOnce(u64) -> u64) -> Option<u64> {
    let was = since.load(Ordering::Relaxed);
    if was == 0 {
        return None;
    }
    since.compare_exchange(was, to(was), Ordering::Relaxed, Ordering::Relaxed).ok()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Share {
    pub owner: u32,
    pub ticks: u64,
}

/// The interrupt that ended. `rest` is the part no [`Meter::note`] settled; its owner 0 is the kernel (the tick, an IPI, its own line).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Left {
    pub start: u64,
    pub ticks: u64,
    pub rest: Share,
}

/// One CPU's interrupt in progress. Only that CPU, with interrupts off, touches it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Meter {
    /// 0 outside an interrupt.
    pub start: u64,
    /// Up to where the interrupt is settled.
    pub mark: u64,
    /// Who the time since `mark` is for; 0 for the kernel.
    pub owner: u32,
}

impl Meter {
    pub const IDLE: Self = Meter { start: 0, mark: 0, owner: 0 };

    pub fn enter(&mut self, now: u64) {
        *self = Meter { start: now.max(1), mark: now.max(1), owner: 0 };
    }

    /// The interrupt is `owner`'s from where the last owner's part ends (two drivers may share a line). Answers what that one owes.
    pub fn note(&mut self, owner: u32, now: impl FnOnce() -> u64) -> Option<Share> {
        if self.start == 0 || self.owner == owner {
            return None;
        }
        let last = core::mem::replace(&mut self.owner, owner);
        if last == 0 {
            return None;
        }
        let now = now();
        let ticks = now.saturating_sub(self.mark);
        self.mark = now.max(self.mark);
        Some(Share { owner: last, ticks })
    }

    /// The instant a run in progress is charged up to: `now`, or the start of the interrupt it is asked in.
    pub const fn task_now(&self, now: u64) -> u64 {
        if self.start == 0 || now < self.start || cfg!(feature = "irq-charge-interrupted-canary") { now } else { self.start }
    }

    pub fn leave(&mut self, now: u64) -> Option<Left> {
        let m = core::mem::replace(self, Self::IDLE);
        (m.start != 0).then(|| Left {
            start: m.start,
            ticks: now.saturating_sub(m.start),
            rest: Share { owner: m.owner, ticks: now.saturating_sub(m.mark) },
        })
    }
}

impl Left {
    /// The stamp `since` of a run the interrupt came in, moved past it. A stamp made inside it already lies at its end or later.
    pub const fn past(&self, since: u64) -> u64 {
        if since > self.start || cfg!(feature = "irq-charge-interrupted-canary") { since } else { since.saturating_add(self.ticks) }
    }
}
