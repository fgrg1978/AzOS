// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The CPU ceiling of a Domain: one hard constant-bandwidth server, deadline equal to period, whose budget every CPU draws from in slices.
//! No scheduler state. Times are timer counts.
//!
//! The server runs dry before its deadline and is refilled at it. It starts a new period when work arrives after idling, if the budget
//! left would exceed its bandwidth before the old deadline, so idle time never buys a burst of two budgets. What a CPU ran past its
//! slice is owed and comes off the next draw.

use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering::{Acquire, Relaxed, Release}};

use azos_sync::lockdep::OrderClass;

pub(crate) static ORDER: OrderClass = OrderClass::raw();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Draw {
    /// This CPU may run the Domain's tasks for this long.
    Granted(u64),
    /// Nothing left until then.
    Until(u64),
}

pub struct Pool {
    /// Taken with interrupts masked, for a few loads and stores, once per slice and CPU.
    lock: AtomicU32,
    /// 0: no ceiling.
    budget: AtomicU64,
    period: AtomicU64,
    /// Negative: the Domain ran more than it had.
    left: AtomicI64,
    deadline: AtomicU64,
    /// CPUs that hold a slice. None: the next draw is a wake of the server.
    drawn: AtomicU32,
}

struct Locked<'a>(&'a AtomicU32);

impl<'a> Locked<'a> {
    fn take(l: &'a AtomicU32) -> Self {
        ORDER.acquire(l);
        while l.swap(1, Acquire) != 0 {
            while l.load(Relaxed) != 0 {
                core::hint::spin_loop();
            }
        }
        Locked(l)
    }
}

impl Drop for Locked<'_> {
    fn drop(&mut self) {
        ORDER.release(self.0);
        self.0.store(0, Release);
    }
}

impl Pool {
    pub const fn new() -> Self {
        Self {
            lock: AtomicU32::new(0),
            budget: AtomicU64::new(0),
            period: AtomicU64::new(0),
            left: AtomicI64::new(0),
            deadline: AtomicU64::new(0),
            drawn: AtomicU32::new(0),
        }
    }

    /// `budget` of CPU time, over all CPUs, each `period`. A new server starts with nothing drawn. 0: no ceiling. Interrupts are masked.
    pub fn set(&self, budget: u64, period: u64) {
        let _g = Locked::take(&self.lock);
        self.budget.store(budget, Relaxed);
        self.period.store(period.max(1), Relaxed);
        self.left.store(0, Relaxed);
        self.deadline.store(0, Relaxed);
        self.drawn.store(0, Relaxed);
    }

    /// The budget (0: no ceiling) and the period.
    pub fn rate(&self) -> (u64, u64) {
        (self.budget.load(Relaxed), self.period.load(Relaxed))
    }

    #[inline(always)]
    pub fn capped(&self) -> bool {
        self.budget.load(Relaxed) != 0
    }

    /// A slice of at most `want` for a CPU that `owes` what it ran past its last one. `holds`: the CPU held a slice until now.
    pub fn draw(&self, now: u64, want: u64, owes: u64, holds: bool) -> Draw {
        let _g = Locked::take(&self.lock);
        let (q, t) = (self.budget.load(Relaxed), self.period.load(Relaxed));
        let mut left = self.left.load(Relaxed).saturating_sub(owes.min(i64::MAX as u64) as i64);
        let mut deadline = self.deadline.load(Relaxed);
        if now >= deadline {
            // Unused budget is not kept; what is owed is.
            left = left.min(0).saturating_add(q as i64);
            deadline = if deadline == 0 || deadline.saturating_add(t) <= now {
                now.saturating_add(t)
            } else {
                deadline.saturating_add(t)
            };
        } else if !holds && self.drawn.load(Relaxed) == 0 && left > 0 && left as u128 * t as u128 > (deadline - now) as u128 * q as u128 {
            left = q as i64;
            deadline = now.saturating_add(t);
        }
        self.deadline.store(deadline, Relaxed);
        let n = left.clamp(0, want.min(i64::MAX as u64) as i64);
        self.left.store(left - n, Relaxed);
        match (n > 0, holds) {
            (true, false) => self.drawn.store(self.drawn.load(Relaxed) + 1, Relaxed),
            (false, true) => self.drawn.store(self.drawn.load(Relaxed).saturating_sub(1), Relaxed),
            _ => {}
        }
        if n > 0 { Draw::Granted(n as u64) } else { Draw::Until(deadline) }
    }

    /// A CPU with nothing of the Domain to run gives back what it has not used (`rest`), or what it owes (negative).
    /// Past the deadline the slice has expired, and only the debt counts.
    pub fn give(&self, now: u64, rest: i64, holds: bool) {
        let _g = Locked::take(&self.lock);
        let rest = if now >= self.deadline.load(Relaxed) { rest.min(0) } else { rest };
        let q = self.budget.load(Relaxed) as i64;
        self.left.store(self.left.load(Relaxed).saturating_add(rest).min(q), Relaxed);
        if holds {
            self.drawn.store(self.drawn.load(Relaxed).saturating_sub(1), Relaxed);
        }
    }
}

impl Default for Pool {
    fn default() -> Self {
        Self::new()
    }
}

/// What one CPU holds of one Domain's budget. The CPU itself spends it, without a lock; the rest runs under its queue lock.
pub struct Slice {
    /// Negative: ran past it.
    left: AtomicI64,
    holds: AtomicBool,
    /// The holder of the share these belong to: a slot taken again starts with nothing.
    holder: AtomicU32,
}

impl Slice {
    pub const fn new() -> Self {
        Self { left: AtomicI64::new(0), holds: AtomicBool::new(false), holder: AtomicU32::new(0) }
    }

    /// The Domain ran here for `dt`.
    #[inline]
    pub fn spend(&self, dt: u64) {
        self.left.store(self.left.load(Relaxed).saturating_sub(dt.min(i64::MAX as u64) as i64), Relaxed);
    }

    /// Time left before the next draw. 0: none.
    #[inline]
    pub fn left(&self) -> u64 {
        self.left.load(Relaxed).max(0) as u64
    }

    /// May the Domain run here? Draws up to `want` when the slice is used up. `Err`: not before that time.
    pub fn fund(&self, pool: &Pool, holder: u32, now: u64, want: u64) -> Result<(), u64> {
        if !pool.capped() {
            return Ok(());
        }
        if self.holder.swap(holder, Relaxed) != holder {
            self.left.store(0, Relaxed);
            self.holds.store(false, Relaxed);
        }
        let left = self.left.load(Relaxed);
        if left > 0 {
            return Ok(());
        }
        let drawn = pool.draw(now, want, left.unsigned_abs(), self.holds.load(Relaxed));
        let (n, r) = match drawn {
            Draw::Granted(n) => (n, Ok(())),
            Draw::Until(t) => (0, Err(t)),
        };
        self.left.store(n as i64, Relaxed);
        self.holds.store(n != 0, Relaxed);
        r
    }

    /// Nothing of the Domain waits or runs here: the rest goes back to the pool, and a debt with it.
    pub fn give_back(&self, pool: &Pool, now: u64) {
        let (left, holds) = (self.left.swap(0, Relaxed), self.holds.swap(false, Relaxed));
        if pool.capped() && (left != 0 || holds) {
            pool.give(now, left, holds);
        }
    }
}

impl Default for Slice {
    fn default() -> Self {
        Self::new()
    }
}
