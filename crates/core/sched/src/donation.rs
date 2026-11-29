// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Counted boost under the wait graph: the ring-3 floor, the lent-priority set, and the boost and return steps.
//! Lower number = more urgent.

use core::sync::atomic::{AtomicU16, AtomicU32, Ordering::Relaxed};

/// No task. TID 0 is reserved (`tid_alloc::next_after`), so it is never a target either.
pub const NO_TID: u32 = u32::MAX;

/// Never more urgent than `floor`. `0` is no floor. `u32::MAX` (no boost) stays.
pub const fn floored(p: u32, floor: u32) -> u32 {
    if p < floor { floor } else { p }
}

/// Count always rises. Priority moves only towards more urgent. `(new count, priority to write)`.
pub const fn boost_step(count: u32, current: u32, donated: u32) -> (u32, Option<u32>) {
    let prio = if donated < current { Some(donated) } else { None };
    (count.saturating_add(1), prio)
}

/// Saturating, so an unmatched return cannot wrap the count. `(remaining, none left)`.
pub const fn return_step(count: u32) -> (u32, bool) {
    let remaining = count.saturating_sub(1);
    (remaining, remaining == 0)
}

/// Priority levels a lend is counted at. A less urgent lend counts at the last one.
pub const LEND_LEVELS: usize = 32;
const _: () = assert!(LEND_LEVELS <= u32::BITS as usize);

/// The priorities lent to one task and not returned, counted per level, so a return leaves exactly the most urgent of the rest.
/// Written under the task's donation lock. `min` is read without it.
#[derive(Default)]
pub struct Lenders {
    mask: AtomicU32,
    total: AtomicU32,
    n: [AtomicU16; LEND_LEVELS],
}

impl Lenders {
    pub const fn new() -> Self {
        Lenders { mask: AtomicU32::new(0), total: AtomicU32::new(0), n: [const { AtomicU16::new(0) }; LEND_LEVELS] }
    }

    fn level(p: u32) -> usize {
        (p as usize).min(LEND_LEVELS - 1)
    }

    pub fn add(&self, p: u32) {
        let l = Self::level(p);
        let n = self.n[l].load(Relaxed);
        if n == u16::MAX {
            return;
        }
        self.n[l].store(n + 1, Relaxed);
        self.mask.fetch_or(1 << l, Relaxed);
        self.total.store(self.total.load(Relaxed) + 1, Relaxed);
    }

    /// A priority that was never lent is ignored.
    pub fn remove(&self, p: u32) {
        let l = Self::level(p);
        let n = self.n[l].load(Relaxed);
        if n == 0 {
            return;
        }
        self.n[l].store(n - 1, Relaxed);
        if n == 1 {
            self.mask.fetch_and(!(1 << l), Relaxed);
        }
        self.total.store(self.total.load(Relaxed) - 1, Relaxed);
    }

    pub fn clear(&self) {
        for n in &self.n {
            n.store(0, Relaxed);
        }
        self.mask.store(0, Relaxed);
        self.total.store(0, Relaxed);
    }

    /// Most urgent lent priority, `u32::MAX` when nothing is lent.
    pub fn min(&self) -> u32 {
        match self.mask.load(Relaxed) {
            0 => u32::MAX,
            m => m.trailing_zeros(),
        }
    }

    pub fn total(&self) -> u32 {
        self.total.load(Relaxed)
    }
}

/// Donation count, live and base priority, and the lock every step takes.
/// Boost and restore rewrite count and priority, including the ready-queue move, under this lock. Neither lands between the other's count store and priority store.
pub trait DonationCell {
    /// The scheduler also masks interrupts, so the holder is not switched out while another donor spins.
    fn lock(&self);
    /// Still the target the caller resolved? A cell handed on is left untouched.
    fn holds(&self) -> bool {
        true
    }
    fn unlock(&self);
    fn count(&self) -> u32;
    fn set_count(&self, c: u32);
    fn prio(&self) -> u32;
    /// The priority with no counted donation, the lent ones included.
    fn base(&self) -> u32;
    /// Counted donations that are lends, whose priorities `base` holds.
    fn lent(&self) -> u32 {
        0
    }
    /// Write the live priority. Moves a queued task between ready buckets and wakes that hart.
    fn apply_prio(&self, p: u32);
}

fn with_lock<C: DonationCell>(c: &C, f: impl FnOnce()) {
    c.lock();
    if c.holds() {
        f();
    }
    c.unlock();
}

/// Priority to `base` when every one of `count` donations is a lend, otherwise only towards more urgent.
fn settle<C: DonationCell>(c: &C, count: u32) {
    let (b, cur) = (c.base(), c.prio());
    if b != cur && (count <= c.lent() || b < cur) {
        c.apply_prio(b);
    }
}

/// Counted even when the priority does not move. `between` runs under the lock after the count is written.
pub fn boost_locked<C: DonationCell>(c: &C, donated: u32, between: impl FnOnce()) {
    with_lock(c, || {
        let (n, p) = boost_step(c.count(), c.prio(), donated);
        c.set_count(n);
        between();
        if let Some(p) = p {
            c.apply_prio(p);
        }
    });
}

/// `between` runs under the lock after the count is written and before the priority settles.
pub fn restore_locked<C: DonationCell>(c: &C, between: impl FnOnce()) {
    with_lock(c, || {
        let n = return_step(c.count()).0;
        c.set_count(n);
        between();
        settle(c, n);
    });
}

/// After `base` changed without a donation step.
pub fn settle_locked<C: DonationCell>(c: &C) {
    with_lock(c, || settle(c, c.count()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    struct Target { own: u32, prio: Cell<u32>, count: Cell<u32>, lenders: Lenders }

    impl Target {
        fn new(own: u32) -> Self {
            Target { own, prio: Cell::new(own), count: Cell::new(0), lenders: Lenders::new() }
        }
        fn boost(&self, p: u32) { boost_locked(self, p, || {}) }
        fn ret(&self) { restore_locked(self, || {}) }
        fn lend(&self, p: u32) { boost_locked(self, p, || self.lenders.add(p)) }
        fn unlend(&self, p: u32) { restore_locked(self, || self.lenders.remove(p)) }
        fn state(&self) -> (u32, u32) { (self.prio.get(), self.count.get()) }
    }

    impl DonationCell for Target {
        fn lock(&self) {}
        fn unlock(&self) {}
        fn count(&self) -> u32 { self.count.get() }
        fn set_count(&self, c: u32) { self.count.set(c) }
        fn prio(&self) -> u32 { self.prio.get() }
        fn base(&self) -> u32 { self.own.min(self.lenders.min()) }
        fn lent(&self) -> u32 { self.lenders.total() }
        fn apply_prio(&self, p: u32) { self.prio.set(p) }
    }

    #[test]
    fn a_graph_boost_of_a_ring3_target_is_held_at_the_floor() {
        const FLOOR: u32 = 12;
        // 4 is a kernel RT waiter. 0 is a DL or stop donor.
        assert_eq!(floored(4, FLOOR), FLOOR);
        assert_eq!(floored(0, FLOOR), FLOOR);
        assert_eq!(floored(12, FLOOR), 12);
        assert_eq!(floored(14, FLOOR), 14);
        assert_eq!(floored(u32::MAX, FLOOR), u32::MAX);
        assert_eq!(floored(4, 0), 4);
        assert_eq!(floored(0, 0), 0);
    }

    #[test]
    fn a_donation_is_undone_by_its_return() {
        let t = Target::new(24);
        t.boost(14);
        assert_eq!(t.state(), (14, 1));
        t.ret();
        assert_eq!(t.state(), (24, 0));
    }

    #[test]
    fn return_keeps_most_urgent_lender() {
        for urgent_first in [true, false] {
            let t = Target::new(24);
            t.lend(14);
            t.lend(8);
            assert_eq!(t.state(), (8, 2));
            let (gone, stays) = if urgent_first { (8, 14) } else { (14, 8) };
            t.unlend(gone);
            assert_eq!(t.state(), (stays, 1), "urgent_first={urgent_first}");
            t.unlend(stays);
            assert_eq!(t.state(), (24, 0), "urgent_first={urgent_first}");
        }
    }

    #[test]
    fn many_lenders_return_exactly() {
        let t = Target::new(24);
        let lends = [9u32, 3, 17, 3, 11, 5, 20, 7, 13, 1, 15, 3];
        for p in lends {
            t.lend(p);
        }
        let mut left: Vec<u32> = lends.to_vec();
        for p in [3u32, 1, 3, 5, 9, 3, 7, 11, 13, 15, 17, 20] {
            t.unlend(p);
            left.remove(left.iter().position(|&q| q == p).unwrap());
            let want = left.iter().copied().min().unwrap_or(24);
            assert_eq!(t.state(), (want, left.len() as u32), "after returning {p}");
        }
    }

    #[test]
    fn plain_boost_holds_until_return() {
        let t = Target::new(24);
        t.boost(8);
        t.lend(14);
        t.unlend(14);
        assert_eq!(t.state(), (8, 1));
        t.lend(4);
        t.unlend(4);
        assert_eq!(t.state(), (4, 1), "a boost of unknown priority is never lowered past");
        t.ret();
        assert_eq!(t.state(), (24, 0));
    }

    #[test]
    fn a_donation_that_moves_nothing_is_still_counted() {
        let t = Target::new(24);
        t.boost(8);
        t.boost(14);
        assert_eq!(t.state(), (8, 2));
        t.ret();
        assert_eq!(t.prio(), 8);
        t.ret();
        assert_eq!(t.prio(), 24);
    }

    #[test]
    fn an_unmatched_return_saturates() {
        let t = Target::new(24);
        t.ret();
        t.unlend(14);
        assert_eq!(t.state(), (24, 0));
        t.lend(14);
        t.unlend(14);
        assert_eq!(t.state(), (24, 0));
    }

    #[test]
    fn lend_past_last_level_counts() {
        let l = Lenders::new();
        l.add(40);
        assert_eq!((l.min(), l.total()), (LEND_LEVELS as u32 - 1, 1));
        l.remove(40);
        assert_eq!((l.min(), l.total()), (u32::MAX, 0));
    }
}
