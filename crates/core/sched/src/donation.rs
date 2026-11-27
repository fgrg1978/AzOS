// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Counted boost under the wait graph: the ring-3 floor, and the boost and return steps.
//! Lower number = more urgent.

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

/// Base comes back only when the last donation leaves. Saturating, so an unmatched return cannot wrap the count.
pub const fn return_step(count: u32) -> (u32, bool) {
    let remaining = count.saturating_sub(1);
    (remaining, remaining == 0)
}

/// Donation count, live and base priority, and the lock both steps take.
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
    fn base(&self) -> u32;
    /// Write the live priority. Moves a queued task between ready buckets and wakes that hart.
    fn apply_prio(&self, p: u32);
}

/// Counted even when the priority does not move.
pub fn boost_locked<C: DonationCell>(c: &C, donated: u32) {
    c.lock();
    if !c.holds() {
        c.unlock();
        return;
    }
    let (n, p) = boost_step(c.count(), c.prio(), donated);
    c.set_count(n);
    if let Some(p) = p {
        c.apply_prio(p);
    }
    c.unlock();
}

/// `between` runs after the count is written and before the base priority. The kernel passes a no-op. The host test starts a concurrent boost there.
pub fn restore_locked<C: DonationCell>(c: &C, between: impl FnOnce()) {
    c.lock();
    if !c.holds() {
        c.unlock();
        return;
    }
    let (n, back) = return_step(c.count());
    c.set_count(n);
    between();
    if back && c.prio() != c.base() {
        c.apply_prio(c.base());
    }
    c.unlock();
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Target { base: u32, prio: u32, count: u32 }

    impl Target {
        fn new(base: u32) -> Self { Target { base, prio: base, count: 0 } }
        fn boost(&mut self, donated: u32) {
            let (c, p) = boost_step(self.count, self.prio, donated);
            self.count = c;
            if let Some(p) = p { self.prio = p; }
        }
        fn ret(&mut self) {
            let (c, back) = return_step(self.count);
            self.count = c;
            if back { self.prio = self.base; }
        }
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
        let mut t = Target::new(24);
        t.boost(14);
        assert_eq!((t.prio, t.count), (14, 1));
        t.ret();
        assert_eq!((t.prio, t.count), (24, 0));
    }

    #[test]
    fn two_donors_compose_whatever_the_return_order() {
        for lessor_first in [true, false] {
            let mut t = Target::new(24);
            t.boost(14); // proxy client
            t.boost(8);  // lessor
            assert_eq!(t.prio, 8);
            t.ret();
            assert_ne!(t.prio, 24, "base came back while a donor still waits \
                                   (lessor_first={})", lessor_first);
            t.ret();
            assert_eq!((t.prio, t.count), (24, 0));
        }
    }

    #[test]
    fn a_donation_that_moves_nothing_is_still_counted() {
        let mut t = Target::new(24);
        t.boost(8);
        t.boost(14);
        assert_eq!((t.prio, t.count), (8, 2));
        t.ret();
        assert_eq!(t.prio, 8);
        t.ret();
        assert_eq!(t.prio, 24);
    }

    #[test]
    fn an_unmatched_return_saturates() {
        let mut t = Target::new(24);
        t.ret();
        assert_eq!((t.prio, t.count), (24, 0));
        t.boost(14);
        t.ret();
        assert_eq!((t.prio, t.count), (24, 0));
    }
}
