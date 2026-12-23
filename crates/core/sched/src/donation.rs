// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The slot lock and the one write of a task's live priority: the base held up by the wait graph's floor, never below the ring-3 floor.
//! Lower number = more urgent.

/// No task. TID 0 is reserved (`tid_alloc::next_after`), so it is never a target either.
pub const NO_TID: u32 = u32::MAX;

/// Never more urgent than `floor`. `0` is no floor. `u32::MAX` (no boost) stays.
pub const fn floored(p: u32, floor: u32) -> u32 {
    if p < floor { floor } else { p }
}

/// A task's slot: the lock a priority write and a slot reuse take, its live priority and the base the wait graph holds up.
/// A write rewrites the priority, including the ready-queue move, under this lock.
pub trait DonationCell {
    /// The scheduler also masks interrupts, so the holder is not switched out while another writer spins.
    fn lock(&self);
    /// Still the target the caller resolved? A cell handed on is left untouched.
    fn holds(&self) -> bool {
        true
    }
    fn unlock(&self);
    fn prio(&self) -> u32;
    /// The priority the task should run at: its base, held up by the graph's floor.
    fn base(&self) -> u32;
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

/// The live priority to `base`, whichever way it differs. The caller holds the lock.
pub fn settle<C: DonationCell>(c: &C) {
    let b = c.base();
    if b != c.prio() {
        c.apply_prio(b);
    }
}

/// After `base` or the graph's floor changed.
pub fn settle_locked<C: DonationCell>(c: &C) {
    with_lock(c, || settle(c));
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    /// A task with its own priority and the floor the graph holds under it.
    struct Target { own: u32, floor: Cell<u32>, prio: Cell<u32> }

    impl Target {
        fn new(own: u32) -> Self {
            Target { own, floor: Cell::new(u32::MAX), prio: Cell::new(own) }
        }
        fn graph(&self, floor: u32) {
            self.floor.set(floor);
            settle_locked(self);
        }
    }

    impl DonationCell for Target {
        fn lock(&self) {}
        fn unlock(&self) {}
        fn prio(&self) -> u32 { self.prio.get() }
        fn base(&self) -> u32 { self.own.min(self.floor.get()) }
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
    fn graph_floor_comes_and_goes() {
        let t = Target::new(24);
        t.graph(14);
        assert_eq!(t.prio(), 14);
        t.graph(u32::MAX);
        assert_eq!(t.prio(), 24);
    }

    #[test]
    fn retired_edge_leaves_no_residue() {
        let t = Target::new(24);
        t.graph(8);
        t.graph(14);
        assert_eq!(t.prio(), 14, "the floor the graph holds now, not the most urgent it ever held");
        t.graph(4);
        t.graph(u32::MAX);
        assert_eq!(t.prio(), 24);
    }

    #[test]
    fn low_floor_changes_nothing() {
        let t = Target::new(8);
        t.graph(20);
        assert_eq!(t.prio(), 8);
    }

    #[test]
    fn reused_slot_left_alone() {
        struct Gone(Target);
        impl DonationCell for Gone {
            fn lock(&self) {}
            fn unlock(&self) {}
            fn holds(&self) -> bool { false }
            fn prio(&self) -> u32 { self.0.prio() }
            fn base(&self) -> u32 { self.0.base() }
            fn apply_prio(&self, p: u32) { self.0.apply_prio(p) }
        }
        let g = Gone(Target::new(24));
        g.0.floor.set(4);
        settle_locked(&g);
        assert_eq!(g.prio(), 24);
    }
}
