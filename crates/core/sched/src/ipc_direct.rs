// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Direct switch only when `do_schedule` would certainly dispatch the target. Fair order is EEVDF virtual deadline, not the bucket, so any queued task besides idle refuses. Idle switches program the tickless timer, which this path does not.

/// Pinned to `task::NUM_PRIORITIES` by a const assert in `scheduler.rs`.
pub const BITMAP_BUCKETS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectSwitch {
    /// `ready_bitmap` with the idle level cleared.
    pub queued: u32,
    /// `< 0` is unpinned.
    pub target_affinity: i8,
    pub cpu: usize,
    pub target_is_idle: bool,
    pub current_is_idle: bool,
    /// A band task on either side, or RT state the pair touches (`rt::holds_direct_switch`).
    pub deadline_live: bool,
    /// The pair shares a core-scheduling claim, or the hart has no SMT sibling.
    pub core_ok: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Deadline,
    Idle,
    Affinity,
    Queued,
    Core,
}

impl Refusal {
    pub const COUNT: usize = 5;
}

#[inline(always)]
pub fn refusal(s: DirectSwitch) -> Option<Refusal> {
    if s.deadline_live {
        Some(Refusal::Deadline)
    } else if s.target_is_idle || s.current_is_idle {
        Some(Refusal::Idle)
    } else if s.target_affinity >= 0 && s.target_affinity as usize != s.cpu {
        Some(Refusal::Affinity)
    } else if s.queued != 0 {
        Some(Refusal::Queued)
    } else if !s.core_ok {
        Some(Refusal::Core)
    } else {
        None
    }
}

/// Whether a hart's reservations hold the switch from `cur` to `next`: `held` (band
/// or owner state), or a holder that is either task or runs `next` as its proxy.
#[inline(always)]
pub fn rt_holds(
    held: bool,
    mut holders: impl Iterator<Item = usize>,
    cur: usize,
    next: usize,
    proxy_of: impl Fn(usize) -> Option<usize>,
) -> bool {
    held || holders.any(|h| h == cur || h == next || proxy_of(h) == Some(next))
}

/// The histogram is a multiset of keys. Skip the update when the two swaps are the same pair in either order.
#[inline(always)]
pub fn pair_cancels(oa: u32, ob: u32, na: u32, nb: u32) -> bool {
    (oa == nb && ob == na) || (oa == na && ob == nb)
}

/// Outgoing competing, incoming blocked, same cpu and bucket. The live keys are then the recorded pair swapped, which [`pair_cancels`] skips.
pub fn handoff_swaps(oa: u32, ob: u32) -> bool {
    use super::resident_histogram::key;
    key::accounted(oa)
        && key::accounted(ob)
        && key::competes(oa)
        && !key::competes(ob)
        && key::cpu(oa) == key::cpu(ob)
        && key::bucket(oa) == key::bucket(ob)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> DirectSwitch {
        DirectSwitch {
            queued: 0,
            target_affinity: -1,
            cpu: 0,
            target_is_idle: false,
            current_is_idle: false,
            deadline_live: false,
            core_ok: true,
        }
    }

    #[test]
    fn only_the_idle_task_queued_allows() {
        assert_eq!(refusal(base()), None);
    }

    #[test]
    fn any_queued_task_refuses() {
        for q in 0..BITMAP_BUCKETS {
            assert_eq!(refusal(DirectSwitch { queued: 1 << q, ..base() }), Some(Refusal::Queued), "bucket {q}");
        }
    }

    #[test]
    fn pinned_elsewhere_refuses_pinned_here_allows() {
        assert_eq!(refusal(DirectSwitch { target_affinity: 2, cpu: 1, ..base() }), Some(Refusal::Affinity));
        assert_eq!(refusal(DirectSwitch { target_affinity: 1, cpu: 1, ..base() }), None);
    }

    #[test]
    fn deadline_idle_and_core_refuse() {
        assert_eq!(refusal(DirectSwitch { deadline_live: true, ..base() }), Some(Refusal::Deadline));
        assert_eq!(refusal(DirectSwitch { target_is_idle: true, ..base() }), Some(Refusal::Idle));
        assert_eq!(refusal(DirectSwitch { current_is_idle: true, ..base() }), Some(Refusal::Idle));
        assert_eq!(refusal(DirectSwitch { core_ok: false, ..base() }), Some(Refusal::Core));
    }

    #[test]
    fn a_third_task_reservation_allows() {
        let (cur, next, irq, server) = (3, 4, 9, 7);
        let none = |_| None;
        assert!(!rt_holds(false, [irq].into_iter(), cur, next, none));
        assert!(!rt_holds(false, core::iter::empty(), cur, next, none));
        assert!(!rt_holds(false, [irq].into_iter(), cur, next, |h| (h == irq).then_some(server)));
    }

    #[test]
    fn touched_reservations_refuse() {
        let (cur, next, irq) = (3, 4, 9);
        let none = |_| None;
        assert!(rt_holds(false, [irq, cur].into_iter(), cur, next, none), "held by cur");
        assert!(rt_holds(false, [next].into_iter(), cur, next, none), "held by next");
        assert!(rt_holds(false, [irq].into_iter(), cur, next, |h| (h == irq).then_some(next)), "next is the proxy");
        assert!(rt_holds(true, [irq].into_iter(), cur, next, none), "band or owner state");
    }

    #[test]
    fn handoff_swaps_only_the_same_slot_twins() {
        use super::super::resident_histogram::key;
        let mut keys = vec![key::NONE];
        for cpu in 0..3 { for b in [0usize, 3, 10, 31] { for c in [false, true] {
            keys.push(key::pack(cpu, b, c));
        } } }
        let mut accepted = 0;
        for &oa in &keys { for &ob in &keys {
            if !handoff_swaps(oa, ob) { continue; }
            accepted += 1;
            assert_eq!(oa, key::pack(key::cpu(ob), key::bucket(ob), true));
            assert_eq!(ob, key::pack(key::cpu(oa), key::bucket(oa), false));
            assert!(pair_cancels(oa, ob, ob, oa));
        } }
        assert_eq!(accepted, 3 * 4, "one accepted pair per (cpu, bucket)");
        assert!(!handoff_swaps(key::pack(0, 3, true), key::pack(1, 3, false)), "migration");
        assert!(!handoff_swaps(key::pack(0, 3, true), key::pack(0, 10, false)), "priority change");
        assert!(!handoff_swaps(key::pack(0, 3, false), key::pack(0, 3, true)), "reverse states");
        assert!(!handoff_swaps(key::NONE, key::pack(0, 3, false)), "unaccounted");
    }

    #[test]
    fn pair_cancels_only_when_the_two_applies_are_a_no_op() {
        use super::super::resident_histogram::{key, ResidentHistogram, MAX_CPUS};
        let keys: Vec<u32> = {
            let mut v = vec![key::NONE];
            for cpu in 0..2 { for b in [3usize, 10, 31] { for c in [false, true] {
                v.push(key::pack(cpu, b, c));
            } } }
            v
        };
        let snapshot = |h: &ResidentHistogram| -> Vec<_> {
            let mut out = Vec::new();
            for cpu in 0..MAX_CPUS { for b in 0..BITMAP_BUCKETS { out.push(h.load(cpu, b, 8)); } }
            out
        };
        let mut skipped = 0;
        for &oa in &keys { for &ob in &keys { for &na in &keys { for &nb in &keys {
            if !pair_cancels(oa, ob, na, nb) { continue; }
            skipped += 1;
            let h = ResidentHistogram::new();
            h.apply(key::NONE, oa);
            h.apply(key::NONE, ob);
            let before = snapshot(&h);
            h.apply(oa, na);
            h.apply(ob, nb);
            assert_eq!(snapshot(&h), before, "skip claimed for {oa:#x},{ob:#x} -> {na:#x},{nb:#x}");
        } } } }
        assert!(skipped > 0);
        let (run, blk) = (key::pack(1, 10, true), key::pack(1, 10, false));
        assert!(pair_cancels(run, blk, blk, run));
        assert!(!pair_cancels(run, key::pack(1, 11, false), blk, key::pack(1, 11, true)));
    }
}
