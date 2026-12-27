// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel-stack slot lists under two flushers: a slot is invalidated once and reaches `free` once.

use crate::kstack_lists::{area_step, guard_below, slot_in, Lists};

const S: usize = 9;

fn parked(slots: &[u32]) -> Lists<S> {
    let mut l = Lists::<S>::new();
    for &s in slots { l.park(s); }
    l
}

fn sorted_free(l: &Lists<S>) -> Vec<u32> {
    let mut v = l.free[..l.nfree].to_vec();
    v.sort_unstable();
    v
}

/// Canary: a take that leaves the slots in `pending` hands the second flusher the same batch, and `free` holds a slot twice.
#[test]
fn overlap_flushers_never_duplicate_slots() {
    let mut l = parked(&[3, 4, 5, 6]);
    let (mut a, mut b) = ([0u32; 8], [0u32; 8]);
    let na = l.take_pending(&mut a);
    let nb = l.take_pending(&mut b);
    assert_eq!((na, nb), (4, 0), "the batch is out of pending after the first take");
    l.release(&a[..na]);
    l.release(&b[..nb]);
    assert_eq!(sorted_free(&l), [3, 4, 5, 6], "each slot reached free once");
    assert_eq!(l.npending, 0);
}

#[test]
fn parked_slot_waits_next_flush() {
    let mut l = parked(&[1, 2, 3]);
    let mut a = [0u32; 8];
    let n = l.take_pending(&mut a);
    l.park(7);
    l.release(&a[..n]);
    assert_eq!(sorted_free(&l), [1, 2, 3]);
    assert_eq!(&l.pending[..l.npending], [7], "not released before its own invalidation");
}

#[test]
fn small_batch_flushes_remainder_next() {
    let mut l = parked(&[1, 2, 3, 4, 5]);
    let mut a = [0u32; 2];
    let mut got = Vec::new();
    loop {
        let n = l.take_pending(&mut a);
        if n == 0 { break; }
        got.extend_from_slice(&a[..n]);
        l.release(&a[..n]);
    }
    got.sort_unstable();
    assert_eq!(got, [1, 2, 3, 4, 5]);
    assert_eq!(sorted_free(&l), [1, 2, 3, 4, 5]);
}

/// Failed allocations park their slot with no cap: every usable slot can end up pending.
#[test]
fn all_usable_slots_pending() {
    let slots: Vec<u32> = (1..S as u32).collect();
    let l = parked(&slots);
    assert_eq!(l.npending, S - 1);
}

/// Canary: `% (steps - 1)` never takes the last place, and `% (steps + 1)` runs past the window.
#[test]
fn area_takes_every_step_inside_the_window() {
    const STEPS: usize = 7;
    let mut seen = [0usize; STEPS];
    for w in (0..700).chain(u64::MAX - 699..=u64::MAX) {
        seen[area_step(w, STEPS)] += 1;
    }
    assert!(seen.iter().all(|&n| n > 150), "{seen:?}");
    assert_eq!(area_step(u64::MAX, 1), 0, "nowhere to move");
}

#[test]
fn stack_bytes_name_their_slot_and_guards_name_none() {
    const SLOTS: usize = 4;
    const STRIDE: usize = 0x8000;
    const SIZE: usize = 0x4000;
    for s in 0..SLOTS {
        assert_eq!(slot_in(s * STRIDE, SLOTS, STRIDE, SIZE), Some(s));
        assert_eq!(slot_in(s * STRIDE + SIZE - 1, SLOTS, STRIDE, SIZE), Some(s));
        assert_eq!(slot_in(s * STRIDE + SIZE, SLOTS, STRIDE, SIZE), None, "the guard above");
        assert_eq!(slot_in(s * STRIDE + STRIDE - 1, SLOTS, STRIDE, SIZE), None);
    }
    assert_eq!(slot_in(SLOTS * STRIDE, SLOTS, STRIDE, SIZE), None, "past the slots");
    assert_eq!(slot_in(0usize.wrapping_sub(1), SLOTS, STRIDE, SIZE), None, "below them");
}

/// What a trap that left the stack asks (x86_64's #DF): `sp - 1` of a push that faulted names the slot whose stack ran out.
/// Canary: `off % stride > size` misses the guard's lowest byte; `above <= slots` names a slot past the last.
#[test]
fn a_guard_names_the_stack_above_it() {
    const SLOTS: usize = 4;
    const STRIDE: usize = 0x8000;
    const SIZE: usize = 0x4000;
    for s in 1..SLOTS {
        let bottom = s * STRIDE;
        assert_eq!(guard_below(bottom - 1, SLOTS, STRIDE, SIZE), Some(s), "a full stack's next push");
        assert_eq!(guard_below(bottom - 224, SLOTS, STRIDE, SIZE), Some(s), "a frame under the bottom");
        assert_eq!(guard_below((s - 1) * STRIDE + SIZE, SLOTS, STRIDE, SIZE), Some(s), "the guard's lowest byte");
        assert_eq!(guard_below(bottom, SLOTS, STRIDE, SIZE), None, "the stack's own bottom byte");
        assert_eq!(guard_below((s - 1) * STRIDE + SIZE - 1, SLOTS, STRIDE, SIZE), None, "the stack below, at its top");
    }
    assert_eq!(guard_below((SLOTS - 1) * STRIDE + SIZE, SLOTS, STRIDE, SIZE), None, "above the last slot");
    assert_eq!(guard_below(0usize.wrapping_sub(1), SLOTS, STRIDE, SIZE), None, "below slot 0");
}
