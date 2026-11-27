// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel-stack slot lists under two flushers: a slot is invalidated once and reaches `free` once.

use crate::kstack_lists::Lists;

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
fn a_second_flusher_overlapping_the_first_gets_no_slot_twice() {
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
fn a_slot_parked_during_the_invalidation_stays_pending_for_the_next_flush() {
    let mut l = parked(&[1, 2, 3]);
    let mut a = [0u32; 8];
    let n = l.take_pending(&mut a);
    l.park(7);
    l.release(&a[..n]);
    assert_eq!(sorted_free(&l), [1, 2, 3]);
    assert_eq!(&l.pending[..l.npending], [7], "not released before its own invalidation");
}

#[test]
fn a_batch_smaller_than_pending_takes_the_rest_next_round() {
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
fn every_usable_slot_can_be_pending_at_once() {
    let slots: Vec<u32> = (1..S as u32).collect();
    let l = parked(&slots);
    assert_eq!(l.npending, S - 1);
}
