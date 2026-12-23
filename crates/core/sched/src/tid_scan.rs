// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The lock-free TID lookup over the task pool, apart from the pool so a host test can drive it.
//! A slot matches when it is live and holds the TID, and the match is read again after an acquire fence: pairs with the Release fence that precedes every clear of a slot's TID, so a slot being freed or reallocated is rejected.

use core::sync::atomic::{fence, Ordering};

/// What the lookup reads of a slot. Both reads are atomic and Relaxed; the ordering is the fence.
pub trait Slots {
    fn live(&self, idx: usize) -> bool;
    fn tid(&self, idx: usize) -> u32;
}

/// A match of `tid` in `idx`, and whether it was found by the scan (the hint is then stale).
pub struct Found {
    pub idx: usize,
    pub scanned: bool,
}

#[inline(always)]
fn holds(s: &impl Slots, idx: usize, tid: u32) -> bool {
    s.live(idx) && s.tid(idx) == tid
}

/// A match that survived the acquire fence. A mid-allocation or mid-free slot re-reads as TID 0 or the next occupant's.
#[inline(always)]
fn confirmed(s: &impl Slots, idx: usize, tid: u32) -> bool {
    if !holds(s, idx, tid) {
        return false;
    }
    fence(Ordering::Acquire);
    cfg!(feature = "tid-noconfirm-canary") || holds(s, idx, tid)
}

/// `tid` (never 0) in the first `len` slots. A wrong `hint` only costs the scan.
/// A miss is final: a TID stays in one slot from its task's creation to its end.
#[inline(always)]
pub fn find(s: &impl Slots, hint: usize, tid: u32, len: usize) -> Option<Found> {
    if tid == 0 {
        return None;
    }
    if hint < len && confirmed(s, hint, tid) {
        return Some(Found { idx: hint, scanned: false });
    }
    (0..len).find(|&i| confirmed(s, i, tid)).map(|idx| Found { idx, scanned: true })
}
