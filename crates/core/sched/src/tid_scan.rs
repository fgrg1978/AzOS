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

/// What `read` finds in slot `idx` while `tid` holds it. `None` when the slot no longer is `tid`'s after the read: what it found may be the
/// next occupant's. The fence pairs with the one that precedes a claimed slot's first writes, after its TID is cleared.
#[inline(always)]
pub fn read_held<T>(s: &impl Slots, idx: usize, tid: u32, read: impl FnOnce(usize) -> T) -> Option<T> {
    let found = read(idx);
    fence(Ordering::Acquire);
    holds(s, idx, tid).then_some(found)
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

/// Slot `idx`, which matched `tid`, holds it still and has not begun to exit. `exiting` reads the mark with Acquire: one cleared for the slot's next task comes with that task's clear of the TID, so the TID is read after it.
#[inline(always)]
pub fn live_after(s: &impl Slots, idx: usize, tid: u32, exiting: impl FnOnce(usize) -> bool) -> bool {
    !exiting(idx) && holds(s, idx, tid)
}
