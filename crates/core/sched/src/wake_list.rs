// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per-CPU deferred-wake list (`SCHED_REMOTE_WAKE_DEFER`): lock-free multi-producer, single-consumer. When the target's ready-queue lock is held, push the slot here and ring the doorbell instead of spinning on `CPU_LOCKS` with interrupts masked. That spin is unbounded: the holder may not run until this hart stops.
//! One link per slot. Only the waker that won Blocked to Ready pushes, and the slot cannot block again before the drain has queued it. The drain swaps the list and reverses it, so slots come out in push order.

use core::sync::atomic::{AtomicU32, Ordering};

pub const NIL: u32 = u32::MAX;

/// Release: the waker's writes to the task (state, `tp`, reason) are visible to the drain that takes this entry.
/// `true` when the list was empty: that waker rings the doorbell. Any other finds an entry whose waker rings, and the drain takes both.
#[inline]
#[must_use]
pub fn push(head: &AtomicU32, next: &[AtomicU32], slot: usize) -> bool {
    let me = slot as u32;
    let mut h = head.load(Ordering::Relaxed);
    loop {
        next[slot].store(h, Ordering::Relaxed);
        match head.compare_exchange_weak(h, me, Ordering::Release, Ordering::Relaxed) {
            Ok(_) => return h == NIL,
            Err(cur) => h = cur,
        }
    }
}

/// Relaxed load. A hint that a drain has work, and that a later direct wake stays behind an earlier deferred one.
#[inline(always)]
pub fn is_empty(head: &AtomicU32) -> bool {
    head.load(Ordering::Relaxed) == NIL
}

/// Take every entry and call `f`, oldest push first. The swap gives each entry to one caller. Returns how many.
#[inline]
pub fn drain(head: &AtomicU32, next: &[AtomicU32], mut f: impl FnMut(usize)) -> usize {
    if is_empty(head) {
        return 0;
    }
    // Acquire pairs with every push's Release.
    let mut cur = head.swap(NIL, Ordering::Acquire);
    // Reverse the LIFO chain in place: the links are ours now.
    let mut prev = NIL;
    while cur != NIL {
        let n = next[cur as usize].load(Ordering::Relaxed);
        next[cur as usize].store(prev, Ordering::Relaxed);
        prev = cur;
        cur = n;
    }
    let mut taken = 0;
    cur = prev;
    while cur != NIL {
        // Read the link before `f`. Once queued the slot can run, block, and be pushed again on another CPU.
        let n = next[cur as usize].load(Ordering::Relaxed);
        f(cur as usize);
        taken += 1;
        cur = n;
    }
    taken
}
