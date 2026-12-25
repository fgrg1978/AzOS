// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `0` is untracked. A count at `u32::MAX` leaks: the page is never handed back live.
//! "Sole" holds only while nobody can count the frame: a break asks under the lock a fork counts under (`pager::cow_reuse`).

use core::sync::atomic::{AtomicU32, Ordering};
use crate::pmm;
use azos_common::error::{KResult, KernelError};

const INITIAL_SHARED_REFCOUNT: u32 = 2;

/// `InvalidArg`: sharing an unmanaged frame uncounted would free a live page.
pub fn page_addref(phys: usize) -> KResult<()> {
    let d = pmm::desc_of(phys).ok_or(KernelError::InvalidArg)?;
    let mut cur = d.refcount.load(Ordering::Relaxed);
    loop {
        let new = match cur {
            0 => INITIAL_SHARED_REFCOUNT,
            n => n.saturating_add(1),
        };
        match d.refcount.compare_exchange_weak(cur, new, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return Ok(()),
            Err(now) => cur = now,
        }
    }
}

/// One more reference of a frame that two holders have already, for a reader that must find it unchanged: while it is held no holder is the last, so none writes it in place. `false`, nothing taken: at most one holder, or an unmanaged frame.
pub fn page_addref_shared(phys: usize) -> bool {
    let Some(d) = pmm::desc_of(phys) else { return false };
    let mut cur = d.refcount.load(Ordering::Relaxed);
    while cur > 1 {
        match d.refcount.compare_exchange_weak(cur, cur.saturating_add(1), Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(now) => cur = now,
        }
    }
    false
}

/// One reference less. `true`: it was the last, and the frame is the caller's to free.
#[must_use = "the last reference frees the frame; one that cannot be the last goes back through `page_decref_kept`"]
pub fn page_decref(phys: usize) -> bool {
    let Some(d) = pmm::desc_of(phys) else { return true };
    let mut cur = d.refcount.load(Ordering::Relaxed);
    loop {
        if cur == 0 { return true; }
        // Canary `refcount-canary`: the second-to-last holder is told it is
        // the last, and frees a frame the other still maps.
        let last = cur == 1 || (cfg!(feature = "refcount-canary") && cur == 2);
        let new = if last { 0 } else { cur - 1 };
        match d.refcount.compare_exchange_weak(cur, new, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return last,
            Err(now) => cur = now,
        }
    }
}

pub fn page_getref(phys: usize) -> u32 {
    pmm::desc_of(phys).map_or(0, |d| d.refcount())
}

/// `false` when unmanaged: no count to trust, so a COW fault must not reuse it.
#[inline(always)]
pub fn page_is_sole(phys: usize) -> bool {
    pmm::desc_of(phys).is_some_and(|d| d.refcount() <= 1)
}

#[inline(always)]
pub fn page_is_shared(phys: usize) -> bool {
    pmm::desc_of(phys).is_some_and(|d| d.refcount() > 1)
}

#[inline(always)]
pub fn page_forget_if_sole(phys: usize) -> bool {
    let Some(d) = pmm::desc_of(phys) else { return false };
    let mut cur = d.refcount.load(Ordering::Relaxed);
    while cur <= 1 {
        match d.refcount.compare_exchange_weak(cur, 0, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(now) => cur = now,
        }
    }
    false
}

#[cfg(not(target_os = "none"))]
pub fn shim_set_refcount(phys: usize, n: u32) {
    pmm::desc_of(phys).expect("a managed frame").refcount.store(n, Ordering::Relaxed);
}

// Observed, not charged: a quota `Err` kills the task. There is no signal path to refuse.
static COW_BREAK_FRAMES: AtomicU32 = AtomicU32::new(0);

/// A wrap would read as zero. Atomics skip `overflow-checks`.
pub fn note_cow_break() {
    let n = COW_BREAK_FRAMES.load(Ordering::Relaxed).saturating_add(1);
    COW_BREAK_FRAMES.store(n, Ordering::Relaxed);
}

#[must_use]
pub fn cow_break_frames() -> u32 {
    COW_BREAK_FRAMES.load(Ordering::Relaxed)
}

#[cfg(not(target_os = "none"))]
pub fn shim_set_cow_breaks(n: u32) {
    COW_BREAK_FRAMES.store(n, Ordering::Relaxed);
}
