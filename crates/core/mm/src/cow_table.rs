// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! COW share count: `FrameDesc::refcount`, one atomic per managed frame.
//!
//! `0` is untracked (one owner). The first `addref` goes to
//! [`INITIAL_SHARED_REFCOUNT`] (parent plus child). `decref` from 1 or 0
//! means "free it" and clears the count. Counts saturate at `u32::MAX`: a
//! saturated page leaks rather than being handed back live.
//!
//! Each op is one CAS. `handle_cow_fault`'s reuse and `rewrite_leaf_write`
//! read the count and write the PTE separately; [`page_forget_if_sole`] is
//! the CAS that says whether a fork landed in between.

use core::sync::atomic::{AtomicU32, Ordering};
use crate::pmm;
use azos_common::error::{KResult, KernelError};

/// Initial count when a page first becomes shared: one for the parent that
/// already held it, one for the child.
const INITIAL_SHARED_REFCOUNT: u32 = 2;

/// Increment the share count. Untracked becomes [`INITIAL_SHARED_REFCOUNT`].
///
/// `InvalidArg` when `phys` is not a managed, page-aligned frame: sharing it
/// uncounted would free a live page. The caller tears the fork down.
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

/// Decrement the share count. `true` means free the page: last holder, never
/// tracked, or not a managed frame (the caller is the sole owner).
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

/// Share count of `phys`, or `0` when untracked.
pub fn page_getref(phys: usize) -> u32 {
    pmm::desc_of(phys).map_or(0, |d| d.refcount())
}

/// Count 0 or 1. `false` when the frame is not managed: no count to trust
/// (`handle_cow_fault` must not reuse it).
#[inline(always)]
pub fn page_is_sole(phys: usize) -> bool {
    pmm::desc_of(phys).is_some_and(|d| d.refcount() <= 1)
}

/// Count above 1. `false` when unmanaged (shared and device frames are not counted).
#[inline(always)]
pub fn page_is_shared(phys: usize) -> bool {
    pmm::desc_of(phys).is_some_and(|d| d.refcount() > 1)
}

/// Sole holder: back to untracked. `false`, count untouched, if a fork has
/// raised it above 1 or the frame is not managed.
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

/// Host only: store `n` as the share count of `phys`.
#[cfg(not(target_os = "none"))]
pub fn shim_set_refcount(phys: usize, n: u32) {
    pmm::desc_of(phys).expect("a managed frame").refcount.store(n, Ordering::Relaxed);
}

// Observed, not charged: a quota `Err` from `handle_cow_fault` kills the task
// (no signal path to refuse), including a task that only ran out of memory.
// Global: the task may have exited before anything reads the count.

/// Frames allocated by COW breaks, system-wide. Observed, not charged.
static COW_BREAK_FRAMES: AtomicU32 = AtomicU32::new(0);

/// Count one COW-break frame. Saturating store: atomics skip `overflow-checks`,
/// and a wrap would read as zero.
pub fn note_cow_break() {
    let n = COW_BREAK_FRAMES.load(Ordering::Relaxed).saturating_add(1);
    COW_BREAK_FRAMES.store(n, Ordering::Relaxed);
}

/// Frames counted by [`note_cow_break`].
#[must_use]
pub fn cow_break_frames() -> u32 {
    COW_BREAK_FRAMES.load(Ordering::Relaxed)
}

/// Host only: seed [`note_cow_break`]'s counter.
#[cfg(not(target_os = "none"))]
pub fn shim_set_cow_breaks(n: u32) {
    COW_BREAK_FRAMES.store(n, Ordering::Relaxed);
}
