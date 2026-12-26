// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Every stage-1 PTE store. A kernel-half pool word goes through the pool writer. Anything else is the store it always was.

use core::sync::atomic::{AtomicU64, Ordering};

/// `Err` is the word found. A writer refusal is not a lost race: the kernel stops.
#[inline(always)]
pub fn pt_cas(slot: &AtomicU64, seen: u64, new: u64) -> Result<u64, u64> {
    #[cfg(feature = "pt-pool")]
    if let Some(r) = crate::ptpool::route(slot as *const AtomicU64 as usize, seen, new) {
        return r;
    }
    slot.compare_exchange(seen, new, Ordering::AcqRel, Ordering::Acquire)
}

/// Replaces the word with `next(word)`, again on the word found when another writer (the MMU setting accessed or dirty, a fault, reclaim) changed it first.
/// `Some(word)` is the one replaced, `None` that `next` refused the word it saw.
#[inline]
pub fn pt_replace(slot: &AtomicU64, next: impl Fn(u64) -> Option<u64>) -> Option<u64> {
    pt_replace_from(slot, slot.load(Ordering::Acquire), next)
}

/// Every lost try is a change someone else made: the MMU adds two bits to a word at most, and a kernel writer changes it once.
const PT_TRIES: u32 = 4096;

/// The caller already inspected the first word (for example to bind a write grant to its frame).
#[inline]
pub(crate) fn pt_replace_from(slot: &AtomicU64, mut w: u64, next: impl Fn(u64) -> Option<u64>) -> Option<u64> {
    for _ in 0..PT_TRIES {
        let new = next(w)?;
        match pt_cas(slot, w, new) {
            Ok(_) => return Some(w),
            Err(now) => w = now,
        }
    }
    never_settles(slot, w)
}

/// A table that keeps changing under its only writers is broken memory or a stray store: no answer about it can be trusted.
#[cold]
#[inline(never)]
fn never_settles(slot: &AtomicU64, w: u64) -> ! {
    panic!("mm: the page-table word at {slot:p} never settles: {w:#x} after {PT_TRIES} tries")
}

/// [`pt_replace`] with the replacement computed apart from the condition.
#[inline]
pub fn pt_update(slot: &AtomicU64, want: impl Fn(u64) -> bool, new: impl Fn(u64) -> u64) -> Option<u64> {
    pt_replace(slot, |w| want(w).then(|| new(w)))
}

#[inline(always)]
pub fn pt_store(slot: &AtomicU64, word: u64, order: Ordering) {
    #[cfg(feature = "pt-pool")]
    if crate::ptpool::owns(slot as *const AtomicU64 as usize) {
        crate::ptpool::replace(slot, word);
        return;
    }
    slot.store(word, order)
}

/// # Safety
/// `slot` is an aligned entry of a live table page.
#[inline(always)]
pub unsafe fn pt_set(slot: *mut u64, word: u64) {
    #[cfg(feature = "pt-pool")]
    if crate::ptpool::owns(slot as usize) {
        // SAFETY: as the caller's.
        crate::ptpool::replace(unsafe { &*(slot as *const AtomicU64) }, word);
        return;
    }
    // SAFETY: as the caller's.
    unsafe { core::ptr::write_volatile(slot, word) }
}
