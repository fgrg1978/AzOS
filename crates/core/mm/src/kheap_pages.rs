// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The pages the kernel heap holds, against its ceiling (Kconfig `KERNEL_HEAP_SIZE`).

use core::sync::atomic::{AtomicUsize, Ordering};

use crate::addr::PhysAddr;
use crate::pmm::{self, Pfn};

/// Pages held (slabs, magazines and large runs) and the most the heap may hold; the ceiling is 0 until [`set_ceiling`].
static HELD: AtomicUsize = AtomicUsize::new(0);
static CEILING: AtomicUsize = AtomicUsize::new(0);

/// Count `n` more pages against the ceiling; `false` (nothing counted) when they would pass it.
pub(crate) fn take(n: usize) -> bool {
    let ceil = CEILING.load(Ordering::Relaxed);
    let mut h = HELD.load(Ordering::Relaxed);
    loop {
        // Canary `kheap-ceiling-canary`: the ceiling is not checked, so the heap can hold more than KERNEL_HEAP_SIZE.
        if h + n > ceil && !cfg!(feature = "kheap-ceiling-canary") { return false; }
        match HELD.compare_exchange_weak(h, h + n, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(x) => h = x,
        }
    }
}

pub(crate) fn give(n: usize) { HELD.fetch_sub(n, Ordering::Relaxed); }

pub(crate) fn held() -> usize { HELD.load(Ordering::Relaxed) }

pub(crate) fn ceiling() -> usize { CEILING.load(Ordering::Relaxed) }

pub(crate) fn set_ceiling(pages: usize) { CEILING.store(pages, Ordering::Relaxed); }

/// A refused free leaves the frames out of the allocator's lists, so they stay in the count.
/// Canary `kheap-refused-give-canary`: they leave it anyway, and a repeated bad free inflates the heap's room.
pub(crate) fn release_block(pfn: Pfn, order: usize) {
    if pmm::free_accepted(pfn, order) || cfg!(feature = "kheap-refused-give-canary") {
        give(1 << order);
    }
}

/// [`release_block`] for a run of `n` pages.
pub(crate) fn release_run(addr: PhysAddr, n: usize) {
    if pmm::free_run_accepted(addr, n) || cfg!(feature = "kheap-refused-give-canary") {
        give(n);
    }
}
