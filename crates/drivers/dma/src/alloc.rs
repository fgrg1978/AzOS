// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::{AddrRange, DmaAddr, DmaDomain, DmaError};

static LEAKED_BYTES: AtomicU64 = AtomicU64::new(0);

/// Runtime canary: pages go back even when their unmap failed.
static CANARY_FREE_ANYWAY: AtomicBool = AtomicBool::new(false);

/// Arm or disarm the [`CANARY_FREE_ANYWAY`] canary.
pub fn canary_free_anyway(on: bool) {
    CANARY_FREE_ANYWAY.store(on, Ordering::Relaxed);
}

/// What the leak path reads. [`canary_free_anyway`] sets it.
pub(crate) fn free_anyway() -> bool {
    CANARY_FREE_ANYWAY.load(Ordering::Relaxed)
}

/// Bytes [`note_leak`] has added up. Nothing clears the counter.
pub fn leaked_bytes() -> u64 {
    LEAKED_BYTES.load(Ordering::Relaxed)
}

/// `len` bytes stay out of the allocator for good: a device may still reach them.
pub fn note_leak(len: usize) {
    LEAKED_BYTES.fetch_add(len as u64, Ordering::Relaxed);
}

/// Unmap `bus` and return the `len` bytes at `pa` to `src`. A failed unmap can leave a translation the device still uses, because the IOTLB flush did not finish. Those pages stay out and are counted.
pub fn unmap_and_free<S: PageSource>(domain: &dyn DmaDomain, src: &S, pa: u64, bus: DmaAddr, len: usize) -> Result<(), DmaError> {
    let r = domain.unmap(bus, len).and_then(|()| domain.settle());
    if r.is_err() && !free_anyway() {
        note_leak(len);
        return r;
    }
    src.free(pa, len);
    r
}

/// Unmap `bus` from memory nothing gives back to an allocator (an image static, an object the kernel keeps). A failed unmap or flush
/// leaves the device a translation: the `len` bytes are counted and must never get another owner.
pub fn unmap_kept(domain: &dyn DmaDomain, bus: DmaAddr, len: usize) -> Result<(), DmaError> {
    let r = domain.unmap(bus, len).and_then(|()| domain.settle());
    if r.is_err() {
        note_leak(len);
    }
    r
}

/// Return the `len` bytes at `pa` to `src` after `map` failed with `why`. [`DmaError::MaybeMapped`] may still be live, so the block stays out and is counted.
pub fn free_after_failed_map<S: PageSource>(src: &S, pa: u64, len: usize, why: DmaError) {
    if why == DmaError::MaybeMapped && !free_anyway() && !cfg!(feature = "map-failed-frees-canary") {
        note_leak(len);
        return;
    }
    src.free(pa, len);
}

pub const MAX_MISSES: usize = 32;

pub trait PageSource {
    /// `len` bytes, a page multiple at the allocator's alignment, and their physical address. `None` when nothing is free.
    fn alloc(&self, len: usize) -> Option<u64>;
    fn free(&self, pa: u64, len: usize);
    /// `len` bytes whose last byte is at or below `top`, taken where that is cheap to ask (the allocator's lists of low addresses), not from the calling CPU's own node.
    /// The outer `None` says this source cannot ask and [`alloc_below`] tries blocks one by one; the inner `None` is no such run.
    fn alloc_within(&self, _len: usize, _top: u64) -> Option<Option<u64>> {
        None
    }
}

/// `len` bytes from `src` at or below `mask` (inclusive top the device can reach). `mask == u64::MAX` skips the check. `mask < len - 1`, or no run below `mask` ([`PageSource::alloc_within`]) or no fit in the first [`MAX_MISSES`] + 1 blocks, is [`DmaError::NeedsBounce`] and every block taken goes back. An empty source is [`DmaError::NoMemory`], except that a source that can be asked ([`PageSource::alloc_within`]) answers [`DmaError::NeedsBounce`] for a source with nothing at all. Canary `alloc-below-loop-canary`: a source that can ask is not asked.
pub fn alloc_below<S: PageSource>(src: &S, mask: u64, len: usize) -> Result<u64, DmaError> {
    if len == 0 {
        return Err(DmaError::BadRange);
    }
    if mask == u64::MAX {
        return src.alloc(len).ok_or(DmaError::NoMemory);
    }
    // A block at address 0 would still stick out past `mask` (`DMA_UNREACHABLE`). Allocating cannot help.
    if mask < len as u64 - 1 {
        return Err(DmaError::NeedsBounce);
    }
    if !cfg!(feature = "alloc-below-loop-canary") {
        if let Some(found) = src.alloc_within(len, mask) {
            return found.ok_or(DmaError::NeedsBounce);
        }
    }
    // Hold the misses until a fit shows up. Freeing one immediately hands that same block back on the next `alloc`.
    let reach = AddrRange::new(0, mask.saturating_add(1));
    let mut held = [0u64; MAX_MISSES];
    let mut n = 0;
    let found = loop {
        let Some(pa) = src.alloc(len) else { break Err(DmaError::NoMemory) };
        if reach.contains_range(pa, len as u64) {
            break Ok(pa);
        }
        if n == MAX_MISSES {
            src.free(pa, len);
            break Err(DmaError::NeedsBounce);
        }
        held[n] = pa;
        n += 1;
    };
    for &pa in &held[..n] {
        src.free(pa, len);
    }
    found
}
