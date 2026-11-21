// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Pages under a device's DMA mask.
//!
//! A 32-bit master, or a bus whose device-tree `dma-ranges` end early, cannot
//! use the top of RAM. QEMU virtio addresses everything, which is why the
//! limit is easy to miss. [`alloc_below`] draws from the caller's
//! [`PageSource`] and keeps a block only when it fits. `mask == u64::MAX` is
//! one allocation.
//!
//! The page allocator cannot hand out a block by address, so blocks above
//! the mask are held and returned once a fit shows up. [`MAX_MISSES`] caps
//! that hold. Past the cap, a source whose free pages sit mostly above the
//! mask is refused with [`DmaError::NeedsBounce`] instead of being drained.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::{AddrRange, DmaAddr, DmaDomain, DmaError};

/// Bytes kept from the allocator because a device may still reach them.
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

/// Unmap `bus` and return the `len` bytes at `pa` to `src`.
///
/// A failed unmap can leave a translation the device still uses, because the
/// IOTLB flush did not finish. Those pages stay out of the allocator and are
/// counted.
pub fn unmap_and_free<S: PageSource>(domain: &dyn DmaDomain, src: &S, pa: u64, bus: DmaAddr, len: usize) -> Result<(), DmaError> {
    let r = domain.unmap(bus, len);
    if r.is_err() && !free_anyway() {
        note_leak(len);
        return r;
    }
    src.free(pa, len);
    r
}

/// Return the `len` bytes at `pa` to `src` after `map` failed with `why`.
///
/// [`DmaError::MaybeMapped`] means the translation may still be live. The
/// block then stays out of the allocator and is counted.
pub fn free_after_failed_map<S: PageSource>(src: &S, pa: u64, len: usize, why: DmaError) {
    if why == DmaError::MaybeMapped && !free_anyway() && !cfg!(feature = "map-failed-frees-canary") {
        note_leak(len);
        return;
    }
    src.free(pa, len);
}

/// How many blocks above the mask [`alloc_below`] will hold while it looks
/// for one that fits. Past this it gives up.
pub const MAX_MISSES: usize = 32;

/// Allocator [`alloc_below`] draws from. The kernel passes its page allocator.
/// A host test passes a stand-in.
pub trait PageSource {
    /// `len` bytes, a page multiple aligned the way the allocator aligns
    /// them, and their physical address. `None` when nothing is free.
    fn alloc(&self, len: usize) -> Option<u64>;
    /// Return a block [`Self::alloc`] handed out, at the same address and length.
    fn free(&self, pa: u64, len: usize);
}

/// `len` bytes from `src` lying entirely at or below `mask` (the top address
/// the device can reach, inclusive).
///
/// `mask == u64::MAX` skips the check. A mask too small for any block
/// (`mask < len - 1`) returns [`DmaError::NeedsBounce`] and does not touch
/// `src`. If none of the first [`MAX_MISSES`] + 1 blocks fit, same error, and
/// every block taken goes back. An empty source is [`DmaError::NoMemory`],
/// with the same cleanup.
pub fn alloc_below<S: PageSource>(src: &S, mask: u64, len: usize) -> Result<u64, DmaError> {
    if len == 0 {
        return Err(DmaError::BadRange);
    }
    if mask == u64::MAX {
        return src.alloc(len).ok_or(DmaError::NoMemory);
    }
    // A block at address 0 would still stick out past `mask`
    // (`DMA_UNREACHABLE`). Allocating cannot help.
    if mask < len as u64 - 1 {
        return Err(DmaError::NeedsBounce);
    }
    // Hold the misses until a fit shows up. Freeing one immediately hands
    // that same block back on the next `alloc`.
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
