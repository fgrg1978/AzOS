// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Memory tags on the kernel heap (Kconfig `KHEAP_MTE_*`, aarch64 FEAT_MTE2).
//!
//! A block leaves the allocator with a tag in bits 59:56 of its pointer and the same tag in the allocation tag of each 16-byte granule it covers. The CPU compares them on every access made through a tagged pointer, so a stale pointer or a run past the end of a block fails the check.
//!
//! Tag 0 is what untouched memory holds and tag 15 is what a kernel pointer has in those bits (`TCR_EL1.TCMA1` leaves it unchecked, which is how the allocator's own bookkeeping reaches a free block), so neither is handed out. A new block avoids the tag its granules held, and the tags of the blocks next to it inside its page. A freed block is given a tag that is not its own before the allocator may reuse it.
//!
//! A free of a tagged pointer whose tag is not the memory's is a double or invalid free and panics. A pointer without a tag (allocated before the tags came on) is freed unchecked.
//!
//! The tag is no boundary: it can be guessed and speculation can read it.

use core::alloc::Layout;
use azos_arch::PAGE_SIZE;
use crate::addr::untag;

/// Bytes one allocation tag covers.
pub const GRANULE: usize = 16;
/// Kconfig `KHEAP_MTE_SYNC` or `KHEAP_MTE_ASYNC`. The request is rounded to a granule and `Tags` works when the CPU can check tags; off, nothing here runs.
pub const BUILT: bool = azos_limits::KHEAP_MTE_SYNC || azos_limits::KHEAP_MTE_ASYNC;

/// A pointer's tag.
#[inline(always)]
pub const fn tag_of(p: usize) -> u8 {
    ((p >> 56) & 0xF) as u8
}

/// Whether `p` has a tag of its own, that is, bits 59:56 differ from bits 63:60.
#[inline(always)]
pub const fn is_tagged(p: usize) -> bool {
    tag_of(p) != tag_of(untag(p))
}

#[inline(always)]
pub const fn round(size: usize) -> usize {
    (size + GRANULE - 1) & !(GRANULE - 1)
}

/// What the allocator serves for `l`: a multiple of a granule, aligned to one, so no granule is shared by two blocks. The same on the allocation and on the free.
#[inline(always)]
pub fn served(l: Layout) -> Layout {
    if !BUILT {
        return l;
    }
    Layout::from_size_align(round(l.size()), l.align().max(GRANULE)).unwrap_or(l)
}

/// The CPU's side: the tag instructions. A CPU or a boot without them answers [`TagOps::on`] false and nothing else is called.
pub trait TagOps {
    fn on(&self) -> bool;
    /// The allocation tag of the granule at `p`, in the linear map and aligned to a granule. Reads tag memory, never the data.
    fn load(&self, p: *const u8) -> u8;
    /// Give `[p, p + len)` a random tag outside the mask `avoid` (bit n set: tag n is not allowed), and return `p` with it. Granule multiples in the linear map. Writes tag memory, never the data.
    fn set(&self, p: *mut u8, len: usize, avoid: u16) -> *mut u8;
    /// An asynchronous tag-check fault is pending on this CPU. Reading it clears it.
    fn async_fault(&self) -> bool;
}

pub struct Tags<T: TagOps> {
    ops: T,
}

#[inline(always)]
const fn bit(tag: u8) -> u16 {
    1 << tag
}

impl<T: TagOps> Tags<T> {
    pub const fn new(ops: T) -> Self {
        Self { ops }
    }

    /// The tags of the blocks on each side of `[a, a + len)`, when they are in the same page. A page edge may be the end of the RAM map.
    fn around(&self, a: usize, len: usize) -> u16 {
        let mut m = 0;
        if a % PAGE_SIZE != 0 {
            m |= bit(self.ops.load((a - GRANULE) as *const u8));
        }
        if (a + len) % PAGE_SIZE != 0 {
            m |= bit(self.ops.load((a + len) as *const u8));
        }
        m
    }

    /// Tag the block of `size` bytes at `p`, which `served` made a multiple of a granule, and return the pointer that carries the tag.
    ///
    /// `p` is a block the allocator just served, aligned to a granule, in the linear map. Only tag memory is written.
    pub fn on_alloc(&self, p: *mut u8, size: usize) -> *mut u8 {
        if p.is_null() || size == 0 || !self.ops.on() {
            return p;
        }
        let a = p as usize;
        let len = round(size);
        let near = if cfg!(feature = "mte-neighbour-canary") { 0 } else { self.around(a, len) };
        let avoid = bit(self.ops.load(p)) | near;
        self.ops.set(p, len, avoid)
    }

    /// The pointer to give back to the allocator. A tagged one is checked against the memory and the block is retagged, so every pointer to it fails its next access.
    ///
    /// `p` came from [`Self::on_alloc`] with the same `size`, or from the allocator before the tags were on.
    pub fn on_free(&self, p: *mut u8, size: usize) -> *mut u8 {
        let a = p as usize;
        if !is_tagged(a) || size == 0 {
            return p;
        }
        let q = untag(a) as *mut u8;
        if !self.ops.on() {
            return q;
        }
        let held = self.ops.load(q);
        if held != tag_of(a) {
            panic!("heap block freed through a stale pointer: {:#x} has tag {}, the memory holds {}", untag(a), tag_of(a), held);
        }
        let len = round(size);
        let avoid = bit(held) | self.around(untag(a), len);
        if !cfg!(feature = "mte-retag-off-canary") {
            self.ops.set(q, len, avoid);
        }
        self.poll();
        q
    }

    /// Look for a fault the CPU noted (Kconfig `KHEAP_MTE_ASYNC`; the synchronous mode never has one). Called at every free and at every CPU's timer tick.
    pub fn poll(&self) {
        if self.ops.on() && self.ops.async_fault() {
            panic!("asynchronous tag-check fault: an access through a stale or out-of-range heap pointer ran on this CPU");
        }
    }
}
