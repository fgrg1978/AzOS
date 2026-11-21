// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One 32-byte [`FrameDesc`] per physical frame, indexed by frame number.
//!
//! No owner, colour, node, or Domain field: a revoke walks the object's
//! mapping list, colour is `pfn & (colours - 1)`, and the node follows the
//! address. 32-byte alignment puts two descriptors on one cache line.
//!
//! Free-list fields move only under the buddy lock, or on the hart that owns
//! a cache with interrupts off. `refcount` is the only field two harts race
//! without a lock, and only by compare-and-swap.

use core::sync::atomic::{AtomicU32, Ordering};
use azos_arch::PAGE_SIZE;

const PAGE_SHIFT: usize = PAGE_SIZE.trailing_zeros() as usize;

/// Physical address divided by the frame size, absolute from address 0, so an
/// order-`k` buddy block is aligned to `2^k` frames (what a 2 MiB leaf needs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct Pfn(pub usize);

impl Pfn {
    /// The frame holding physical address `pa` (rounded down).
    #[inline(always)]
    pub const fn from_phys(pa: usize) -> Pfn { Pfn(pa >> PAGE_SHIFT) }
    /// The physical address of the frame's first byte.
    #[inline(always)]
    pub const fn phys(self) -> usize { self.0 << PAGE_SHIFT }
    /// Low bits of the frame number. `colours` is a power of two. Derived.
    #[inline(always)]
    pub const fn colour(self, colours: usize) -> usize { self.0 & (colours - 1) }
}

/// In the buddy lists, owned by nobody.
pub const F_FREE: u32 = 1 << 0;
/// Handed out by the allocator.
pub const F_ALLOCATED: u32 = 1 << 1;
/// Never allocatable (image, descriptors, heap, holes). `free` still accepts
/// a frame taken with `reserve_range` and given back.
pub const F_RESERVED: u32 = 1 << 2;
/// Allocated, not to be freed or moved. Set only for a locked row's
/// boot-reserved region; `vmm` uses it to tell that level-1 leaf from a
/// promoted block, so another user needs its own flag.
pub const F_PINNED: u32 = 1 << 3;
/// Allocated, its contents held compressed elsewhere (modifier).
pub const F_COMPRESSED: u32 = 1 << 4;
/// Free, but held in a hart's page cache: counted free, not in a buddy list.
pub const F_CACHED: u32 = 1 << 6;

/// End of a list, and "no such frame".
pub const NIL: u32 = u32::MAX;
/// `order` of a frame that does not head a free block.
pub const NOT_HEAD: u32 = u32::MAX;

/// Per-frame record. `order` is meaningful only on a free block's head.
#[repr(C, align(32))]
pub struct FrameDesc {
    pub(crate) refcount: AtomicU32,
    pub(crate) flags: AtomicU32,
    pub(crate) order: AtomicU32,
    pub(crate) next: AtomicU32,
    pub(crate) prev: AtomicU32,
    /// `zone::Zone` tag: set when a zoned allocation first takes the frame,
    /// never cleared (a tagged frame is never given back to the buddy lists).
    pub(crate) zone: AtomicU32,
}

const _: () = assert!(core::mem::size_of::<FrameDesc>() == 32);
const _: () = assert!(core::mem::align_of::<FrameDesc>() == 32);

impl FrameDesc {
    /// A descriptor in state `flags`, unshared.
    pub const fn new(flags: u32) -> FrameDesc {
        FrameDesc {
            refcount: AtomicU32::new(0),
            flags: AtomicU32::new(flags),
            order: AtomicU32::new(NOT_HEAD),
            next: AtomicU32::new(NIL),
            prev: AtomicU32::new(NIL),
            zone: AtomicU32::new(0),
        }
    }
    /// The state bits.
    #[inline(always)]
    pub fn state(&self) -> u32 { self.flags.load(Ordering::Relaxed) }
    /// The COW share count; `0` is untracked.
    #[inline(always)]
    pub fn refcount(&self) -> u32 { self.refcount.load(Ordering::Relaxed) }
}

/// The descriptor array: where it is, which frame number its first entry
/// describes, and how many entries it has.
#[derive(Clone, Copy)]
pub struct FrameTable {
    descs: *const FrameDesc,
    first: usize,
    count: usize,
}

// SAFETY: the table is a view of an array of atomics that lives for the whole
// boot (it is carved out of RAM no allocator will ever hand out).
unsafe impl Send for FrameTable {}
unsafe impl Sync for FrameTable {}

impl FrameTable {
    /// The empty table: no frame is managed.
    pub const EMPTY: FrameTable = FrameTable { descs: core::ptr::null(), first: 0, count: 0 };

    /// Table over `count` descriptors at `descs`, the first for frame `first`.
    ///
    /// # Safety
    /// `descs` points at `count` initialised descriptors that outlive every copy
    /// of this table.
    pub const unsafe fn new(descs: *const FrameDesc, first: Pfn, count: usize) -> FrameTable {
        FrameTable { descs, first: first.0, count }
    }

    /// Frames described.
    #[inline(always)]
    pub fn len(&self) -> usize { self.count }
    /// The first frame described.
    #[inline(always)]
    pub fn first(&self) -> Pfn { Pfn(self.first) }
    /// One past the last frame described.
    #[inline(always)]
    pub fn end(&self) -> Pfn { Pfn(self.first + self.count) }

    /// The array index of `pfn`, or `None` outside the table.
    #[inline(always)]
    pub fn index(&self, pfn: Pfn) -> Option<usize> {
        let i = pfn.0.wrapping_sub(self.first);
        // Canary `frame-index-canary`: frames pair up on one descriptor.
        let at = if cfg!(feature = "frame-index-canary") { i & !1 } else { i };
        if i < self.count { Some(at) } else { None }
    }

    /// The frame an array index describes.
    #[inline(always)]
    pub fn pfn(&self, idx: usize) -> Pfn { Pfn(self.first + idx) }

    /// The descriptor at array index `idx`; `idx < len()`.
    #[inline(always)]
    pub fn at(&self, idx: usize) -> &FrameDesc {
        debug_assert!(idx < self.count);
        // SAFETY: `new`'s contract, and the caller's bound.
        unsafe { &*self.descs.add(idx) }
    }

    /// The descriptor of `pfn`, or `None` outside the table.
    #[inline(always)]
    pub fn get(&self, pfn: Pfn) -> Option<&FrameDesc> {
        self.index(pfn).map(|i| self.at(i))
    }

    /// The descriptor of the frame holding physical address `pa`, or `None`
    /// when `pa` is not frame-aligned or not managed.
    #[inline(always)]
    pub fn of_phys(&self, pa: usize) -> Option<&FrameDesc> {
        if pa & (PAGE_SIZE - 1) != 0 { return None; }
        self.get(Pfn::from_phys(pa))
    }
}

/// Bytes of descriptor array for `frames` frames, rounded up to whole frames.
pub const fn table_bytes(frames: usize) -> usize {
    (frames * core::mem::size_of::<FrameDesc>() + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
}
