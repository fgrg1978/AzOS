// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! 32 bytes, two descriptors per cache line, in every build. The last two words are the frame's owner reference: `owner`, the Domain key written with `PMM_PAGE_OWNER`, and `rmap`, the reverse-map reference the object that holds the frame writes (layout in `Documentation/memory.md`). The allocating call site is not here: with `PMM_PAGE_OWNER` it is a 4-byte side table after the descriptors (`page_owner.rs`). Colour is `pfn & (colours - 1)`.
//! Free-list fields move under the buddy lock, or on the hart that owns the cache with interrupts off. `refcount` is the one field two harts race, and only by compare-and-swap.

use core::sync::atomic::{AtomicU32, Ordering};
use azos_arch::PAGE_SIZE;

const PAGE_SHIFT: usize = PAGE_SIZE.trailing_zeros() as usize;

/// Absolute from address 0, so an order-`k` block is aligned to `2^k` frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct Pfn(pub usize);

impl Pfn {
    #[inline(always)]
    pub const fn from_phys(pa: usize) -> Pfn { Pfn(pa >> PAGE_SHIFT) }
    #[inline(always)]
    pub const fn phys(self) -> usize { self.0 << PAGE_SHIFT }
    #[inline(always)]
    pub const fn colour(self, colours: usize) -> usize { self.0 & (colours - 1) }
}

pub const F_FREE: u32 = 1 << 0;
pub const F_ALLOCATED: u32 = 1 << 1;
/// `free` refuses it; `pmm::release_reserved` gives back what `reserve_range` took.
pub const F_RESERVED: u32 = 1 << 2;
/// Set only for a locked row's boot-reserved region. `vmm` uses it to tell that level-1 leaf from a promoted block.
pub const F_PINNED: u32 = 1 << 3;
pub const F_COMPRESSED: u32 = 1 << 4;
/// The page cache names the frame. Every free refuses it until the cache lets go.
pub const F_FILE: u32 = 1 << 5;
/// Counted free, not in a buddy list.
pub const F_CACHED: u32 = 1 << 6;
/// Out of service for good (`retire::retire`). On a frame its owner still holds, together with `F_ALLOCATED`: the owner's free parks it as `F_RESERVED | F_RETIRED` instead of freeing it. `claim` refuses it, so no free path can hand it out again.
pub const F_RETIRED: u32 = 1 << 7;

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
    /// `zone::Zone` tag, set on the first zoned take and never cleared. A tagged frame is never given back to the buddy lists.
    pub(crate) zone: AtomicU32,
    /// Domain key of the task that allocated the frame, `0` for none. Kept after a free as the last owner; written only with `PMM_PAGE_OWNER`.
    pub(crate) owner: AtomicU32,
    /// What holds the frame, for a walk from the frame to its mappings: `0` none, else `kind << 28 | index`. Kind 1 is a page of the MemObj in table slot `index`, found in its page map.
    /// Written and cleared by the holder that installs and removes the frame, never by `pmm`; unused until a holder does.
    pub(crate) rmap: AtomicU32,
}

const _: () = assert!(core::mem::size_of::<FrameDesc>() == 32);
const _: () = assert!(core::mem::align_of::<FrameDesc>() == 32);

impl FrameDesc {
    pub const fn new(flags: u32) -> FrameDesc {
        FrameDesc {
            refcount: AtomicU32::new(0),
            flags: AtomicU32::new(flags),
            order: AtomicU32::new(NOT_HEAD),
            next: AtomicU32::new(NIL),
            prev: AtomicU32::new(NIL),
            zone: AtomicU32::new(0),
            owner: AtomicU32::new(0),
            rmap: AtomicU32::new(0),
        }
    }
    #[inline(always)]
    pub fn state(&self) -> u32 { self.flags.load(Ordering::Relaxed) }
    /// The COW share count; `0` is untracked.
    #[inline(always)]
    pub fn refcount(&self) -> u32 { self.refcount.load(Ordering::Relaxed) }
}

#[derive(Clone, Copy)]
pub struct FrameTable {
    descs: *const FrameDesc,
    first: usize,
    count: usize,
}

// SAFETY: the table is a view of an array of atomics that lives for the whole boot, carved out of RAM no allocator will hand out.
unsafe impl Send for FrameTable {}
unsafe impl Sync for FrameTable {}

impl FrameTable {
    pub const EMPTY: FrameTable = FrameTable { descs: core::ptr::null(), first: 0, count: 0 };

    /// # Safety
    /// `descs` points at `count` initialised descriptors that outlive every copy of this table.
    pub const unsafe fn new(descs: *const FrameDesc, first: Pfn, count: usize) -> FrameTable {
        FrameTable { descs, first: first.0, count }
    }

    #[inline(always)]
    pub fn len(&self) -> usize { self.count }
    #[inline(always)]
    pub fn first(&self) -> Pfn { Pfn(self.first) }
    #[inline(always)]
    pub fn end(&self) -> Pfn { Pfn(self.first + self.count) }

    #[inline(always)]
    pub fn index(&self, pfn: Pfn) -> Option<usize> {
        let i = pfn.0.wrapping_sub(self.first);
        // Canary `frame-index-canary`: frames pair up on one descriptor.
        let at = if cfg!(feature = "frame-index-canary") { i & !1 } else { i };
        if i < self.count { Some(at) } else { None }
    }

    #[inline(always)]
    pub fn pfn(&self, idx: usize) -> Pfn { Pfn(self.first + idx) }

    /// `idx < len()`.
    #[inline(always)]
    pub fn at(&self, idx: usize) -> &FrameDesc {
        debug_assert!(idx < self.count);
        // SAFETY: `new`'s contract, and the caller's bound.
        unsafe { &*self.descs.add(idx) }
    }

    #[inline(always)]
    pub fn get(&self, pfn: Pfn) -> Option<&FrameDesc> {
        self.index(pfn).map(|i| self.at(i))
    }

    /// `None` when `pa` is not frame-aligned or not managed.
    #[inline(always)]
    pub fn of_phys(&self, pa: usize) -> Option<&FrameDesc> {
        if pa & (PAGE_SIZE - 1) != 0 { return None; }
        self.get(Pfn::from_phys(pa))
    }
}

/// The descriptors, then with `page-owner` one `u32` allocation site per frame.
pub const fn table_bytes(frames: usize) -> usize {
    let sites = if cfg!(feature = "page-owner") { frames * core::mem::size_of::<u32>() } else { 0 };
    (frames * core::mem::size_of::<FrameDesc>() + sites + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
}
