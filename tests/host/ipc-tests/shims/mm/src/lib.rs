// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Counting page allocator. The real bitmap cannot run on the host. `shim_free_count` says whether a page was freed, and when, not which page.

use std::cell::UnsafeCell;
use std::sync::Mutex;

pub mod addr {
    /// Identity on the host, which is what the real constant is everywhere
    /// except an aarch64 kernel build.
    #[inline]
    pub fn phys_to_virt(pa: usize) -> usize { pa }
    #[inline]
    pub fn virt_to_phys(va: usize) -> usize { va }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct PhysAddr(usize);

    impl PhysAddr {
        pub const fn new(a: usize) -> Self {
            PhysAddr(a)
        }
        pub const fn as_usize(&self) -> usize {
            self.0
        }
    }
}

/// The pool's page: 4 KiB, or 16 KiB under the crate's `page-16k` feature
/// (an aarch64 16 KiB-granule build), so the code that splits an offset
/// into (page, offset in page) can be run at a granule the old fixed 4096
/// disagrees with (`memobj.rs`'s notify-word test).
#[cfg(not(feature = "page-16k"))]
pub const PAGE_SIZE: usize = 4096;
#[cfg(feature = "page-16k")]
pub const PAGE_SIZE: usize = 16384;
/// More than a Domain's share of the ring table and of the object table, so
/// exhaustion tests hit those limits rather than the allocator's.
pub const SHIM_PAGES: usize = 288;

#[cfg_attr(not(feature = "page-16k"), repr(C, align(4096)))]
#[cfg_attr(feature = "page-16k", repr(C, align(16384)))]
#[derive(Clone, Copy)]
struct Page([u8; PAGE_SIZE]);

struct Pool(UnsafeCell<[Page; SHIM_PAGES]>);
// Access is serialised by `STATE` below; the tests are single-threaded per
// module anyway (see each suite's SERIAL mutex).
unsafe impl Sync for Pool {}

static POOL: Pool = Pool(UnsafeCell::new([Page([0u8; PAGE_SIZE]); SHIM_PAGES]));

struct State {
    used: [bool; SHIM_PAGES],
    /// How many times each page has been handed to `free_page`. Anything
    /// other than 0 or 1 at the end of a test is a double free.
    frees: [u32; SHIM_PAGES],
}

static STATE: Mutex<State> = Mutex::new(State {
    used: [false; SHIM_PAGES],
    frees: [0; SHIM_PAGES],
});

fn base() -> usize {
    POOL.0.get() as usize
}

fn index_of(a: usize) -> Option<usize> {
    let b = base();
    if a < b {
        return None;
    }
    let off = a - b;
    if off % PAGE_SIZE != 0 {
        return None;
    }
    let i = off / PAGE_SIZE;
    if i < SHIM_PAGES {
        Some(i)
    } else {
        None
    }
}

fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// The zone names `io_ring.rs` allocates by; the shim has one pool.
pub mod zone {
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Zone { PageTable, Ring }
}

pub mod frame {
    pub const F_FILE: u32 = 1 << 5;
}

pub mod pmm {
    use super::*;
    pub use crate::addr::PhysAddr;
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

    static FILED: [AtomicBool; SHIM_PAGES] = [const { AtomicBool::new(false) }; SHIM_PAGES];

    pub(crate) fn shim_unmark_all() {
        FILED.iter().for_each(|f| f.store(false, Relaxed));
    }

    /// The page-cache mark, on a frame in use, as the real one.
    pub fn set_frame_modifier(phys: usize, bit: u32, on: bool) -> bool {
        let Some(i) = index_of(phys) else { return false };
        if bit != crate::frame::F_FILE || !state().used[i] {
            return false;
        }
        FILED[i].store(on, Relaxed);
        true
    }

    /// A zoned page is a page here: the shim pool has no types to keep apart, it only counts ring-zone pages.
    pub fn alloc_page_zone(z: crate::zone::Zone) -> Result<PhysAddr, ()> { alloc_run_zone(z, 1) }

    pub fn alloc_run_zone(z: crate::zone::Zone, n: usize) -> Result<PhysAddr, ()> {
        let a = if n == 1 { alloc_page() } else { alloc_contiguous(n) }?;
        if z == crate::zone::Zone::Ring {
            crate::RING_ZONE_PAGES.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(a)
    }

    /// The real signature is `KResult<PhysAddr>`; `io_ring.rs` only ever calls
    /// `.ok()?` on it, so any `Result` with the same shape works.
    pub fn alloc_page() -> Result<PhysAddr, ()> {
        let mut s = state();
        for i in 0..SHIM_PAGES {
            if !s.used[i] {
                s.used[i] = true;
                // The real `alloc_page` hands back a zeroed page and
                // `io_ring_create`'s comment relies on that.
                unsafe {
                    let p = (base() + i * PAGE_SIZE) as *mut u8;
                    std::ptr::write_bytes(p, 0, PAGE_SIZE);
                }
                return Ok(PhysAddr::new(base() + i * PAGE_SIZE));
            }
        }
        Err(())
    }

    /// `n` consecutive zeroed pages (SHMRING: `memobj.rs`'s kernel
    /// stream regions), first fit, as the real one; freed one page at a time.
    pub fn alloc_contiguous(n: usize) -> Result<PhysAddr, ()> {
        let mut s = state();
        let start = (0..SHIM_PAGES.saturating_sub(n.saturating_sub(1)))
            .find(|&i| n > 0 && (i..i + n).all(|j| !s.used[j]))
            .ok_or(())?;
        for j in start..start + n {
            s.used[j] = true;
            unsafe { std::ptr::write_bytes((base() + j * PAGE_SIZE) as *mut u8, 0, PAGE_SIZE) };
        }
        Ok(PhysAddr::new(base() + start * PAGE_SIZE))
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Books {
        Kernel,
        Domain(u32),
    }

    thread_local! {
        static LAST_BOOKS: core::cell::Cell<Books> = const { core::cell::Cell::new(Books::Kernel) };
    }

    /// Whose books the last [`free_page_of`] of this thread named.
    pub fn shim_last_books() -> Books {
        LAST_BOOKS.get()
    }

    pub fn free_page_of(a: PhysAddr, books: Books) {
        LAST_BOOKS.set(books);
        free_page(a);
    }

    pub fn free_page(a: PhysAddr) {
        let Some(i) = index_of(a.as_usize()) else {
            return;
        };
        // The real allocator refuses the frame, which is then lost.
        assert!(!FILED[i].load(Relaxed), "a page-cache frame is freed with its mark on");
        let mut s = state();
        // SAFETY: the aligned pool frame is returned by its last user under the allocator lock.
        unsafe { std::ptr::write_bytes(a.as_usize() as *mut u8, 0xa5, PAGE_SIZE) };
        s.frees[i] += 1;
        s.used[i] = false;
    }

    pub fn free_run(a: PhysAddr, n: usize) {
        (0..n).for_each(|k| free_page(PhysAddr::new(a.as_usize() + k * PAGE_SIZE)));
    }
    pub fn free_pages() -> usize {
        let s = state();
        SHIM_PAGES - s.used.iter().filter(|u| **u).count()
    }

    /// The real one's contract, for what `memobj` uses of it: frames nobody else reaches, given back when dropped.
    pub struct NewFrames { first: usize, n: usize }

    impl NewFrames {
        pub fn zeroed(n: usize) -> Result<Self, ()> {
            let first = if n == 1 { alloc_page()? } else { alloc_contiguous(n)? };
            Ok(NewFrames { first: first.as_usize(), n })
        }

        pub fn bytes(&mut self) -> &mut [u8] {
            // SAFETY: whole pool pages only `self` reaches.
            unsafe { std::slice::from_raw_parts_mut(self.first as *mut u8, self.n * PAGE_SIZE) }
        }

        pub fn hand_over(self) -> PhysAddr {
            PhysAddr::new(std::mem::ManuallyDrop::new(self).first)
        }
    }

    impl Drop for NewFrames {
        fn drop(&mut self) {
            free_run(PhysAddr::new(self.first), self.n);
        }
    }

    /// The real one refuses a frame the allocator does not describe, and so does this.
    pub fn copy_frame(from: PhysAddr, to: PhysAddr) {
        let (from, to) = (from.as_usize(), to.as_usize());
        assert!(from != to && index_of(from).is_some() && index_of(to).is_some(), "a copy between frames that are not two of the pool's");
        // SAFETY: two whole pool pages (above).
        unsafe { std::ptr::copy_nonoverlapping(from as *const u8, to as *mut u8, PAGE_SIZE) };
    }

    /// The real one's contract: a 4-aligned word of a pool page, else `None` with `f` not run.
    pub fn with_frame_word<R>(phys: usize, f: impl FnOnce(&core::sync::atomic::AtomicU32) -> R) -> Option<R> {
        if phys % 4 != 0 || index_of(phys & !(PAGE_SIZE - 1)).is_none() {
            return None;
        }
        // SAFETY: an aligned word of a pool page the caller keeps; the borrow ends with `f`.
        Some(f(unsafe { &*(phys as *const core::sync::atomic::AtomicU32) }))
    }

    /// The real one's contract: a whole pool page the caller alone writes, else `None` with `f` not run.
    pub fn with_frame_bytes<R>(phys: usize, f: impl FnOnce(&mut [u8]) -> R) -> Option<R> {
        if phys % PAGE_SIZE != 0 || index_of(phys).is_none() {
            return None;
        }
        // SAFETY: a whole pool page the caller keeps and alone writes; the borrow ends with `f`.
        Some(f(unsafe { std::slice::from_raw_parts_mut(phys as *mut u8, PAGE_SIZE) }))
    }

    /// [`with_frame_bytes`] for a reader.
    pub fn with_frame_read<R>(phys: usize, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        with_frame_bytes(phys, |b| f(b))
    }

    /// The real one's: who holds a run of frames.
    pub trait FrameRun {
        fn first_frame(&self, bytes: usize) -> Option<usize>;
    }

    /// The real one's contract: a run of whole pool pages, shared for as long as `held` is borrowed, else `None`.
    pub fn shared_run<H: FrameRun + ?Sized>(held: &H, bytes: usize) -> Option<azos_bytepipe::SharedMap<'_>> {
        let first = held.first_frame(bytes)?;
        let whole = |p: usize| p % PAGE_SIZE == 0 && index_of(p).is_some();
        if !(0..bytes.div_ceil(PAGE_SIZE).max(1)).all(|k| whole(first + k * PAGE_SIZE)) {
            return None;
        }
        // SAFETY: whole pool pages (above) that stay allocated while `held` is borrowed, seen only through the map's atomics.
        unsafe { azos_bytepipe::SharedMap::from_mapping(first, bytes) }
    }
}

/// The slot word of a page (`memobj.rs` keeps one per page): the REAL
/// `crates/core/mm/src/slot.rs`, core-only.
#[path = "../../../../../../crates/core/mm/src/slot.rs"]
pub mod slot;

/// The page cache's backing callback and its page arithmetic: the REAL
/// `crates/core/mm/src/page_backing.rs` (core-only), under the path the real
/// crate exports it by (`azos_mm::pager`), for `memobj.rs`'s Paged objects.
#[path = "../../../../../../crates/core/mm/src/page_backing.rs"]
mod page_backing;

pub mod pager {
    pub use crate::page_backing::*;

    /// `mapping::NO_LEASE`.
    pub const NO_LEASE: u32 = u32::MAX;

    /// No compressed pool here: the pages of an ended object have no entries.
    pub fn forget_object(_container: u64) {}

    pub fn disown_object(_container: u64) {}

    /// No fault waits here for a booking to end.
    pub fn store_ended() {}
}

/// An address space as the object table records it: its root, and whether it
/// is still there (always, here: no space ends under a host test of the table).
pub mod aspace {
    use core::num::NonZeroUsize;

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct SpaceRef(NonZeroUsize);

    impl SpaceRef {
        pub fn root(self) -> usize {
            self.0.get()
        }

        pub fn live(self) -> bool {
            true
        }
    }

    /// A space over `root`; `None` for 0.
    pub fn create(root: usize) -> Option<SpaceRef> {
        NonZeroUsize::new(root).map(SpaceRef)
    }
}

#[path = "../../../../../../crates/core/mm/src/held_frame.rs"]
mod held_frame;

/// The COW share count (`cow_table.rs`), over the pool: `0` is untracked, the
/// first `addref` takes a page to `2`, a `decref` from `1` or `0` answers
/// "free it". The same rules as the real table, one counter per pool page.
pub mod cow {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    pub use crate::held_frame::{page_decref_kept, HeldFrame};

    static REFS: [AtomicU32; SHIM_PAGES] = [const { AtomicU32::new(0) }; SHIM_PAGES];

    pub fn page_addref(phys: usize) -> Result<(), ()> {
        let i = index_of(phys).ok_or(())?;
        let _ = REFS[i].fetch_update(Ordering::AcqRel, Ordering::Relaxed, |c| Some(if c == 0 { 2 } else { c.saturating_add(1) }));
        Ok(())
    }

    pub fn page_addref_shared(phys: usize) -> bool {
        let Some(i) = index_of(phys) else { return false };
        REFS[i].fetch_update(Ordering::AcqRel, Ordering::Relaxed, |c| (c > 1).then_some(c.saturating_add(1))).is_ok()
    }

    #[must_use]
    pub fn page_decref(phys: usize) -> bool {
        let Some(i) = index_of(phys) else { return true };
        let mut last = true;
        let _ = REFS[i].fetch_update(Ordering::AcqRel, Ordering::Relaxed, |c| {
            last = c <= 1;
            Some(if c <= 1 { 0 } else { c - 1 })
        });
        last
    }

    pub fn page_is_sole(phys: usize) -> bool {
        index_of(phys).is_some_and(|i| REFS[i].load(Ordering::Acquire) <= 1)
    }

    pub fn page_forget_if_sole(phys: usize) -> bool {
        let Some(i) = index_of(phys) else { return false };
        REFS[i].fetch_update(Ordering::AcqRel, Ordering::Relaxed, |c| (c <= 1).then_some(0)).is_ok()
    }

    pub fn page_getref(phys: usize) -> u32 {
        index_of(phys).map_or(0, |i| REFS[i].load(Ordering::Acquire))
    }

    pub fn shim_set_refcount(phys: usize, refs: u32) {
        REFS[index_of(phys).unwrap()].store(refs, Ordering::Release);
    }

    pub fn shim_clear() {
        for r in REFS.iter() {
            r.store(0, Ordering::Release);
        }
    }
}

pub fn shim_reset() {
    cow::shim_clear();
    let mut s = state();
    s.used = [false; SHIM_PAGES];
    pmm::shim_unmark_all();
    s.frees = [0; SHIM_PAGES];
}

/// How many times the page at `addr` has been freed. 0 = still held,
/// 1 = released cleanly, >1 = double free.
pub fn shim_free_count(addr: usize) -> u32 {
    match index_of(addr) {
        Some(i) => state().frees[i],
        None => u32::MAX,
    }
}

/// Pages currently checked out of the pool.
static RING_ZONE_PAGES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Pages handed out by a `Zone::Ring` allocation since the start.
pub fn shim_ring_zone_pages() -> usize {
    RING_ZONE_PAGES.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn shim_pages_in_use() -> usize {
    state().used.iter().filter(|u| **u).count()
}
