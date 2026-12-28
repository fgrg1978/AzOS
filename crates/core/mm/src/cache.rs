// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `Cache<T>` reissues an object only as `T`. A block's base is the next power of two of its size. `ptr & !(BLOCK - 1)` finds the header, whose tag is the owning cache. Blocks count against `KERNEL_HEAP_SIZE`.
//! A retained cache never returns a block. Any other cache returns one once every object in it is free. `preload(n)` fills to `n` and seals, so the cache never grows. The lock is a leaf, interrupts masked, and is never held across the page allocator.

use core::marker::PhantomData;
use core::mem::{align_of, size_of};
use core::ptr::{null_mut, write_bytes, NonNull};
use core::sync::atomic::{AtomicUsize, Ordering};
use azos_arch::PAGE_SIZE;
use azos_arch_api::tlb_gen::{SpaceTable, SPACE_SLOTS};
use azos_sync::SpinLock;
use crate::addr::{phys_to_virt, virt_to_phys, PhysAddr};
use crate::boot_cache::BootCaches;
use crate::{kheap_pages as heap, pmm};

/// Kconfig `MM_PRELOAD_CACHES`, or a `ktest` kernel. Canary `kmem-preload-canary`: never.
pub const PRELOAD: bool =
    (azos_limits::MM_PRELOAD_CACHES || cfg!(feature = "ktest")) && !cfg!(feature = "kmem-preload-canary");

#[repr(C)]
struct Block {
    tag: usize,
    used: usize,
}

#[repr(C)]
struct Obj {
    next: *mut Obj,
}

struct State {
    free: *mut Obj,
    sealed: bool,
}

// SAFETY: the free list is reached only under the cache's lock.
unsafe impl Send for State {}

pub struct Cache<T> {
    st: SpinLock<State>,
    blocks: AtomicUsize,
    retain: bool,
    _t: PhantomData<fn() -> T>,
}

impl<T> Cache<T> {
    const A: usize = if align_of::<T>() > align_of::<Obj>() { align_of::<T>() } else { align_of::<Obj>() };
    const STRIDE: usize = {
        assert!(size_of::<T>() >= size_of::<Obj>());
        assert!(Self::A <= PAGE_SIZE);
        size_of::<T>().next_multiple_of(Self::A)
    };
    const HDR: usize = size_of::<Block>().next_multiple_of(Self::A);
    const PAGES: usize = (Self::HDR + Self::STRIDE).div_ceil(PAGE_SIZE);
    const BLOCK: usize = (Self::PAGES * PAGE_SIZE).next_power_of_two();
    const PER: usize = (Self::PAGES * PAGE_SIZE - Self::HDR) / Self::STRIDE;

    pub const fn new() -> Self {
        Self { st: SpinLock::new(State { free: null_mut(), sealed: false }), blocks: AtomicUsize::new(0), retain: false, _t: PhantomData }
    }

    /// A stale `T` can only ever meet another `T`.
    pub const fn retained() -> Self {
        Self { st: SpinLock::new(State { free: null_mut(), sealed: false }), blocks: AtomicUsize::new(0), retain: true, _t: PhantomData }
    }

    #[inline]
    fn tag(&self) -> usize { self as *const Self as usize }

    #[inline]
    fn block_of(p: usize) -> *mut Block { (p & !(Self::BLOCK - 1)) as *mut Block }

    fn grow(&self) -> bool {
        if !heap::take(Self::PAGES) { return false; }
        let base = match pmm::alloc_contiguous_aligned(Self::PAGES, Self::BLOCK) {
            Ok(a) => phys_to_virt(a.as_usize()) as *mut u8,
            Err(_) => { heap::give(Self::PAGES); return false; }
        };
        // SAFETY: the run is ours, zeroed, and BLOCK-aligned; the objects lie
        // inside its first PAGES pages.
        unsafe {
            (*(base as *mut Block)).tag = self.tag();
            let mut st = self.st.lock_irqsave();
            for i in (0..Self::PER).rev() {
                let o = base.add(Self::HDR + i * Self::STRIDE) as *mut Obj;
                (*o).next = st.free;
                st.free = o;
            }
        }
        self.blocks.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Null when sealed and empty, or the ceiling or the page allocator refuses. Bytes are unspecified.
    pub fn alloc(&self) -> *mut T {
        loop {
            {
                let mut st = self.st.lock_irqsave();
                let o = st.free;
                if !o.is_null() {
                    // SAFETY: a free object's first word is the link, and its
                    // block header is at the block's base.
                    unsafe {
                        st.free = (*o).next;
                        (*Self::block_of(o as usize)).used += 1;
                    }
                    return o.cast();
                }
                if st.sealed { return null_mut(); }
            }
            if !self.grow() { return null_mut(); }
        }
    }

    pub fn alloc_zeroed(&self) -> *mut T {
        let p = self.alloc();
        // SAFETY: `p` is a whole object of this cache.
        if !p.is_null() { unsafe { write_bytes(p, 0, 1) }; }
        p
    }

    /// False, nothing changed, when the tag is another cache's or the object is not in use. Canary `kmem-cache-cross-type-canary`: the tag is not compared, so another type is filed here and reissued.
    ///
    /// # Safety
    /// `p` came from some cache's `alloc` and nothing uses it any more.
    pub unsafe fn try_free(&self, p: *mut T) -> bool {
        let b = Self::block_of(p as usize);
        // SAFETY: per the contract `p` lies in a cache block, whose base holds the header.
        unsafe {
            if (*b).tag != self.tag() && !cfg!(feature = "kmem-cache-cross-type-canary") { return false; }
            let mut release = false;
            {
                let mut st = self.st.lock_irqsave();
                if (*b).used == 0 { return false; }
                (*b).used -= 1;
                let o = p as *mut Obj;
                (*o).next = st.free;
                st.free = o;
                if (*b).used == 0 && !self.retain && !st.sealed {
                    let mut link: *mut *mut Obj = &mut st.free;
                    while !(*link).is_null() {
                        let q = *link;
                        if Self::block_of(q as usize) == b { *link = (*q).next; } else { link = &mut (*q).next; }
                    }
                    release = true;
                }
            }
            if release {
                self.blocks.fetch_sub(1, Ordering::Relaxed);
                heap::release_run(PhysAddr::new(virt_to_phys(b as usize)), Self::PAGES);
            }
        }
        true
    }

    /// A foreign pointer is a kernel bug.
    ///
    /// # Safety
    /// As [`Self::try_free`].
    pub unsafe fn free(&self, p: *mut T) {
        // SAFETY: forwarded.
        if !unsafe { self.try_free(p) } { panic!("kmem cache: object freed to a cache it is not from"); }
    }

    /// False when the pages were not there. Sealed afterwards: no more pages.
    pub fn preload(&self, n: usize) -> bool {
        while self.blocks.load(Ordering::Relaxed) * Self::PER < n {
            if !self.grow() { return false; }
        }
        self.st.lock_irqsave().sealed = true;
        true
    }

    /// # Safety
    /// `addr` is an object of some cache.
    pub unsafe fn owns(&self, addr: usize) -> bool {
        // SAFETY: per the contract the block base holds a header.
        unsafe { (*Self::block_of(addr)).tag == self.tag() }
    }

    pub fn is_sealed(&self) -> bool { self.st.lock_irqsave().sealed }

    pub fn held_pages(&self) -> usize { self.blocks.load(Ordering::Relaxed) * Self::PAGES }
}

pub(crate) fn alloc_anon(root: usize, first: usize) -> Option<core::num::NonZeroUsize> {
    let mut p = NonNull::new(crate::anon_obj::OBJS.alloc_zeroed())?;
    // SAFETY: this entry is private until initialized; every field admits zero.
    unsafe { p.as_mut() }.initialize(root, first);
    core::num::NonZeroUsize::new(p.as_ptr() as usize)
}

impl<'s> crate::aspace::Live<'s> {
    pub(crate) fn get(self) -> &'s crate::anon_obj::AnonObj {
        let h = self.address().get();
        // SAFETY: the record or counted owner keeps the initialized entry for the borrow.
        unsafe {
            debug_assert!(crate::anon_obj::OBJS.owns(h));
            &*(h as *const crate::anon_obj::AnonObj)
        }
    }
}

impl crate::anon_obj::LastRef {
    pub(crate) fn free(self) {
        // SAFETY: the final reference released the entry and its slot pages.
        unsafe { crate::anon_obj::OBJS.free(self.address().get() as *mut crate::anon_obj::AnonObj) }
    }
}

/// A permanent page-aligned boot reservation, charged to the kernel heap ceiling.
pub fn reserve_boot_bytes(bytes: usize) -> Option<&'static mut [u8]> {
    let pages = bytes.div_ceil(PAGE_SIZE);
    if pages == 0 || !heap::take(pages) { return None; }
    let Ok(a) = pmm::alloc_contiguous(pages) else {
        heap::give(pages);
        return None;
    };
    let p = NonNull::new(phys_to_virt(a.as_usize()) as *mut u8)?;
    // SAFETY: `pages` zeroed frames this call claimed and nothing frees, seen through the direct map.
    Some(unsafe { NonNull::slice_from_raw_parts(p, bytes).as_mut() })
}

type Spaces = SpaceTable<SPACE_SLOTS>;
static SPACE_CACHE: Cache<Spaces> = Cache::new();

/// After `kheap::init`, before the first user switch.
pub fn init_spaces() {
    let p = SPACE_CACHE.alloc();
    assert!(!p.is_null(), "tlb space table: no memory");
    // SAFETY: `p` is a whole object, owned for the life of the kernel;
    // `reset` stores every field.
    unsafe {
        (*p).reset(1);
        azos_arch_api::tlb_gen::SPACES.install(&*p);
    }
    if PRELOAD { SPACE_CACHE.preload(1); }
}

pub fn spaces_sealed() -> bool { SPACE_CACHE.is_sealed() }

pub enum Failed {
    Provision(&'static str),
    Preload,
}

/// After `kheap::init`, before the first user switch.
pub fn run_boot_caches<C: BootCaches>() -> Result<(), Failed> {
    init_spaces();
    C::provision().map_err(Failed::Provision)?;
    if PRELOAD && !C::preload() {
        return Err(Failed::Preload);
    }
    Ok(())
}

#[cfg(feature = "ktest")]
pub fn boot_caches_sealed<C: BootCaches>() -> bool { spaces_sealed() && C::sealed() }
