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

impl<T: 'static> Cache<T> {
    /// A zeroed object only its holder reaches; `None` when [`Self::alloc`] has none.
    pub fn boxed_zeroed(&'static self) -> Option<Boxed<T>> {
        NonNull::new(self.alloc_zeroed()).map(|p| Boxed { p, from: self })
    }

    /// The object a record names by its [`Boxed::hand_over`] name, for as long as `held` is borrowed.
    ///
    /// # Safety
    /// `h` is the name in a record that `held` keeps.
    #[inline(always)]
    pub unsafe fn named<'a>(&self, _held: &'a impl Keeps<T>, h: usize) -> &'a T {
        debug_assert!(self.tagged(h), "kmem cache: {h:#x} is no object of this cache");
        // SAFETY: per the contract a live object of this cache, kept alive while `held` is borrowed (`Keeps`).
        unsafe { &*(h as *const T) }
    }

    /// The object of a name no record holds any more, back in one holder's hands.
    ///
    /// # Safety
    /// `h` is the [`Boxed::hand_over`] name of an object of this cache. No record names it, nobody has a reference to it, and this
    /// is asked once per hand-over.
    pub unsafe fn adopt(&'static self, h: usize) -> Option<Boxed<T>> {
        let p = NonNull::new(h as *mut T)?;
        debug_assert!(self.tagged(h), "kmem cache: {h:#x} is no object of this cache");
        Some(Boxed { p, from: self })
    }

    fn tagged(&self, h: usize) -> bool {
        // SAFETY: a name lies in a block of some cache.
        h != 0 && unsafe { self.owns(h) }
    }
}

/// What keeps the objects of `T` that records name alive for as long as it is borrowed: a space's records under the space's
/// lock, or a group's `mm_lock` ([`crate::aspace::MmHeld`]).
///
/// # Safety
/// While a value of the type is borrowed, no object named by a record it stands for is freed.
pub unsafe trait Keeps<T> {}

/// An object of a cache that only its holder reaches: it maps it ([`Self::hand_over`]) or frees it ([`Self::free`]).
#[must_use = "an object dropped here is never freed"]
pub struct Boxed<T: 'static> {
    p: NonNull<T>,
    from: &'static Cache<T>,
}

impl<T: 'static> Boxed<T> {
    /// The name a record holds the object by.
    pub fn id(&self) -> usize {
        self.p.as_ptr() as usize
    }

    /// A record names the object now; [`Cache::named`] reaches it and [`Cache::adopt`] takes it back.
    pub fn hand_over(self) -> usize {
        self.id()
    }

    pub fn free(self) {
        // SAFETY: an object of `from` that nobody else has (the type).
        unsafe { self.from.free(self.p.as_ptr()) }
    }
}

impl<T: 'static> core::ops::Deref for Boxed<T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: a live object of the cache until `free` takes `self`.
        unsafe { self.p.as_ref() }
    }
}

impl<T: 'static> core::ops::DerefMut for Boxed<T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as `deref`, and the holder's alone.
        unsafe { self.p.as_mut() }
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
