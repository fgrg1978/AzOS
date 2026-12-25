// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// `KERNEL_HEAP_SIZE` is a ceiling, not a reservation. A refusal reclaims the cache and retries once. The second is null. OOM is a refusal, never a panic.
/// Interrupt handlers may allocate: slab and page locks are taken with interrupts masked.

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::null_mut;
use azos_arch::ARCH;
use azos_arch_api::{ArchPlatform, Cpu};
use azos_arch::PAGE_SIZE;
use crate::addr::{phys_to_virt, virt_to_phys, PhysAddr};
use crate::buddy::order_for;
use crate::kheap_guard as guard;
use crate::kheap_tags::{self as tags, TagOps, Tags};
use crate::kheap_pages::{ceiling, held as held_pages, release_block, release_run, set_ceiling, take, give};
use crate::pmm::{self, Pfn};
use crate::slab::{Backing, Params, Slab, NO_CLASS};

/// `sstatus.SIE` on riscv64, `DAIF.I` clear on aarch64, `RFLAGS.IF` on x86_64.
#[inline(always)]
fn token_on(t: u64) -> bool {
    ARCH.irq_token_enabled(t) || cfg!(feature = "kheap-token-canary")
}

/// Asked inside the masked window. A no must not restore interrupts around the heap.
pub fn irq_was_on(t: usize) -> bool { token_on(t as u64) }

/// The asm has no `nomem`, so magazine accesses stay inside this window.
#[inline(always)]
pub fn irq_off() -> usize {
    if cfg!(feature = "lat-trace") {
        use azos_arch_api::Interrupts;
        ARCH.disable_all().0 as usize
    } else {
        ARCH.irq_mask()
    }
}

/// On riscv64 that sets `SIE` back when the token had it. On aarch64 the token is the whole of `DAIF`.
#[inline(always)]
pub fn irq_restore(t: usize) {
    if cfg!(feature = "lat-trace") {
        use azos_arch_api::Interrupts;
        ARCH.restore(azos_arch_api::InterruptState(t as u64));
    } else {
        ARCH.irq_unmask(t)
    }
}

struct KParams;
impl Params for KParams {
    const CLASSES: &'static [usize] = azos_limits::KHEAP_SLAB_CLASS_LIST;
    const MAG_DEPTH: usize = azos_limits::KHEAP_SLAB_MAG_DEPTH;
    const CPU_CACHE_BYTES: usize = azos_limits::KHEAP_SLAB_CPU_CACHE_KB * 1024;
    const DEPOT_MAGS: usize = azos_limits::KHEAP_SLAB_DEPOT_MAGS;
    const SLAB_BYTES: usize = azos_limits::KHEAP_SLAB_BYTES;
    const MIN_OBJS: usize = azos_limits::KHEAP_SLAB_MIN_OBJS;
    const KEEP_EMPTY: usize = azos_limits::KHEAP_SLAB_KEEP_EMPTY;
    const DEBUG: bool = azos_limits::KHEAP_SLAB_DEBUG;
    const RANDOM: bool = azos_limits::ALLOC_RANDOM;
}

const _: () = assert!(KParams::HARDENED, "the kernel heap is always hardened");

struct KBacking;
unsafe impl Backing for KBacking {
    #[inline]
    fn alloc(&self, size: usize, align: usize) -> *mut u8 {
        // A slab is a power of two aligned to its size: the buddy block that
        // holds it is both (a whole page when the slab is smaller).
        debug_assert!(size.is_power_of_two() && align <= size.max(PAGE_SIZE));
        let order = order_for(size.div_ceil(PAGE_SIZE));
        if !take(1 << order) { return null_mut(); }
        match pmm::alloc(order, pmm::ANY_COLOUR, pmm::ANY_NODE) {
            Some(pfn) => phys_to_virt(pfn.phys()) as *mut u8,
            None => { give(1 << order); null_mut() }
        }
    }
    #[inline]
    fn free(&self, p: *mut u8, size: usize, _align: usize) {
        let order = order_for(size.div_ceil(PAGE_SIZE));
        release_block(Pfn::from_phys(virt_to_phys(p as usize)), order);
    }
    #[inline(always)]
    fn irq_off(&self) -> usize { irq_off() }
    #[inline(always)]
    fn irq_restore(&self, t: usize) { irq_restore(t) }
    #[inline(always)]
    fn was_on(&self, t: usize) -> bool { irq_was_on(t) }
    #[inline(always)]
    // percpu-hint: the slab calls it inside its irq_off window
    fn cpu(&self) -> usize { ARCH.hart_id() }

    fn entropy(&self) -> u64 {
        let mut words = [[0u8; 8]; 2];
        let seeded = azos_crypto::rng::fill_any(words.as_flattened_mut());
        let slab = u64::from_ne_bytes(words[0]);
        if seeded && azos_limits::ALLOC_RANDOM {
            crate::buddy::stir(u64::from_ne_bytes(words[1]));
        }
        azos_crypto::ct::secure_zero(words.as_flattened_mut());
        slab
    }
}

type KSlab = Slab<KParams, KBacking>;
static SLAB: KSlab = Slab::new(KBacking);

// The cache's per-CPU table covers every hart the kernel runs; a hart id
// beyond it would still be served, through the locked path.
const _: () = assert!(crate::slab::MAX_CPUS >= azos_sync::isr_depth::MAX_HARTS);

#[inline(always)]
unsafe fn inner_alloc(layout: Layout) -> *mut u8 {
    if layout.size() > KSlab::G.max { return alloc_large(layout); }
    if !KParams::DEBUG {
        let c = KSlab::class_fast(layout.size(), layout.align());
        if c != NO_CLASS {
            let p = unsafe { SLAB.alloc_fast(c) };
            if !p.is_null() { return p; }
        }
    }
    alloc_small(layout)
}

/// Above `PMM_MAX_ORDER` it is refused. The tail past the request's last page is given straight back.
#[inline(never)]
fn alloc_large(layout: Layout) -> *mut u8 {
    let p = run_alloc(layout);
    if !p.is_null() { return p; }
    refused_large(layout)
}

#[inline(never)]
fn refused_large(layout: Layout) -> *mut u8 {
    if SLAB.reclaim() == 0 { return null_mut(); }
    run_alloc(layout)
}

fn run_pages(layout: Layout) -> usize { layout.size().div_ceil(PAGE_SIZE) }

fn run_alloc(layout: Layout) -> *mut u8 {
    let n = run_pages(layout);
    if !take(n) { return null_mut(); }
    // SAFETY: a heap block's bytes are unspecified until its owner writes them.
    match unsafe { pmm::alloc_contiguous_aligned_uninit(n, layout.align().max(PAGE_SIZE)) } {
        Ok(a) => phys_to_virt(a.as_usize()) as *mut u8,
        Err(_) => { give(n); null_mut() }
    }
}

fn run_free(ptr: *mut u8, layout: Layout) {
    let n = run_pages(layout);
    release_run(PhysAddr::new(virt_to_phys(ptr as usize)), n);
}

/// A small request the inline path did not serve (its magazine was empty,
/// its alignment needs the checked lookup, or `KHEAP_SLAB_DEBUG`).
#[inline(never)]
fn alloc_small(layout: Layout) -> *mut u8 {
    let c = KSlab::class_of(layout.size(), layout.align());
    if c == NO_CLASS { return alloc_large(layout); }
    let p = unsafe { SLAB.alloc(c, layout.size()) };
    if !p.is_null() { return p; }
    // A refusal: the cache gives back what it holds, then one retry.
    if SLAB.reclaim() == 0 { return null_mut(); }
    unsafe { SLAB.alloc(c, layout.size()) }
}

#[inline(always)]
unsafe fn inner_dealloc(ptr: *mut u8, layout: Layout) {
    if layout.size() > KSlab::G.max { return run_free(ptr, layout); }
    if !KParams::DEBUG {
        let c = KSlab::class_fast(layout.size(), layout.align());
        if c != NO_CLASS && unsafe { SLAB.free_fast(c, ptr) } { return; }
    }
    dealloc_small(ptr, layout)
}

/// A small free the inline path did not take.
#[inline(never)]
fn dealloc_small(ptr: *mut u8, layout: Layout) {
    let c = KSlab::class_of(layout.size(), layout.align());
    if c != NO_CLASS {
        unsafe { SLAB.free(c, ptr, layout.size()) };
    } else {
        run_free(ptr, layout);
    }
}

struct KernelHeap;

/// The tag instructions of this CPU, through the architecture.
struct ArchTags;

impl TagOps for ArchTags {
    fn on(&self) -> bool { ARCH.mem_tags_on() }
    fn load(&self, p: *const u8) -> u8 { ARCH.mem_tag_load(p) }
    fn set(&self, p: *mut u8, len: usize, avoid: u16) -> *mut u8 { ARCH.mem_tag_set(p, len, avoid) }
    fn async_fault(&self) -> bool { ARCH.mem_tag_async_fault() }
}

static TAGS: Tags<ArchTags> = Tags::new(ArchTags);

/// Kconfig `KHEAP_MTE_ASYNC`: called from each CPU's timer tick, so an asynchronous tag-check fault is found without waiting for a free.
pub fn tags_poll() {
    if tags::BUILT { TAGS.poll(); }
}

unsafe impl GlobalAlloc for KernelHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Kconfig CHAOS, point `heap-alloc` (test scope only): null, as an
        // exhausted heap answers. Off: a constant `false`.
        if azos_chaos::fire(azos_chaos::Point::HeapAlloc) {
            return null_mut();
        }
        #[cfg(feature = "kheap-census")]
        let t0 = crate::kheap_census::now();
        let served = tags::served(layout);
        let p = if guard::ENABLED { guard::alloc(served, RAW) } else { unsafe { inner_alloc(served) } };
        let p = if tags::BUILT { TAGS.on_alloc(p, served.size()) } else { p };
        #[cfg(feature = "kheap-census")]
        {
            let t = crate::kheap_census::now().wrapping_sub(t0);
            crate::kheap_census::on_alloc(layout.size(), layout.align(), t, !p.is_null());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        #[cfg(feature = "kheap-census")]
        let t0 = crate::kheap_census::now();
        let served = tags::served(layout);
        let ptr = if tags::BUILT { TAGS.on_free(ptr, served.size()) } else { ptr };
        if guard::ENABLED { unsafe { guard::dealloc(ptr, served, RAW) } } else { unsafe { inner_dealloc(ptr, served) } };
        #[cfg(feature = "kheap-census")]
        crate::kheap_census::on_free(layout.size(), crate::kheap_census::now().wrapping_sub(t0));
    }
}

/// The allocator under the heap guard (Kconfig `KHEAP_GUARD_*`). Only this module builds one, from the global allocator's own pair.
#[derive(Clone, Copy)]
pub struct Raw {
    alloc: unsafe fn(Layout) -> *mut u8,
    free: unsafe fn(*mut u8, Layout),
}

const RAW: Raw = Raw { alloc: inner_alloc, free: inner_dealloc };

impl Raw {
    /// `total` bytes aligned to `align`, or `None` when the heap refuses or the pair is no layout.
    pub(crate) fn alloc(&self, total: usize, align: usize) -> Option<Block> {
        let layout = Layout::from_size_align(total, align).ok()?;
        // SAFETY: the global allocator, and a valid layout.
        let p = unsafe { (self.alloc)(layout) };
        // SAFETY: a non-null answer is a live block of `total` bytes that nothing else reaches.
        (!p.is_null()).then(|| unsafe { Block::new(p, total, align) })
    }

    /// Give a block back. The guard's own bookkeeping ends here.
    pub(crate) fn free(&self, b: Block) {
        // SAFETY: `b` is one block the global allocator gave out with this size and alignment, and it is consumed here.
        unsafe { (self.free)(b.base, Layout::from_size_align_unchecked(b.total, b.align)) }
    }
}

/// One live block of the global allocator that the heap guard alone touches until it hands the block back. Every access is checked against its size, so the guard's fills and reads of zones need no unsafe of their own.
pub(crate) struct Block {
    base: *mut u8,
    total: usize,
    align: usize,
}

impl Block {
    /// # Safety
    /// `[base, base + total)` is a live block of the global allocator, allocated with alignment `align`, that nothing else reads or writes while this value exists and that is freed once.
    #[inline(always)]
    pub(crate) unsafe fn new(base: *mut u8, total: usize, align: usize) -> Self {
        Self { base, total, align }
    }

    #[inline(always)]
    fn within(&self, off: usize, n: usize) {
        assert!(off <= self.total && n <= self.total - off, "heap guard access outside its block");
    }

    /// The address `off` bytes into the block, not checked.
    #[inline(always)]
    pub(crate) fn ptr(&self, off: usize) -> *mut u8 {
        self.base.wrapping_add(off)
    }

    #[inline(always)]
    pub(crate) fn addr(&self, off: usize) -> usize {
        self.base as usize + off
    }

    #[inline(always)]
    pub(crate) fn fill(&self, off: usize, byte: u8, n: usize) {
        self.within(off, n);
        // SAFETY: inside the block, which this value owns the access to.
        unsafe { core::ptr::write_bytes(self.base.add(off), byte, n) }
    }

    /// The first offset in `[off, off + n)` whose byte is not `byte`.
    #[inline(always)]
    pub(crate) fn first_other(&self, off: usize, byte: u8, n: usize) -> Option<usize> {
        self.within(off, n);
        // SAFETY: inside the block, as above.
        (0..n).find(|&i| unsafe { *self.base.add(off + i) } != byte).map(|i| off + i)
    }

    #[inline(always)]
    pub(crate) fn byte(&self, off: usize) -> u8 {
        self.within(off, 1);
        // SAFETY: inside the block, as above.
        unsafe { *self.base.add(off) }
    }

    fn aligned<T>(&self, off: usize) {
        self.within(off, core::mem::size_of::<T>());
        assert!(self.addr(off) % core::mem::align_of::<T>() == 0, "heap guard record is not aligned");
    }

    pub(crate) fn read<T: Copy>(&self, off: usize) -> T {
        self.aligned::<T>(off);
        // SAFETY: inside the block and aligned, as checked; `T` is `Copy` data the guard wrote there.
        unsafe { self.base.add(off).cast::<T>().read() }
    }

    pub(crate) fn write<T>(&self, off: usize, v: T) {
        self.aligned::<T>(off);
        // SAFETY: inside the block and aligned, as checked.
        unsafe { self.base.add(off).cast::<T>().write(v) }
    }
}

#[global_allocator]
static HEAP: KernelHeap = KernelHeap;

/// Set the heap's ceiling to `ceiling` bytes. Pages are taken from the page
/// allocator on demand from here on, so this must run after `pmm::init` and
/// before the first heap allocation.
pub fn init(ceiling: usize) {
    set_ceiling(ceiling / PAGE_SIZE);
}

/// Bytes the heap holds from the page allocator now.
pub fn held() -> usize { held_pages() * PAGE_SIZE }

/// Bytes in use: pages held, less free cache objects and the guard's
/// quarantine. Headers, magazines, and a large request's unused tail count.
pub fn used() -> usize {
    let h = held().saturating_sub(SLAB.cached_bytes());
    if guard::ENABLED { h.saturating_sub(guard::bytes_held()) } else { h }
}

/// Release the heap guard's quarantine now, checking every block in it: how
/// many it held (0 with the guard off).
pub fn guard_drain() -> usize {
    if guard::ENABLED { guard::drain(RAW) } else { 0 }
}

/// The heap's ceiling in bytes (Kconfig `KERNEL_HEAP_SIZE`).
pub fn size() -> usize {
    ceiling() * PAGE_SIZE
}

/// Bytes the heap may still take: the ceiling less what is in use.
pub fn free() -> usize {
    size().saturating_sub(used())
}

/// Bytes the size-class cache holds free.
pub fn slab_cached() -> usize { SLAB.cached_bytes() }

/// Boot self-test (`KHEAP_SLAB_DEBUG`, boot hart; the others are up and idle, and what their magazines hold is theirs).
/// Each class is filled through its magazines, depot, and a new slab, tagged
/// at both ends. Half are freed, `reclaim` runs, and they are allocated
/// again; a live tag that changed was handed out twice. Returns objects
/// checked and bytes the last reclaim gave back.
pub fn slab_selftest() -> Result<(usize, usize), &'static str> {
    const N: usize = 192;
    let g = &KSlab::G;
    let mut ptrs = [null_mut::<u8>(); N];
    let mut checked = 0;
    let tag = |c: usize, i: usize| ((c as u64) << 32) | i as u64 | 0xa5a5_0000_0000_0000;
    let mut c = 0;
    while c < g.n {
        let size = g.size[c];
        let lay = Layout::from_size_align(size, 8).map_err(|_| "layout")?;
        let n = N.min(3 * g.depth[c] + g.objs[c] + 1);
        let put = |p: *mut u8, i: usize| unsafe {
            *(p as *mut u64) = tag(c, i);
            *(p.add(size - 8) as *mut u64) = !tag(c, i);
        };
        for (i, p) in ptrs.iter_mut().enumerate().take(n) {
            *p = unsafe { inner_alloc(lay) };
            if p.is_null() { return Err("an allocation was refused"); }
            if (*p as usize) % g.align[c] != 0 { return Err("an object is not aligned to its class"); }
            put(*p, i);
        }
        for (i, p) in ptrs.iter_mut().enumerate().take(n) {
            if i % 2 == 1 { unsafe { inner_dealloc(*p, lay) }; *p = null_mut(); }
        }
        SLAB.reclaim();
        for (i, p) in ptrs.iter_mut().enumerate().take(n) {
            if p.is_null() {
                *p = unsafe { inner_alloc(lay) };
                if p.is_null() { return Err("an allocation was refused"); }
                put(*p, i);
            }
        }
        for (i, p) in ptrs.iter().enumerate().take(n) {
            let ok = unsafe { *(*p as *const u64) == tag(c, i) && *(p.add(size - 8) as *const u64) == !tag(c, i) };
            if !ok { return Err("an object was handed out twice or overlaps another"); }
            checked += 1;
        }
        for p in ptrs.iter().take(n) { unsafe { inner_dealloc(*p, lay) }; }
        c += 1;
    }
    // With interrupts masked (kernel_main runs so) `reclaim` keeps the
    // empty slabs rather than walk the heap; the magazines and depot must be
    // empty all the same.
    let back = SLAB.reclaim();
    let mut c = 0;
    while c < g.n {
        let st = SLAB.stats(c);
        if SLAB.own_objs(c) != 0 || st.depot_objs != 0 { return Err("reclaim left objects in a magazine"); }
        c += 1;
    }
    Ok((checked, back))
}

/// `kheap-census` micro-benchmark: the allocator's own alloc, no census.
#[cfg(feature = "kheap-census")]
pub fn bench_raw_alloc(layout: Layout) -> *mut u8 {
    unsafe { inner_alloc(layout) }
}

/// `kheap-census` micro-benchmark: the allocator's own free, no census.
#[cfg(feature = "kheap-census")]
pub fn bench_raw_free(ptr: *mut u8, layout: Layout) {
    unsafe { inner_dealloc(ptr, layout) }
}
