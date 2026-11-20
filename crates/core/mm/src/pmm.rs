// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Buddy allocator over per-frame descriptors, with per-hart caches of single frames.
//!
//! [`alloc`] and [`free`] move `2^order` frames, contents unspecified. `colour_mask` and `node` are ignored. The page API is physical addresses over that.
//!
//! After [`enable_cpu_caches`], a single-frame alloc or free touches only this hart's cache and takes the lock only to refill or to flush. [`free_pages`] counts cached frames as free, so an exhausted allocator can still refuse with frames sitting in other harts' caches.

use azos_arch::ArchPlatform as _;
use core::sync::atomic::{fence, AtomicBool, AtomicPtr, AtomicUsize, Ordering};

use azos_arch::PAGE_SIZE;
use azos_sync::SpinLock;
use crate::addr::PhysAddr;
use crate::buddy::{order_for, Buddy, Pcp, MAX_ORDER};
use crate::zone::{tag_frame, Zone, ZoneList, ZONES};
pub use crate::frame::Pfn;
use crate::frame::{
    table_bytes, FrameDesc, FrameTable, F_ALLOCATED, F_CACHED, F_COMPRESSED, F_FREE, F_PINNED,
    F_RESERVED,
};
use azos_common::error::{KResult, KernelError};

/// `alloc`'s `colour_mask` meaning "any colour".
pub const ANY_COLOUR: u32 = u32::MAX;
/// `alloc`'s `node` meaning "any node".
pub const ANY_NODE: u32 = u32::MAX;

const MAX_CPUS: usize = azos_limits::NR_CPUS;
const BATCH: usize = azos_limits::PMM_PCP_BATCH as usize;
const HIGH: usize = azos_limits::PMM_PCP_HIGH as usize;
const _: () = assert!(HIGH >= 2 * BATCH, "PMM_PCP_HIGH must be at least twice PMM_PCP_BATCH");

// The cache's per-hart table covers every hart the kernel runs.
#[cfg(target_os = "none")]
const _: () = assert!(MAX_CPUS >= azos_sync::isr_depth::MAX_HARTS);

/// The free lists. Everything that links or unlinks a block holds this,
/// with interrupts masked: an interrupt handler may allocate a frame.
static BUDDY: SpinLock<Buddy> = SpinLock::new(Buddy::new());

/// The descriptor table, published for lock-free reads: `frame_index` and the
/// COW share count (`cow_table.rs`) run once per user page on every fork.
/// Written only by `init`.
static DESCS: AtomicPtr<FrameDesc> = AtomicPtr::new(core::ptr::null_mut());
static FIRST_PFN: AtomicUsize = AtomicUsize::new(0);
static FRAME_COUNT: AtomicUsize = AtomicUsize::new(0);

/// The type zones' free lists (`zone.rs`), one lock each. Never held across a
/// call into `BUDDY` or the caches: a zoned allocation reserves its place in
/// the zone, drops the lock, takes the frame, and the failure path takes the
/// lock again to give the place back.
static ZONE_LISTS: [SpinLock<ZoneList>; ZONES] = [const { SpinLock::new(ZoneList::new()) }; ZONES];

/// Whether zoned allocation isolates: Kconfig `PMM_TYPE_ZONES`, or a `ktest`
/// kernel (whose zone test needs them whatever the posture), or the host,
/// which has no `.config` of its own and exists to exercise the mechanism.
#[inline(always)]
pub const fn zones_on() -> bool {
    azos_limits::PMM_TYPE_ZONES || cfg!(feature = "ktest") || cfg!(not(target_os = "none"))
}

/// Per-hart caches of single frames, and whether they are in use.
static PCP: [Pcp; MAX_CPUS] = [const { Pcp::new() }; MAX_CPUS];
static PCP_ON: AtomicBool = AtomicBool::new(false);
/// Frames a refill took off the lists that no cache holds yet.
static XFER_IN: AtomicUsize = AtomicUsize::new(0);
/// Frames a flush cut from a cache that the lists do not hold yet.
static XFER_OUT: AtomicUsize = AtomicUsize::new(0);

#[inline(always)]
fn table() -> FrameTable {
    // SAFETY: the three statics describe the array `init` built, which is
    // reserved RAM that lives for the whole boot; before `init` the table is
    // empty.
    unsafe {
        FrameTable::new(
            DESCS.load(Ordering::Relaxed),
            Pfn(FIRST_PFN.load(Ordering::Relaxed)),
            FRAME_COUNT.load(Ordering::Relaxed),
        )
    }
}

/// The descriptor of the frame at `phys`, or `None` when `phys` is unaligned
/// or outside the managed range.
#[inline(always)]
pub(crate) fn desc_of(phys: usize) -> Option<&'static FrameDesc> {
    // SAFETY: the array outlives every caller (see `table`).
    table().of_phys(phys).map(|d| unsafe { &*(d as *const FrameDesc) })
}

/// The index of the frame at `phys` among the managed frames, or `None` if
/// `phys` is unaligned or outside the managed range.
pub fn frame_index(phys: usize) -> Option<usize> {
    if phys & (PAGE_SIZE - 1) != 0 { return None; }
    table().index(Pfn::from_phys(phys))
}

/// The state bits of the frame at `phys` (`frame::F_*`), or `None` when it is
/// not managed.
pub fn frame_state(phys: usize) -> Option<u32> {
    desc_of(phys).map(|d| d.state())
}

/// Set or clear one of the allocated-frame modifiers (`F_PINNED`,
/// `F_COMPRESSED`) on the frame at `phys`. `false` when the
/// frame is not managed or not allocated, or `bit` is not a modifier. A
/// pinned frame is refused by `free`.
pub fn set_frame_modifier(phys: usize, bit: u32, on: bool) -> bool {
    if bit == 0 || bit & !(F_PINNED | F_COMPRESSED) != 0 { return false; }
    let Some(d) = desc_of(phys) else { return false };
    let mut cur = d.flags.load(Ordering::Relaxed);
    loop {
        if cur & F_ALLOCATED == 0 { return false; }
        let new = if on { cur | bit } else { cur & !bit };
        match d.flags.compare_exchange(cur, new, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(now) => cur = now,
        }
    }
}

/// Place the descriptor array at `kernel_end` and give the buddy lists
/// everything past it. `false` if the range holds no frame or the array does
/// not fit: refusing leaves the all-zero statics (`overflow-checks` would abort
/// the subtraction). A second call starts over.
pub fn init(mem_start: usize, mem_size: usize, kernel_end: usize) -> bool {
    // Forget the previous state first, so a refusal leaves the all-zero one.
    PCP_ON.store(false, Ordering::Relaxed);
    for c in PCP.iter() { c.reset(); }
    for l in ZONE_LISTS.iter() { l.lock_irqsave().reset(); }
    DESCS.store(core::ptr::null_mut(), Ordering::Relaxed);
    FIRST_PFN.store(0, Ordering::Relaxed);
    FRAME_COUNT.store(0, Ordering::Relaxed);
    BUDDY.lock_irqsave().reset();

    if mem_start > kernel_end {
        return false;
    }
    let first = (mem_start + PAGE_SIZE - 1) / PAGE_SIZE;
    let end = mem_start.saturating_add(mem_size) / PAGE_SIZE;
    if end <= first {
        return false;
    }
    let count = end - first;
    let array_pa = (kernel_end + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    let array_end = match array_pa.checked_add(table_bytes(count)) {
        Some(e) if e <= end * PAGE_SIZE => e,
        _ => return false,
    };

    // The array is written before anyone can see it, and outside the lock:
    // it is one store pass over a megabyte or more, which lockdep would
    // time as a hold.
    let descs = crate::addr::phys_to_virt(array_pa) as *mut FrameDesc;
    for i in 0..count {
        let flags = if (first + i) * PAGE_SIZE < array_end { F_RESERVED } else { F_FREE };
        // SAFETY: `i < count` descriptors fit between `array_pa` and
        // `array_end`, which the check above put inside the RAM range.
        unsafe { descs.add(i).write(FrameDesc::new(flags)) };
    }
    DESCS.store(descs, Ordering::Relaxed);
    FIRST_PFN.store(first, Ordering::Relaxed);
    FRAME_COUNT.store(count, Ordering::Relaxed);

    let t = table();
    BUDDY.lock_irqsave().release_range(&t, Pfn::from_phys(array_end), Pfn(end));
    true
}

/// What the boot lets stand of the firmware's RAM claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VettedRam {
    pub base: usize,
    pub size: usize,
    /// The claim was longer than the ceiling and was cut to it.
    pub clamped: bool,
    /// Device windows took pieces out of the claim.
    pub trimmed: bool,
}

/// Why the firmware's RAM claim cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RamRefusal {
    /// Not one frame is left.
    Empty,
    /// The claim, after the ceiling, does not hold the kernel image.
    ImageOutside,
    /// A device window lies over the kernel image.
    ImageOnWindow,
}

/// Cut the firmware's RAM claim to what [`init`] may describe. `ceiling`
/// (bytes, 0 = none) cuts from the top. With `check_windows`, device windows
/// drop the side of the claim away from the kernel image, and a claim that
/// does not hold the image, or a window over it, is refused.
pub fn vet_range(base: usize, size: usize, ceiling: u64, image: (usize, usize),
                 check_windows: bool, windows: &[(u64, u64)]) -> Result<VettedRam, RamRefusal> {
    let page = PAGE_SIZE as u64;
    let mut lo = (base as u64).saturating_add(page - 1) & !(page - 1);
    let mut hi = (base as u64).saturating_add(size as u64) & !(page - 1);
    let clamped = ceiling != 0 && !cfg!(feature = "mem-ceiling-skip-canary") && hi.saturating_sub(lo) > ceiling;
    if clamped { hi = lo.saturating_add(ceiling); }
    let (img_lo, img_hi) = (image.0 as u64, image.1 as u64);
    if check_windows {
        if hi <= lo { return Err(RamRefusal::Empty); }
        if img_lo < lo || img_hi > hi { return Err(RamRefusal::ImageOutside); }
    }
    let mut trimmed = false;
    if check_windows && !cfg!(feature = "mem-window-skip-canary") {
        for &(wb, ws) in windows {
            let we = wb.saturating_add(ws);
            if ws == 0 || wb >= hi || we <= lo { continue; }
            if !cfg!(feature = "mem-image-skip-canary") && wb < img_hi && we > img_lo {
                return Err(RamRefusal::ImageOnWindow);
            }
            trimmed = true;
            if we <= img_lo { lo = (we + page - 1) & !(page - 1); } else { hi = wb & !(page - 1); }
        }
    }
    if check_windows && hi <= lo { return Err(RamRefusal::Empty); }
    Ok(VettedRam { base: lo as usize, size: hi.saturating_sub(lo) as usize, clamped, trimmed })
}

/// Start using the per-hart caches. Call once, on the boot hart, after the
/// kernel heap is reserved (so the boot-time `reserve_range`/`range_is_free`
/// calls saw exact lists) and before any other hart allocates. A no-op on the
/// host, where there is no hart to key a cache by.
pub fn enable_cpu_caches() {
    #[cfg(target_os = "none")]
    PCP_ON.store(true, Ordering::Release);
}

/// The calling hart's cache, with interrupts masked for the closure and the
/// closure free to take the lock: boot-time use only (`flush_local_cache`).
/// `None` when the caches are off or the hart has none.
#[cfg(target_os = "none")]
#[inline(always)]
fn with_cache<R>(f: impl FnOnce(&Pcp, &FrameTable) -> R) -> Option<R> {
    use azos_arch::ARCH;
    use azos_arch_api::Cpu;
    if !PCP_ON.load(Ordering::Relaxed) { return None; }
    let tok = crate::kheap::irq_off();
    let cpu = ARCH.hart_id();
    let r = if cpu < MAX_CPUS { Some(f(&PCP[cpu], &table())) } else { None };
    crate::kheap::irq_restore(tok);
    r
}
#[cfg(not(target_os = "none"))]
#[inline(always)]
fn with_cache<R>(_f: impl FnOnce(&Pcp, &FrameTable) -> R) -> Option<R> { None }

/// One frame from the calling hart's cache, refilled from the lists when it
/// is empty. `None`: the caches are off, or the lists are dry.
#[cfg(target_os = "none")]
#[inline(always)]
fn cache_alloc() -> Option<Pfn> {
    use azos_arch::ARCH;
    use azos_arch_api::Cpu;
    use crate::kheap::{irq_off, irq_restore};
    if !PCP_ON.load(Ordering::Relaxed) { return None; }
    let t = table();
    let tok = irq_off();
    let cpu = ARCH.hart_id();
    if cpu >= MAX_CPUS {
        irq_restore(tok);
        return None;
    }
    if let Some(p) = PCP[cpu].pop(&t) {
        irq_restore(tok);
        return Some(p);
    }
    irq_restore(tok);
    // A miss: a batch off the lists under the lock.
    let chain = {
        let mut b = BUDDY.lock_irqsave();
        let c = b.take_chain(&t, BATCH);
        XFER_IN.fetch_add(c.len(), Ordering::Relaxed);
        c
    };
    let n = chain.len();
    if n == 0 { return None; }
    // Masked again: the hart may have changed while unmasked, so the cache
    // is this hart's, looked up afresh (every hart id is below MAX_CPUS).
    let tok = irq_off();
    let cpu = ARCH.hart_id();
    if cpu >= MAX_CPUS {
        irq_restore(tok);
        let mut b = BUDDY.lock_irqsave();
        b.release_chain(&t, chain);
        XFER_IN.fetch_sub(n, Ordering::Relaxed);
        return None;
    }
    PCP[cpu].splice(&t, chain);
    XFER_IN.fetch_sub(n, Ordering::Release);
    let p = PCP[cpu].pop(&t);
    irq_restore(tok);
    p
}
#[cfg(not(target_os = "none"))]
#[inline(always)]
fn cache_alloc() -> Option<Pfn> { None }

/// Keep the frame at array index `idx` (claimed `F_CACHED` by `claim`) in the
/// calling hart's cache; when the cache is full, `PMM_PCP_BATCH` of its
/// frames go back to the lists with it. `false`: the caches are off.
#[cfg(target_os = "none")]
#[inline(always)]
fn cache_free(idx: usize) -> bool {
    use azos_arch::ARCH;
    use azos_arch_api::Cpu;
    use crate::kheap::{irq_off, irq_restore};
    if !PCP_ON.load(Ordering::Relaxed) { return false; }
    let t = table();
    let tok = irq_off();
    let cpu = ARCH.hart_id();
    if cpu >= MAX_CPUS {
        irq_restore(tok);
        return false;
    }
    let pcp = &PCP[cpu];
    if pcp.len() < HIGH {
        pcp.push(&t, idx);
        irq_restore(tok);
        return true;
    }
    // The cache holds at least HIGH >= BATCH frames, so the cut is BATCH.
    XFER_OUT.fetch_add(BATCH, Ordering::Relaxed);
    fence(Ordering::Release);
    let mut chain = pcp.detach(&t, BATCH);
    irq_restore(tok);
    chain.push_front(&t, idx);
    let mut b = BUDDY.lock_irqsave();
    b.release_chain(&t, chain);
    XFER_OUT.fetch_sub(BATCH, Ordering::Relaxed);
    drop(b);
    true
}
#[cfg(not(target_os = "none"))]
#[inline(always)]
fn cache_free(_idx: usize) -> bool { false }

/// Rotate every free list once from `seed`, so the starts are not boot order.
/// Boot only: later calls only fold the seed in.
pub fn shuffle(seed: u64) {
    BUDDY.lock_irqsave().reseed(&table(), seed);
}

/// Allocate `2^order` naturally-aligned frames, or `None`. Contents are
/// unspecified: [`alloc_page`] zeroes. `colour_mask` and `node` are ignored.
pub fn alloc(order: usize, _colour_mask: u32, _node: u32) -> Option<Pfn> {
    if order == 0 {
        if let Some(p) = cache_alloc() { return Some(p); }
    }
    BUDDY.lock_irqsave().alloc(&table(), order)
}

/// Check that `[pfn, pfn + 2^order)` is managed and every frame is one `free`
/// may take, then claim them all (`F_CACHED`: free, in nobody's list yet).
fn claim(pfn: Pfn, order: usize) -> KResult<()> {
    let t = table();
    if order > MAX_ORDER { return Err(KernelError::InvalidArg); }
    if pfn.0 & ((1 << order) - 1) != 0 { return Err(KernelError::NotAligned); }
    let Some(i0) = t.index(pfn) else { return Err(KernelError::InvalidArg) };
    if i0 + (1 << order) > t.len() { return Err(KernelError::InvalidArg); }
    for i in i0..i0 + (1 << order) {
        let f = t.at(i).state();
        if f & (F_FREE | F_CACHED) != 0 { return Err(KernelError::DoubleFree); }
        if f & F_PINNED != 0 { return Err(KernelError::InvalidArg); }
        if f & (F_RESERVED | F_ALLOCATED) == 0 { return Err(KernelError::InvalidArg); }
    }
    for i in i0..i0 + (1 << order) {
        let d = t.at(i);
        let f = d.state();
        let ok = f & (F_FREE | F_CACHED | F_PINNED) == 0
            && d.flags.compare_exchange(f, F_CACHED, Ordering::AcqRel, Ordering::Relaxed).is_ok();
        if !ok {
            // Lost a race with another free of the same frame: put back what
            // this call already claimed.
            for j in i0..i {
                t.at(j).flags.store(F_ALLOCATED, Ordering::Relaxed);
            }
            return Err(KernelError::DoubleFree);
        }
    }
    Ok(())
}

/// Give back the block [`alloc`] returned, or one frame at a time (it merges
/// as the frames arrive). `NotAligned` when `pfn` is not a multiple of
/// `2^order`; `InvalidArg` when not managed, pinned, or neither allocated nor
/// reserved; `DoubleFree` when already free.
pub fn free(pfn: Pfn, order: usize) -> KResult<()> {
    #[cfg(feature = "pt-pool")]
    if crate::ptpool::overlaps(pfn.0 * PAGE_SIZE, PAGE_SIZE << order) {
        return Err(KernelError::PermissionDenied);
    }
    claim(pfn, order)?;
    let t = table();
    let i0 = t.index(pfn).expect("claimed");
    if order == 0 && zone_free(&t, i0) {
        return Ok(());
    }
    if order == 0 && cache_free(i0) {
        return Ok(());
    }
    for i in i0..i0 + (1 << order) {
        t.at(i).flags.store(F_FREE, Ordering::Relaxed);
    }
    BUDDY.lock_irqsave().release(&t, pfn, order);
    Ok(())
}

/// Keep a zoned frame (`claim`ed, array index `idx`) on its zone's list.
/// `false`: the frame has no zone, and the caller frees it as usual.
///
/// Canary `zone-share-canary`: the tag is dropped and the frame goes to the
/// cache and the buddy lists, so the next general allocation can be handed a
/// page-table frame (the cross-type reuse the zones exist to stop).
#[inline]
fn zone_free(t: &FrameTable, idx: usize) -> bool {
    if !zones_on() { return false; }
    let d = t.at(idx);
    let tag = d.zone.load(Ordering::Relaxed);
    if tag == 0 { return false; }
    if cfg!(feature = "zone-share-canary") {
        d.zone.store(0, Ordering::Relaxed);
        return false;
    }
    let Some(z) = Zone::of_tag(tag) else { return false };
    ZONE_LISTS[z.index()].lock_irqsave().push(t, idx);
    true
}

/// A zeroed 4 KiB frame of zone `z`: its free list first, else a fresh frame
/// tagged on the way out. `free_page` needs no zone; the tag sends it back.
/// `OutOfMemory` at `PMM_ZONE_MAX_PAGES` with nothing free (other zones are
/// unaffected). With zones off, this is [`alloc_page`].
pub fn alloc_page_zone(z: Zone) -> KResult<PhysAddr> {
    if !zones_on() { return alloc_page(); }
    let t = table();
    {
        let mut l = ZONE_LISTS[z.index()].lock_irqsave();
        if let Some(p) = l.pop(&t) {
            drop(l);
            let a = PhysAddr::new(p.phys());
            zero_new_page(a);
            return Ok(a);
        }
        if !l.grow(azos_limits::PMM_ZONE_MAX_PAGES as usize) {
            return Err(KernelError::OutOfMemory);
        }
    }
    match alloc_page_raw() {
        Ok(a) => {
            tag_frame(&t, Pfn::from_phys(a.as_usize()), z);
            zero_new_page(a);
            Ok(a)
        }
        Err(e) => {
            ZONE_LISTS[z.index()].lock_irqsave().ungrow();
            Err(e)
        }
    }
}

/// `(free, total)` frames of zone `z`: those on its list and those it owns
/// (free and handed out).
pub fn zone_pages(z: Zone) -> (usize, usize) {
    let l = ZONE_LISTS[z.index()].lock_irqsave();
    (l.pooled(), l.total())
}

/// The zone the frame at `phys` belongs to; `None` for a frame that is
/// unzoned or not managed.
pub fn frame_zone(phys: usize) -> Option<Zone> {
    desc_of(phys).and_then(|d| Zone::of_tag(d.zone.load(Ordering::Relaxed)))
}

/// Give this hart's cached frames back to the lists. Boot time only (it
/// takes the lock with interrupts masked).
fn flush_local_cache() {
    let _ = with_cache(|pcp, t| {
        let all = pcp.detach(t, pcp.len());
        BUDDY.lock_irqsave().release_chain(t, all);
    });
}

/// One 4 KiB frame, or `OutOfMemory`.
pub fn alloc_page() -> KResult<PhysAddr> {
    let addr = alloc_page_raw()?;
    zero_new_page(addr);
    Ok(addr)
}

/// A single 4 KiB page, not zeroed, for a caller that overwrites every byte.
///
/// # Safety
/// The caller must initialise the page before any read, including a fault
/// handler that sees the frame again after `free_page`. An early read leaks
/// whatever RAM held.
pub unsafe fn alloc_page_uninit() -> KResult<PhysAddr> {
    alloc_page_raw()
}

/// `n` physically contiguous, zeroed 4 KiB pages. A buddy block is taken and
/// the spare pages returned, so the run is power-of-two aligned. `n == 0` is
/// `InvalidArg`. Zeroing happens after the lock (see `zero_new_page`).
pub fn alloc_contiguous(n: usize) -> KResult<PhysAddr> {
    alloc_run(n, 0)
}

/// [`alloc_contiguous`] aligned to `align` (a power of two, at least a page).
/// A level-1 leaf needs its physical base aligned to the leaf, and a buddy
/// block of that order is. `OutOfMemory` claims nothing.
pub fn alloc_contiguous_aligned(n: usize, align: usize) -> KResult<PhysAddr> {
    if n == 0 || !align.is_power_of_two() || align < PAGE_SIZE {
        return Err(KernelError::InvalidArg);
    }
    alloc_run(n, order_for(align / PAGE_SIZE))
}

/// [`alloc_contiguous_aligned`] without zeroing. A superpage reservation
/// zeroes each frame as it hands it out, so the first fault does not zero the
/// whole run. Each frame is `F_ALLOCATED` and returns via `free_page`.
///
/// # Safety
/// No frame may reach a reader before it is zeroed or fully overwritten.
pub unsafe fn alloc_contiguous_aligned_uninit(n: usize, align: usize) -> KResult<PhysAddr> {
    if n == 0 || !align.is_power_of_two() || align < PAGE_SIZE {
        return Err(KernelError::InvalidArg);
    }
    claim_run(n, order_for(align / PAGE_SIZE))
}

fn claim_run(n: usize, min_order: usize) -> KResult<PhysAddr> {
    if n == 0 {
        return Err(KernelError::InvalidArg);
    }
    let pfn = BUDDY.lock_irqsave().alloc_run(&table(), n, min_order).ok_or(KernelError::OutOfMemory)?;
    Ok(PhysAddr::new(pfn.phys()))
}

fn alloc_run(n: usize, min_order: usize) -> KResult<PhysAddr> {
    let addr = claim_run(n, min_order)?;
    for i in 0..n {
        zero_new_page(PhysAddr::new(addr.as_usize() + i * PAGE_SIZE));
    }
    Ok(addr)
}

/// The allocation half of `alloc_page`, shared with `alloc_page_uninit`.
/// Returns a freshly claimed (but NOT zeroed) page.
/// Kconfig CHAOS, point `frame-alloc`: an injected failure answers
/// `OutOfMemory` exactly as an empty allocator does, before any list is
/// touched. Off, the check is a constant `false`.
#[inline(always)]
fn alloc_page_raw() -> KResult<PhysAddr> {
    if azos_chaos::fire(azos_chaos::Point::FrameAlloc) {
        // Gate canary `canary=chaos-leak`: the failure path loses a frame,
        // which the `chaos_frame_alloc_no_leak` ktest must catch.
        if azos_chaos::leak_canary() {
            let _ = alloc(0, ANY_COLOUR, ANY_NODE);
        }
        return Err(KernelError::OutOfMemory);
    }
    alloc(0, ANY_COLOUR, ANY_NODE).map(|p| PhysAddr::new(p.phys())).ok_or(KernelError::OutOfMemory)
}

/// Zero `addr` with no lock held: the frame is already `F_ALLOCATED`, and a
/// 4 KiB store must not serialise every other hart's allocation. The CPU
/// reaches it through `phys_to_virt` (identity on riscv64, the upper half on
/// aarch64); the raw physical number is not a kernel VA once a user table is installed.
fn zero_new_page(addr: PhysAddr) {
    unsafe {
        azos_arch::ARCH.zero_memory(crate::addr::phys_to_virt(addr.as_usize()), PAGE_SIZE);
    }
}

/// Zero a frame obtained from [`alloc_contiguous_aligned_uninit`] just before
/// it is handed out.
pub fn zero_frame(addr: PhysAddr) {
    zero_new_page(addr)
}

/// Free a run of `n` frames from `addr`, as [`alloc_contiguous`] and its
/// forms return them: every frame is checked as one `free_page` would, then
/// the run goes back to the lists under one hold. Nothing is freed when a
/// frame of the run is not allocated.
pub fn free_run(addr: PhysAddr, n: usize) -> KResult<()> {
    let phys = addr.as_usize();
    #[cfg(feature = "pt-pool")]
    if crate::ptpool::overlaps(phys, n.saturating_mul(PAGE_SIZE)) {
        return Err(KernelError::PermissionDenied);
    }
    if n == 0 || !addr.is_page_aligned() || phys < table().first().phys() {
        return Err(KernelError::InvalidArg);
    }
    let lo = Pfn::from_phys(phys);
    for i in 0..n {
        if let Err(e) = claim(Pfn(lo.0 + i), 0) {
            let t = table();
            for j in 0..i {
                t.at(t.index(Pfn(lo.0 + j)).expect("claimed")).flags.store(F_ALLOCATED, Ordering::Relaxed);
            }
            return Err(e);
        }
    }
    let t = table();
    let i0 = t.index(lo).expect("claimed");
    for i in i0..i0 + n {
        t.at(i).flags.store(F_FREE, Ordering::Relaxed);
    }
    BUDDY.lock_irqsave().release_range(&t, lo, Pfn(lo.0 + n));
    Ok(())
}

/// Free a single 4 KiB physical page.
pub fn free_page(addr: PhysAddr) -> KResult<()> {
    let phys = addr.as_usize();
    // A page of the kernel half's pool is never the allocator's.
    #[cfg(feature = "pt-pool")]
    if crate::ptpool::contains(addr) {
        return Err(KernelError::PermissionDenied);
    }
    if phys < table().first().phys() {
        return Err(KernelError::InvalidArg);
    }
    if !addr.is_page_aligned() {
        return Err(KernelError::NotAligned);
    }
    free(Pfn::from_phys(phys), 0)
}

/// Every frame `init` was given, reserved ones included.
pub fn total_pages() -> usize {
    FRAME_COUNT.load(Ordering::Relaxed)
}

/// The physical range of the RAM the PMM manages: its start and length in bytes.
pub fn managed_range() -> (usize, usize) {
    (FIRST_PFN.load(Ordering::Relaxed) * PAGE_SIZE, FRAME_COUNT.load(Ordering::Relaxed) * PAGE_SIZE)
}

/// Get the number of currently free pages: the buddy lists, every hart's
/// cache and every type zone's free list. Like a frame in another hart's
/// cache, a zone's free frame is counted free yet out of reach of the other
/// types: a refusing general allocation can leave up to the zones' high-water
/// mark "free" (`zone_pages` tells how much).
pub fn free_pages() -> usize {
    let b = BUDDY.lock_irqsave();
    let mut n = b.free_frames();
    if PCP_ON.load(Ordering::Relaxed) {
        // A refill moves frames lists -> chain -> cache and a flush cache ->
        // chain -> lists. The lists' side of each move is made under the lock
        // held here, together with its in-flight count; the cache's side is
        // ordered so that a frame is read in the cache or in flight, and for
        // a few instructions in both, never in neither.
        if !cfg!(feature = "pmm-inflight-canary") { n += XFER_IN.load(Ordering::Acquire); }
        for c in PCP.iter() { n += c.len(); }
        fence(Ordering::Acquire);
        if !cfg!(feature = "pmm-inflight-canary") { n += XFER_OUT.load(Ordering::Relaxed); }
    }
    drop(b);
    if zones_on() {
        for l in ZONE_LISTS.iter() { n += l.lock_irqsave().pooled(); }
    }
    n
}

/// Get the number of currently used pages (reserved ones included).
pub fn used_pages() -> usize {
    total_pages() - free_pages()
}

/// Free blocks of exactly `order` in the lists (the caches are not blocks).
pub fn free_blocks(order: usize) -> usize {
    BUDDY.lock_irqsave().blocks(order)
}

/// Take free frames in `[start, start + size)` out of the lists and mark them
/// `F_RESERVED`. Frames in use stay. Boot-time: this hart's cache is flushed
/// first; another hart's cache is not touched.
pub fn reserve_range(start: usize, size: usize) {
    flush_local_cache();
    let lo = Pfn::from_phys(start);
    let hi = Pfn::from_phys(start.saturating_add(size).saturating_add(PAGE_SIZE - 1));
    BUDDY.lock_irqsave().carve(&table(), lo, hi);
}

/// Is every page of `[start, start + size)` managed and free? `reserve_range`
/// skips pages in use and stops at the end of RAM without a word, so a range
/// it reserved can still hold another owner's page. A cached frame is not free.
pub fn range_is_free(start: usize, size: usize) -> bool {
    flush_local_cache();
    let t = table();
    let first = Pfn::from_phys(start);
    let pages = (size + PAGE_SIZE - 1) / PAGE_SIZE;
    let Some(off) = first.0.checked_sub(t.first().0) else { return false };
    if off.saturating_add(pages) > t.len() { return false; }
    (off..off + pages).all(|i| t.at(i).state() == F_FREE)
}

/// Physical address of the first free page, or the end of the managed range.
pub fn next_free_addr() -> usize {
    flush_local_cache();
    let t = table();
    match (0..t.len()).find(|&i| t.at(i).state() == F_FREE) {
        Some(i) => t.pfn(i).phys(),
        None => t.end().phys(),
    }
}

/// Lowest page-aligned run of `bytes` free frames, or `None`. The first free
/// frame can sit in a gap too small for the kernel heap.
pub fn first_free_run(bytes: usize) -> Option<usize> {
    flush_local_cache();
    let t = table();
    let need = (bytes + PAGE_SIZE - 1) / PAGE_SIZE;
    let (mut run, mut start) = (0usize, 0usize);
    for i in 0..t.len() {
        if t.at(i).state() == F_FREE {
            if run == 0 {
                start = i;
            }
            run += 1;
            if run >= need {
                return Some(t.pfn(start).phys());
            }
        } else {
            run = 0;
        }
    }
    None
}

static DMA_POOL_BASE: AtomicUsize = AtomicUsize::new(0);
static DMA_POOL_PAGES: AtomicUsize = AtomicUsize::new(0);

/// Take `pages` contiguous frames out of the allocator once, at boot, before
/// anything can fragment them. Nothing allocates from the pool yet: admission
/// counts one number. A second call is `InvalidArg`. `pages == 0` succeeds.
pub fn reserve_dma_pool(pages: usize) -> KResult<PhysAddr> {
    if DMA_POOL_PAGES.load(Ordering::Acquire) != 0 {
        return Err(KernelError::InvalidArg);
    }
    if pages == 0 {
        return Ok(PhysAddr::new(0));
    }
    // Boot-time admission: frames this hart just freed sit in its cache, not
    // in the buddy lists, and a run is only found among the lists. Without
    // this a pool admitted again after a refused candidate (the frames of the
    // first reservation's neighbours given back) found no run of its length.
    flush_local_cache();
    let base = alloc_contiguous(pages)?;
    DMA_POOL_BASE.store(base.as_usize(), Ordering::Release);
    DMA_POOL_PAGES.store(pages, Ordering::Release);
    Ok(base)
}

/// Give the DMA pool back. Boot admission only, before anything is handed a frame of it.
pub fn release_dma_pool() {
    let pages = DMA_POOL_PAGES.swap(0, Ordering::AcqRel);
    let base = DMA_POOL_BASE.swap(0, Ordering::AcqRel);
    for i in 0..pages {
        let _ = free_page(PhysAddr::new(base + i * PAGE_SIZE));
    }
}

/// `(physical base, pages)` of the DMA pool; `(0, 0)` before it is reserved.
pub fn dma_pool() -> (usize, usize) {
    (DMA_POOL_BASE.load(Ordering::Acquire), DMA_POOL_PAGES.load(Ordering::Acquire))
}

/// Kconfig KTEST: the blocks the free lists walk when an allocation meets a
/// seed it has not seen (it folds the seed in, so 0).
#[cfg(feature = "ktest")]
pub fn ktest_unseen_seed_walk() -> usize {
    let mut b = BUDDY.lock_irqsave();
    let before = b.rotation_steps();
    let next = b.seen().wrapping_add(2) | 1;
    b.observe(&table(), next);
    b.rotation_steps() - before
}

/// Kconfig KTEST: frame allocation from the timer interrupt. Armed on one
/// hart, each tick there allocates and frees one order-1 block (past the
/// per-hart cache, straight to the lists).
#[cfg(feature = "ktest")]
pub mod ktest_irq_alloc {
    use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

    static HART: AtomicUsize = AtomicUsize::new(usize::MAX);
    static OK: AtomicU32 = AtomicU32::new(0);
    static DRY: AtomicU32 = AtomicU32::new(0);

    pub fn arm(hart: usize) {
        OK.store(0, Ordering::Relaxed);
        DRY.store(0, Ordering::Relaxed);
        HART.store(hart, Ordering::Release);
    }

    /// Disarm; `(ticks that allocated, ticks that found no block)`.
    pub fn disarm() -> (u32, u32) {
        HART.store(usize::MAX, Ordering::Release);
        (OK.load(Ordering::Relaxed), DRY.load(Ordering::Relaxed))
    }

    pub fn ticks() -> u32 { OK.load(Ordering::Relaxed) + DRY.load(Ordering::Relaxed) }

    /// The timer interrupt's half.
    pub fn from_tick() {
        if HART.load(Ordering::Acquire) != azos_arch::Cpu::hart_id(&azos_arch::ARCH) { return; }
        match super::alloc(1, super::ANY_COLOUR, super::ANY_NODE) {
            Some(p) => {
                let _ = super::free(p, 1);
                OK.fetch_add(1, Ordering::Relaxed);
            }
            None => { DRY.fetch_add(1, Ordering::Relaxed); }
        }
    }
}
