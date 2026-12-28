// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Buddy allocator over per-frame descriptors, with per-hart caches of single frames.
//! After `enable_cpu_caches`, a single-frame alloc or free touches only this hart's cache. `free_pages` still counts those frames, so a dry allocator can refuse while other harts hold some.

use azos_arch::ArchPlatform as _;
use core::marker::PhantomData;
use core::mem::size_of;
use core::num::NonZeroUsize;
use core::sync::atomic::{fence, AtomicBool, AtomicPtr, AtomicU64, AtomicU8, AtomicUsize, Ordering};

use azos_arch::PAGE_SIZE;
use azos_sync::SpinLock;
use crate::addr::PhysAddr;
use crate::page_owner::{self, Owner};
use crate::buddy::{order_for, Buddy, Pcp, MAX_ORDER};
use crate::numa::{CpuDomains, NodeMap};
use crate::zone::{self, tag_frame, Zone, ZoneList, ZONES};
pub use crate::frame::Pfn;
use crate::frame::{
    table_bytes, FrameDesc, FrameTable, F_ALLOCATED, F_CACHED, F_COMPRESSED, F_FILE, F_FREE, F_PINNED,
    F_RESERVED, F_RETIRED,
};
use azos_common::error::{KResult, KernelError};

pub const ANY_COLOUR: u32 = u32::MAX;
pub use crate::buddy::ANY_NODE;

const MAX_CPUS: usize = azos_limits::NR_CPUS;
const BATCH: usize = azos_limits::PMM_PCP_BATCH as usize;
const HIGH: usize = azos_limits::PMM_PCP_HIGH as usize;
const _: () = assert!(HIGH >= 2 * BATCH, "PMM_PCP_HIGH must be at least twice PMM_PCP_BATCH");

#[cfg(target_os = "none")]
const _: () = assert!(MAX_CPUS >= azos_sync::isr_depth::MAX_HARTS);

/// The free lists, one lock per node, each held with interrupts masked: a handler may allocate.
static BUDDY: Buddy = Buddy::new();

/// Where the memory nodes lie, set by the platform before [`init`] and read by it.
static NUMA: SpinLock<NodeMap> = SpinLock::new(NodeMap::new());

/// The nodes of the machine's RAM, from the firmware's tables. `false` once the allocator has frames: its lists were cut by the map it had, and a late one would leave blocks across a node's edge.
pub fn set_numa(map: NodeMap) -> bool {
    if !DESCS.load(Ordering::Acquire).is_null() {
        return false;
    }
    *NUMA.lock_irqsave() = map;
    true
}

static CPU_DOMAINS: SpinLock<CpuDomains> = SpinLock::new(CpuDomains::new());

/// The CPUs the firmware places, by its CPU id and domain. Kept for [`place_cpus`], which runs once the CPU ids are known.
pub fn set_cpu_domains(cpus: CpuDomains) {
    *CPU_DOMAINS.lock_irqsave() = cpus;
}

/// Nodes the memory map has.
pub fn node_count() -> usize {
    NUMA.lock_irqsave().nodes()
}

/// Give every CPU of `cpus` (`(dense cpu, firmware id)`) the node its firmware domain maps to: `put` gets it, and so does [`set_cpu_node`]. Returns how many were placed.
pub fn place_cpus(cpus: impl Iterator<Item = (usize, u64)>, mut put: impl FnMut(usize, usize)) -> usize {
    let table = *CPU_DOMAINS.lock_irqsave();
    let map = *NUMA.lock_irqsave();
    table.place(&map, cpus, |cpu, node| {
        set_cpu_node(cpu, node as u32);
        put(cpu, node);
    })
}

/// The firmware ids the CPU table names, in the order the firmware listed them.
pub fn placed_ids() -> CpuDomains {
    *CPU_DOMAINS.lock_irqsave()
}

/// The node each CPU's allocations start at; every CPU is on node 0 until the platform says otherwise.
static CPU_NODE: [AtomicU8; MAX_CPUS] = [const { AtomicU8::new(0) }; MAX_CPUS];

/// CPU `cpu` is on `node`: its refills and any-node allocations start there. A node this build has no list for is node 0.
pub fn set_cpu_node(cpu: usize, node: u32) {
    if let Some(c) = CPU_NODE.get(cpu) {
        c.store(NodeMap::clamp(node) as u8, Ordering::Relaxed);
    }
}

/// The node the calling CPU's allocations start at. Node 0 before the caches are on, when the CPU id is not safe to read.
#[inline(always)]
fn local_node() -> usize {
    #[cfg(any(target_os = "none", all(test, feature = "pmm-counters")))]
    {
        if PCP_ON.load(Ordering::Relaxed) {
            return CPU_NODE.get(cache_cpu::id()).map_or(0, |c| c.load(Ordering::Relaxed) as usize);
        }
    }
    0
}

/// The node of the frame at `phys`.
pub fn node_of_frame(phys: usize) -> usize {
    BUDDY.node_of(Pfn::from_phys(phys).0)
}

/// Frames in the free lists of `node`; the per-hart caches are not counted.
pub fn node_free_pages(node: usize) -> usize {
    BUDDY.node_free_frames(node)
}

/// Cumulative counts across CPUs. Each field wraps at the native word width.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct PmmCounters {
    pub pcp_miss: usize,
    pub buddy_spin: usize,
}

#[cfg(feature = "pmm-counters")]
#[repr(align(64))]
struct CpuCounters {
    pcp_miss: AtomicUsize,
    buddy_spin: AtomicUsize,
}

#[cfg(feature = "pmm-counters")]
static COUNTERS: [CpuCounters; MAX_CPUS] = [const {
    CpuCounters { pcp_miss: AtomicUsize::new(0), buddy_spin: AtomicUsize::new(0) }
}; MAX_CPUS];

#[cfg(feature = "pmm-counters")]
#[inline(always)]
fn add_local(counter: &AtomicUsize, delta: usize) {
    // IRQs are masked and this CPU is the only writer. Snapshots can run on another CPU.
    counter.store(counter.load(Ordering::Relaxed).wrapping_add(delta), Ordering::Relaxed);
}

/// Each configured CPU is sampled independently. Measurement builds count empty-cache
/// refill attempts (including a dry buddy) and busy-wait iterations.
/// Returns `None` with measurement disabled.
#[inline]
pub fn counters() -> Option<PmmCounters> {
    #[cfg(feature = "pmm-counters")]
    {
        let mut total = PmmCounters::default();
        for cpu in &COUNTERS {
            total.pcp_miss = total.pcp_miss.wrapping_add(cpu.pcp_miss.load(Ordering::Relaxed));
            total.buddy_spin = total.buddy_spin.wrapping_add(cpu.buddy_spin.load(Ordering::Relaxed));
        }
        Some(total)
    }
    #[cfg(not(feature = "pmm-counters"))]
    None
}

/// Spins a node lock cost this hart, for the counters.
#[cfg(feature = "pmm-counters")]
pub(crate) fn note_buddy_spin(spins: usize) {
    if let Some(cpu) = COUNTERS.get(cache_cpu::id()) {
        add_local(&cpu.buddy_spin, spins);
    }
}

/// Published for lock-free reads. Written only by `init`.
static DESCS: AtomicPtr<FrameDesc> = AtomicPtr::new(core::ptr::null_mut());
static FIRST_PFN: AtomicUsize = AtomicUsize::new(0);
static FRAME_COUNT: AtomicUsize = AtomicUsize::new(0);
static RESERVED_FLOOR: AtomicUsize = AtomicUsize::new(0);

/// One lock each. Never held across `BUDDY` or the caches: reserve a place, drop the lock, take the frame, and put the place back on failure.
static ZONE_LISTS: [SpinLock<ZoneList>; ZONES] = [const { SpinLock::new(ZoneList::new()) }; ZONES];

/// Kconfig `PMM_TYPE_ZONES`, a `ktest` kernel, or the host (it has no `.config`).
#[inline(always)]
pub const fn zones_on() -> bool {
    azos_limits::PMM_TYPE_ZONES || cfg!(feature = "ktest") || cfg!(not(target_os = "none"))
}

static PCP: [Pcp; MAX_CPUS] = [const { Pcp::new() }; MAX_CPUS];
static PCP_ON: AtomicBool = AtomicBool::new(false);
/// Frames a refill took off the lists that no cache holds yet.
static XFER_IN: AtomicUsize = AtomicUsize::new(0);
/// Frames a flush cut from a cache that the lists do not hold yet.
static XFER_OUT: AtomicUsize = AtomicUsize::new(0);

static LOW_MARK: AtomicUsize = AtomicUsize::new(0);
static LOW_KICK: AtomicBool = AtomicBool::new(false);

/// Free frames in the buddy lists at or below which the slow allocation path raises the reclaim kick. `0`: no kick.
pub fn set_low_mark(frames: usize) {
    LOW_MARK.store(frames, Ordering::Relaxed);
}

/// Take the kick: whether an allocation found the free count low since the last take.
pub fn take_low_kick() -> bool {
    LOW_KICK.swap(false, Ordering::Relaxed)
}

/// A kick is raised and not taken. A plain load: the timer tick asks this with no lock.
pub fn low_kick_pending() -> bool {
    LOW_KICK.load(Ordering::Relaxed)
}

/// Raise the kick for a caller that found memory short and is about to wait for reclaim.
pub fn raise_low_kick() {
    LOW_KICK.store(true, Ordering::Relaxed);
}

#[inline(always)]
fn note_free_level(free: usize) {
    let mark = LOW_MARK.load(Ordering::Relaxed);
    if mark != 0 && free <= mark && !cfg!(feature = "reclaim-kick-ignored-canary") && !LOW_KICK.load(Ordering::Relaxed) {
        LOW_KICK.store(true, Ordering::Relaxed);
    }
}

#[inline(always)]
fn table() -> FrameTable {
    // SAFETY: the three statics describe the array `init` built, reserved RAM for the whole boot; before `init` the table is empty.
    unsafe {
        FrameTable::new(
            DESCS.load(Ordering::Relaxed),
            Pfn(FIRST_PFN.load(Ordering::Relaxed)),
            FRAME_COUNT.load(Ordering::Relaxed),
        )
    }
}

#[inline(always)]
pub(crate) fn desc_of(phys: usize) -> Option<&'static FrameDesc> {
    // SAFETY: the array outlives every caller (see `table`).
    table().of_phys(phys).map(|d| unsafe { &*(d as *const FrameDesc) })
}

/// Run `f` on the 4-aligned 32-bit word at `phys` of a frame the allocator describes, in use or not; `None`, `f` not run, for any other address.
/// The caller keeps the frame alive across `f` and touches the word only as an atomic.
pub(crate) fn with_frame_word<R>(phys: usize, f: impl FnOnce(&core::sync::atomic::AtomicU32) -> R) -> Option<R> {
    if phys % 4 != 0 || desc_of(phys & !(PAGE_SIZE - 1)).is_none() {
        return None;
    }
    // SAFETY: an aligned word inside one frame of RAM (above), which the direct map covers for the whole boot; the borrow ends with `f`.
    Some(f(unsafe { &*(crate::addr::phys_to_virt(phys) as *const core::sync::atomic::AtomicU32) }))
}

/// [`with_frame_word`] for every 64-bit word of the frame at `phys`, which must be in use ([`whole_frame`]).
pub(crate) fn with_frame_words<R>(phys: usize, f: impl FnOnce(&[core::sync::atomic::AtomicU64; PAGE_SIZE / 8]) -> R) -> Option<R> {
    if !whole_frame(PhysAddr::new(phys)) {
        return None;
    }
    // SAFETY: as `with_frame_word`: one whole frame of RAM, aligned, and the borrow ends with `f`.
    Some(f(unsafe { &*(crate::addr::phys_to_virt(phys) as *const [core::sync::atomic::AtomicU64; PAGE_SIZE / 8]) }))
}

/// The bytes of the frame at `phys`, as [`with_frame_words`]: the caller is their one writer across `f`.
pub(crate) fn with_frame_bytes<R>(phys: usize, f: impl FnOnce(&mut [u8]) -> R) -> Option<R> {
    if !whole_frame(PhysAddr::new(phys)) {
        return None;
    }
    // SAFETY: one whole frame of RAM the direct map covers; the borrow ends with `f`, and nobody else writes it meanwhile (above).
    Some(f(unsafe { core::slice::from_raw_parts_mut(crate::addr::phys_to_virt(phys) as *mut u8, PAGE_SIZE) }))
}

/// [`with_frame_bytes`] for a reader: nobody writes the frame across `f`, others may read it.
pub(crate) fn with_frame_read<R>(phys: usize, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
    if !whole_frame(PhysAddr::new(phys)) {
        return None;
    }
    // SAFETY: as `with_frame_bytes`, shared.
    Some(f(unsafe { core::slice::from_raw_parts(crate::addr::phys_to_virt(phys) as *const u8, PAGE_SIZE) }))
}

/// Who holds a run of frames: they stay allocated while it is borrowed.
pub(crate) trait FrameRun {
    /// The first frame of the holder's first `bytes`, when they are one piece of physical memory.
    fn first_frame(&self, bytes: usize) -> Option<usize>;
}

/// The first `bytes` of `held`'s run, as memory another side shares, for as long as `held` is borrowed.
/// `None` when the holder has no such run or a frame of it is not a whole frame in use ([`whole_frame`]).
pub(crate) fn shared_run<'m, H: FrameRun + ?Sized>(held: &'m H, bytes: usize) -> Option<azos_bytepipe::SharedMap<'m>> {
    let first = held.first_frame(bytes)?;
    let in_use = |k: usize| first.checked_add(k.checked_mul(PAGE_SIZE)?).map(|p| whole_frame(PhysAddr::new(p)));
    if !(0..bytes.div_ceil(PAGE_SIZE).max(1)).all(|k| in_use(k) == Some(true)) {
        return None;
    }
    // SAFETY: every frame of the run is RAM in use (above), which the direct map covers for the whole boot, and it stays
    // allocated while `held` is borrowed; the map's atomics are the only view made through this address.
    unsafe { azos_bytepipe::SharedMap::from_mapping(crate::addr::phys_to_virt(first), bytes) }
}

const PAGE_WORDS: usize = PAGE_SIZE / 8;

/// A frame of zeros nobody reaches yet, for a [`PageCell`]. It does not free itself: its holder owes a charge for it too, and gives both back.
#[must_use = "a page dropped here is never freed"]
pub struct WordPage(NonZeroUsize);

impl WordPage {
    #[cfg_attr(feature = "page-owner", track_caller)]
    pub(crate) fn zeroed() -> KResult<Self> {
        let page = alloc_page()?;
        NonZeroUsize::new(crate::addr::phys_to_virt(page.as_usize())).map(Self).ok_or(KernelError::InvalidArg)
    }

    /// The page's kernel address, its holder's to free.
    pub(crate) fn hand_over(self) -> usize {
        self.0.get()
    }
}

/// The place of one page of words, empty while it is zero. Only a [`WordPage`] goes in, so a reader names no address.
/// Who frees an unhooked page waits until no reference from `get` is left.
#[repr(transparent)]
pub(crate) struct PageCell<T>(AtomicUsize, PhantomData<T>);

const _: () = assert!(size_of::<PageCell<AtomicU64>>() == 8);

impl<T> PageCell<T> {
    #[inline(always)]
    fn load(&self) -> usize {
        self.0.load(Ordering::Acquire)
    }

    /// The cell is empty: a page it held would be lost.
    pub(crate) fn install(&self, page: WordPage) {
        self.0.store(page.hand_over(), Ordering::Release);
    }

    /// Empty the cell. The page it held, the caller's to free.
    pub(crate) fn unhook(&self) -> Option<WordPage> {
        NonZeroUsize::new(self.0.swap(0, Ordering::AcqRel)).map(WordPage)
    }
}

impl PageCell<AtomicU64> {
    #[inline(always)]
    pub(crate) fn get(&self) -> Option<&[AtomicU64; PAGE_WORDS]> {
        // SAFETY: 0, or a whole frame of the direct map that came zeroed in a `WordPage` and is freed after the last reference (type doc). All its words are atomic.
        unsafe { (self.load() as *const [AtomicU64; PAGE_WORDS]).as_ref() }
    }
}

impl PageCell<PageCell<AtomicU64>> {
    #[inline(always)]
    pub(crate) fn get(&self) -> Option<&[PageCell<AtomicU64>; PAGE_WORDS]> {
        // SAFETY: as for a page of words: a cell is one (`repr(transparent)`), and a zero is an empty cell.
        unsafe { (self.load() as *const [PageCell<AtomicU64>; PAGE_WORDS]).as_ref() }
    }
}

/// Who allocated the frame (its last owner once free); `None` when never recorded or with `PMM_PAGE_OWNER` off.
pub fn frame_owner(phys: usize) -> Option<Owner> {
    page_owner::of(&table(), frame_index(phys)?)
}

/// `n` frames from `pfn` were just taken for the caller of the allocator.
#[cfg_attr(feature = "page-owner", track_caller)]
#[inline(always)]
fn stamp(pfn: Pfn, n: usize) {
    if !cfg!(feature = "page-owner") { return; }
    let t = table();
    if let Some(i) = t.index(pfn) { page_owner::stamp(&t, i, n); }
}

pub fn frame_index(phys: usize) -> Option<usize> {
    if phys & (PAGE_SIZE - 1) != 0 { return None; }
    table().index(Pfn::from_phys(phys))
}

pub fn frame_state(phys: usize) -> Option<u32> {
    desc_of(phys).map(|d| d.state())
}

/// `false` when not managed, not allocated, or `bit` is not a modifier. A pinned frame and one of the page cache are refused by `free`.
pub fn set_frame_modifier(phys: usize, bit: u32, on: bool) -> bool {
    if bit == 0 || bit & !(F_PINNED | F_COMPRESSED | F_FILE) != 0 { return false; }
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

/// Host suites only: the frame's state is one no free takes though the frame reads as allocated, as after a race on it.
#[cfg(not(target_os = "none"))]
pub fn shim_spoil(phys: usize) {
    desc_of(phys).expect("a managed frame").flags.fetch_or(F_CACHED, Ordering::Relaxed);
}

/// Whole frames in a firmware span, including any holes reserved later.
pub(crate) fn frame_bounds(mem_start: usize, mem_size: usize) -> Option<(usize, usize)> {
    let first = mem_start.div_ceil(PAGE_SIZE);
    let end = mem_start.saturating_add(mem_size) / PAGE_SIZE;
    (end > first).then_some((first, end))
}

/// `false` when the range holds no frame or the array does not fit: the statics stay all-zero (`overflow-checks` would abort the subtraction). A second call starts over.
pub fn init(mem_start: usize, mem_size: usize, kernel_end: usize) -> bool {
    // Forget the previous state first, so a refusal leaves the all-zero one.
    PCP_ON.store(false, Ordering::Relaxed);
    for c in PCP.iter() { c.reset(); }
    for l in ZONE_LISTS.iter() { l.lock_irqsave().reset(); }
    page_owner::unbind();
    DESCS.store(core::ptr::null_mut(), Ordering::Relaxed);
    FIRST_PFN.store(0, Ordering::Relaxed);
    FRAME_COUNT.store(0, Ordering::Relaxed);
    BUDDY.reset();
    BUDDY.set_nodes(*NUMA.lock_irqsave());

    if mem_start > kernel_end {
        return false;
    }
    let Some((first, end)) = frame_bounds(mem_start, mem_size) else {
        return false;
    };
    let count = end - first;
    let array_pa = (kernel_end + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    let array_end = match array_pa.checked_add(table_bytes(count)) {
        Some(e) if e <= end * PAGE_SIZE => e,
        _ => return false,
    };

    // Written before anyone can see it, outside the lock: a megabyte of stores lockdep would time as a hold.
    let descs = crate::addr::phys_to_virt(array_pa) as *mut FrameDesc;
    for i in 0..count {
        let flags = if (first + i) * PAGE_SIZE < array_end { F_RESERVED } else { F_FREE };
        // SAFETY: `i < count` descriptors fit between `array_pa` and `array_end`, inside the RAM range.
        unsafe { descs.add(i).write(FrameDesc::new(flags)) };
    }
    // SAFETY: `table_bytes` reserved `count` site words after the descriptors; nothing else uses them.
    unsafe { page_owner::bind(descs.add(count).cast(), count) };
    DESCS.store(descs, Ordering::Relaxed);
    FIRST_PFN.store(first, Ordering::Relaxed);
    FRAME_COUNT.store(count, Ordering::Relaxed);
    RESERVED_FLOOR.store(array_end, Ordering::Relaxed);

    let t = table();
    BUDDY.release_range(&t, Pfn::from_phys(array_end), Pfn(end));
    true
}

pub use azos_memory_api::{RamRefusal, VettedRam};

/// Kernel provider for the firmware RAM contract.
pub struct Pmm;

impl azos_memory_api::FirmwareRam for Pmm {
    fn vet_range(
        base: usize, size: usize, ceiling: u64, image: (usize, usize),
        check_windows: bool, windows: &[(u64, u64)],
    ) -> Result<VettedRam, RamRefusal> {
        vet_range(base, size, ceiling, image, check_windows, windows)
    }
}

/// `ceiling` (bytes, 0 = none) cuts from the top. With `check_windows`, device windows drop the side away from the kernel image. A claim that misses the image, or a window over it, is refused.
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

#[cfg(target_os = "none")]
mod cache_cpu {
    pub(super) use crate::kheap::{irq_off, irq_restore};

    #[inline(always)]
    pub(super) fn id() -> usize {
        use azos_arch_api::Cpu;
        // percpu-hint: PCP callers mask IRQs; the buddy caller holds its IRQ-save guard.
        azos_arch::ARCH.hart_id()
    }
}

#[cfg(all(not(target_os = "none"), feature = "pmm-counters"))]
mod cache_cpu {
    pub(super) fn id() -> usize { 0 }
    #[cfg(test)]
    pub(super) fn irq_off() -> usize { 0 }
    #[cfg(test)]
    pub(super) fn irq_restore(_: usize) {}
}

/// Once, on the boot hart, after the kernel heap is reserved and before any other hart allocates. Host measurement tests simulate one hart.
pub fn enable_cpu_caches() {
    #[cfg(any(target_os = "none", all(test, feature = "pmm-counters")))]
    PCP_ON.store(true, Ordering::Release);
}

/// Interrupts stay masked. Boot-time only. `None` when the caches are off or this hart has none.
#[cfg(any(target_os = "none", all(test, feature = "pmm-counters")))]
#[inline(always)]
fn with_cache<R>(f: impl FnOnce(&Pcp, &FrameTable) -> R) -> Option<R> {
    if !PCP_ON.load(Ordering::Relaxed) { return None; }
    let tok = cache_cpu::irq_off();
    let cpu = cache_cpu::id();
    let r = if cpu < MAX_CPUS { Some(f(&PCP[cpu], &table())) } else { None };
    cache_cpu::irq_restore(tok);
    r
}
#[cfg(not(any(target_os = "none", all(test, feature = "pmm-counters"))))]
#[inline(always)]
fn with_cache<R>(_f: impl FnOnce(&Pcp, &FrameTable) -> R) -> Option<R> { None }

#[cfg(any(target_os = "none", all(test, feature = "pmm-counters")))]
#[inline(always)]
fn cache_alloc() -> Option<Pfn> {
    use self::cache_cpu::{irq_off, irq_restore};
    if !PCP_ON.load(Ordering::Relaxed) { return None; }
    let t = table();
    let tok = irq_off();
    let cpu = cache_cpu::id();
    if cpu >= MAX_CPUS || PCP[cpu].is_off() {
        irq_restore(tok);
        return None;
    }
    if let Some(p) = PCP[cpu].pop(&t) {
        irq_restore(tok);
        return Some(p);
    }
    #[cfg(all(feature = "pmm-counters", not(feature = "pcp-miss-uncounted-canary")))]
    add_local(&COUNTERS[cpu].pcp_miss, 1);
    let home = CPU_NODE[cpu].load(Ordering::Relaxed) as usize;
    irq_restore(tok);
    // A miss: a batch off the lists under the lock.
    let chain = BUDDY.take_chain(&t, BATCH, &XFER_IN, home);
    note_free_level(BUDDY.free_frames());
    let n = chain.len();
    if n == 0 { return None; }
    // The hart may have changed while unmasked, so this cache is looked up again.
    let tok = irq_off();
    let cpu = cache_cpu::id();
    if cpu >= MAX_CPUS || PCP[cpu].is_off() {
        irq_restore(tok);
        BUDDY.release_chain(&t, chain, &XFER_IN, n);
        return None;
    }
    PCP[cpu].splice(&t, chain);
    XFER_IN.fetch_sub(n, Ordering::Release);
    let p = PCP[cpu].pop(&t);
    irq_restore(tok);
    p
}
#[cfg(not(any(target_os = "none", all(test, feature = "pmm-counters"))))]
#[inline(always)]
fn cache_alloc() -> Option<Pfn> { None }

#[cfg(any(target_os = "none", all(test, feature = "pmm-counters")))]
#[inline(always)]
fn cache_free(idx: usize) -> bool {
    use self::cache_cpu::{irq_off, irq_restore};
    if !PCP_ON.load(Ordering::Relaxed) { return false; }
    let t = table();
    let tok = irq_off();
    let cpu = cache_cpu::id();
    if cpu >= MAX_CPUS || PCP[cpu].is_off() {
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
    chain.push_back(&t, idx);
    BUDDY.release_chain(&t, chain, &XFER_OUT, BATCH);
    true
}
#[cfg(not(any(target_os = "none", all(test, feature = "pmm-counters"))))]
#[inline(always)]
fn cache_free(_idx: usize) -> bool { false }

/// Later calls only fold the seed in.
pub fn shuffle(seed: u64) {
    BUDDY.reseed(&table(), seed);
}

/// Contents unspecified. `colour_mask` is ignored. `node`: the node to take from, else the nearest that has the frames; [`ANY_NODE`] takes from the first node that has. A request that names a node skips the per-hart cache, whose frames are on no node in particular.
#[cfg_attr(feature = "page-owner", track_caller)]
pub fn alloc(order: usize, _colour_mask: u32, node: u32) -> Option<Pfn> {
    let cached = if order == 0 && node == ANY_NODE { cache_alloc() } else { None };
    let pfn = cached.or_else(|| {
        let from = if node == ANY_NODE { local_node() as u32 } else { node };
        let p = BUDDY.alloc_node(&table(), order, from);
        note_free_level(BUDDY.free_frames());
        p
    })?;
    stamp(pfn, 1 << order);
    Some(pfn)
}

/// `F_CACHED`: free, on nobody's list yet. `want` is `F_ALLOCATED` (a free) or `F_RESERVED` (a release).
fn claim(pfn: Pfn, order: usize, want: u32) -> KResult<()> {
    let t = table();
    if order > MAX_ORDER { return Err(KernelError::InvalidArg); }
    if pfn.0 & ((1 << order) - 1) != 0 { return Err(KernelError::NotAligned); }
    let Some(i0) = t.index(pfn) else { return Err(KernelError::InvalidArg) };
    if i0 + (1 << order) > t.len() { return Err(KernelError::InvalidArg); }
    let back = want;
    let want = if cfg!(feature = "pmm-claim-reserved-canary") { want | F_RESERVED } else { want };
    // Canary `retire-ignored-canary`: a retired frame is claimed like any other.
    let retired = if cfg!(feature = "retire-ignored-canary") { 0 } else { F_RETIRED };
    for i in i0..i0 + (1 << order) {
        let f = t.at(i).state();
        if f & (F_FREE | F_CACHED) != 0 { return Err(KernelError::DoubleFree); }
        if f & (F_PINNED | F_FILE | retired) != 0 || f & want == 0 { return Err(KernelError::InvalidArg); }
    }
    for i in i0..i0 + (1 << order) {
        let d = t.at(i);
        let f = d.state();
        let ok = f & (F_FREE | F_CACHED | F_PINNED | F_FILE | retired) == 0 && f & want != 0
            && d.flags.compare_exchange(f, F_CACHED, Ordering::AcqRel, Ordering::Relaxed).is_ok();
        if !ok {
            unclaim(i0, i - i0, back);
            return Err(KernelError::DoubleFree);
        }
    }
    Ok(())
}

/// Gives `n` frames from index `i0`, claimed `F_CACHED`, back their state `back`. A frame whose state moved meanwhile keeps the new one.
pub(crate) fn unclaim(i0: usize, n: usize, back: u32) {
    let t = table();
    for i in i0..i0 + n {
        let _ = t.at(i).flags.compare_exchange(F_CACHED, back, Ordering::Release, Ordering::Relaxed);
    }
}

static BAD_FREES: AtomicUsize = AtomicUsize::new(0);
static LAST_BAD_FREE: AtomicUsize = AtomicUsize::new(0);

/// Refused frees closer than this to the last recorded one are counted in the next record.
pub const BAD_FREE_RECORD_NS: u64 = 1_000_000_000;

pub(crate) enum BadFreeWindow {
    First,
    Writing,
    Published { total: usize, at_ns: Option<u64> },
}

impl BadFreeWindow {
    /// Omitted frees since the previous report. A writer may be preempted or reenter PMM through the sink.
    pub(crate) fn admit(&mut self, total: usize, now: Option<u64>) -> Option<usize> {
        let omitted = match self {
            Self::First => 0,
            Self::Writing => return None,
            Self::Published { total: last, at_ns } => {
                let now = now?;
                if now.saturating_sub(*at_ns.get_or_insert(now)) < BAD_FREE_RECORD_NS {
                    return None;
                }
                total.wrapping_sub(*last).wrapping_sub(1)
            }
        };
        *self = Self::Writing;
        Some(omitted)
    }

    pub(crate) fn published(&mut self, total: usize, at_ns: Option<u64>) {
        *self = Self::Published { total, at_ns };
    }
}

static BAD_FREE_WINDOW: SpinLock<BadFreeWindow> = SpinLock::new(BadFreeWindow::First);

pub(crate) fn bad_free_offset(phys: usize, enabled: bool) -> u64 {
    if enabled {
        let ram = table();
        if ram.index(Pfn::from_phys(phys)).is_some() {
            return (phys - ram.first().phys()) as u64;
        }
    }
    u64::MAX
}

/// Bit 31 of the low half of a record's second number: the frame was free, so its site and Domain are its last owner.
pub(crate) const LAST_OWNER: u64 = 1 << 31;

/// The record's subject is the Domain that allocated the frame, `0` for none. Its second number is `site << 32 | last-owner bit | omitted`.
pub(crate) fn bad_free_record(total: usize, omitted: usize, offset: u64, owner: Option<Owner>) -> (u32, [u64; 3]) {
    let (site, domain, last) = owner.map_or((0, 0, 0), |o| (o.site, o.domain, if o.live { 0 } else { LAST_OWNER }));
    let omitted = omitted.min(LAST_OWNER as usize - 1) as u64;
    (domain, [total as u64, u64::from(site) << 32 | last | omitted, offset])
}

/// Whose books say that a frame given back was theirs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Books {
    Kernel,
    /// The Domain of this key, which may have ended.
    Domain(u32),
}

impl Books {
    /// Those of the Domain `key`, the kernel's for none (0).
    pub fn of(key: Option<u32>) -> Books {
        key.filter(|&key| key != 0).map_or(Books::Kernel, Books::Domain)
    }
}

azos_common::ro_hook! {
    /// End the Domain of this key, whose books are wrong, if it still lives. Called with no spin lock held.
    static END_PROGRAM_HOOK: fn(u32);
}

/// Boot, once. Without it every refused free is the kernel's.
pub fn set_end_program_hook(f: fn(u32)) {
    END_PROGRAM_HOOK.set(f);
}

/// A free the frame's state refuses (Linux `bad_page`): the frames stay out of the lists and the refusal is recorded. With
/// `PMM_BAD_FREE_HALT` or `PMM_BAD_FREE_END_DOMAIN` it ends the program whose `books` are wrong; with `PMM_BAD_FREE_HALT` it
/// halts when they are the kernel's or a descriptor is corrupt.
#[inline(never)]
fn bad_free(phys: usize, frames: usize, e: KernelError, books: Books) {
    let owner = frame_owner(phys);
    if !cfg!(feature = "pmm-bad-free-uncounted-canary") {
        let mut window = (azos_decision::ON || azos_decision::DURABLE)
            .then(|| BAD_FREE_WINDOW.lock_irqsave());
        let total = BAD_FREES.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        LAST_BAD_FREE.store(phys, Ordering::Relaxed);
        let omitted = window.as_mut().and_then(|w| w.admit(total, azos_decision::pacing_time_ns()));
        drop(window); // The durable sink can call back into memory management.
        if let Some(omitted) = omitted {
            if !cfg!(feature = "bad-free-unrecorded-canary") {
                let offset = bad_free_offset(phys, azos_limits::PMM_BAD_FREE_RECORD_OFFSET);
                let (subject, n) = bad_free_record(total, omitted, offset, owner);
                azos_decision::record(azos_decision::Rule::BadFree, azos_decision::Verdict::Refuse, subject, n);
            }
            BAD_FREE_WINDOW.lock_irqsave().published(total, azos_decision::pacing_time_ns());
        }
    }
    // Canary `bad-free-level-ignored-canary`: only `PMM_BAD_FREE_HALT` ends a Domain.
    let level_ends = azos_limits::PMM_BAD_FREE_END_DOMAIN && !cfg!(feature = "bad-free-level-ignored-canary");
    if azos_limits::PMM_BAD_FREE_HALT || level_ends {
        if let (Books::Domain(key), Some(end)) = (books, END_PROGRAM_HOOK.get()) {
            return end(key);
        }
    }
    if azos_limits::PMM_BAD_FREE_HALT {
        panic!("pmm: bad free of {frames} frame(s) at {phys:#x}: {e:?}{}", page_owner::AllocatedBy(owner));
    }
}

/// Does `n` frames from `pfn` hold one taken out of service? Canary `retire-ignored-canary`: never.
fn range_has_retired(pfn: usize, n: usize) -> bool {
    if cfg!(feature = "retire-ignored-canary") { return false; }
    let t = table();
    let Some(i0) = t.index(Pfn(pfn)) else { return false };
    i0.checked_add(n).is_some_and(|e| e <= t.len()) && (i0..i0 + n).any(|i| t.at(i).state() & F_RETIRED != 0)
}

/// A free of a block with a retired frame in it: the retired frame is parked out of the allocator, the others are freed one by one.
fn free_around_retired(pfn: Pfn, order: usize) -> KResult<()> {
    if order > MAX_ORDER { return Err(KernelError::InvalidArg); }
    if pfn.0 & ((1 << order) - 1) != 0 { return Err(KernelError::NotAligned); }
    if order > 0 {
        return (0..1usize << order).try_for_each(|i| try_free(Pfn(pfn.0 + i), 0));
    }
    let t = table();
    let Some(i) = t.index(pfn) else { return Err(KernelError::InvalidArg) };
    let d = t.at(i);
    let f = d.state();
    if f & (F_PINNED | F_FILE) != 0 || f & F_ALLOCATED == 0 { return Err(KernelError::InvalidArg); }
    d.flags.compare_exchange(f, F_RESERVED | F_RETIRED, Ordering::AcqRel, Ordering::Relaxed)
        .map(|_| ())
        .map_err(|_| KernelError::DoubleFree)
}

/// What [`mark_retired`] did to a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Marked {
    /// It was free: taken out of the lists and parked.
    Free,
    /// Someone holds it: it stays theirs until their free, which parks it. `domain` is the Domain key `PMM_PAGE_OWNER` recorded for it, 0 when none.
    Held { domain: u32 },
    Already,
    /// In a per-hart cache or a zone list, or its state moved meanwhile: try again later.
    Busy,
    /// The kernel image, the descriptor array or a boot reservation: not the allocator's to retire.
    Kernel,
    Unmanaged,
}

/// Take the frame at `phys` out of service. Counting and policy are `retire::retire`'s.
pub(crate) fn mark_retired(phys: usize) -> Marked {
    let Some(d) = desc_of(phys) else { return Marked::Unmanaged };
    loop {
        let f = d.state();
        if f & F_RETIRED != 0 { return Marked::Already; }
        if f == F_FREE {
            flush_local_cache();
            let pfn = Pfn::from_phys(phys);
            BUDDY.carve(&table(), pfn, Pfn(pfn.0 + 1), |_| {});
            return match d.flags.compare_exchange(F_RESERVED, F_RESERVED | F_RETIRED, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => Marked::Free,
                Err(_) => Marked::Busy,
            };
        }
        if f & F_ALLOCATED != 0 {
            if d.flags.compare_exchange(f, f | F_RETIRED, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
                return Marked::Held { domain: d.owner.load(Ordering::Relaxed) };
            }
            continue;
        }
        return if f & F_CACHED != 0 { Marked::Busy } else { Marked::Kernel };
    }
}

/// Is the frame at `phys` out of service?
pub fn is_retired(phys: usize) -> bool {
    frame_state(phys).is_some_and(|f| f & F_RETIRED != 0)
}

/// How many frees were refused, and the address of the last one.
pub fn bad_frees() -> (usize, usize) {
    (BAD_FREES.load(Ordering::Relaxed), LAST_BAD_FREE.load(Ordering::Relaxed))
}

/// Offset in managed RAM of the last refused free, only where `PMM_BAD_FREE_RECORD_OFFSET` allows it and the address was managed.
pub fn last_bad_free_offset() -> Option<u64> {
    match bad_free_offset(LAST_BAD_FREE.load(Ordering::Relaxed), azos_limits::PMM_BAD_FREE_RECORD_OFFSET) {
        u64::MAX => None,
        offset => Some(offset),
    }
}

/// Managed, allocated and not pinned: a user leaf of it holds a count. A frame of the page cache is one, and its free is refused and recorded.
pub fn is_freeable(phys: usize) -> bool {
    frame_state(phys).is_some_and(|f| f & (F_ALLOCATED | F_PINNED) == F_ALLOCATED)
}

/// A block this kernel allocated. A refusal is reported by [`bad_free`].
pub fn free(pfn: Pfn, order: usize) {
    if let Err(e) = try_free(pfn, order) { bad_free(pfn.phys(), 1 << order, e, Books::Kernel) }
}

/// [`free`], and whether it was accepted.
pub fn free_accepted(pfn: Pfn, order: usize) -> bool {
    let r = try_free(pfn, order);
    if let Err(e) = r { bad_free(pfn.phys(), 1 << order, e, Books::Kernel) }
    r.is_ok()
}

/// `NotAligned` when `pfn` is not a multiple of `2^order`. `InvalidArg` when not managed, pinned, the page cache's, or not allocated. `DoubleFree` when already free.
#[must_use = "a refused free is a corrupt frame: `free` reports it"]
pub fn try_free(pfn: Pfn, order: usize) -> KResult<()> {
    #[cfg(feature = "pt-pool")]
    if crate::ptpool::overlaps(pfn.0 * PAGE_SIZE, PAGE_SIZE << order) {
        return Err(KernelError::PermissionDenied);
    }
    if order <= MAX_ORDER && range_has_retired(pfn.0, 1 << order) {
        return free_around_retired(pfn, order);
    }
    claim(pfn, order, F_ALLOCATED)?;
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
    BUDDY.release(&t, pfn, order);
    Ok(())
}

/// `false`: no zone, and the caller frees it as usual.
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
    ZONE_LISTS[z.index()].lock_irqsave().push_run(t, idx, 1);
    true
}

/// [`zone::bound`] of this machine.
pub fn zone_bound(z: Zone) -> usize {
    zone::bound(z, total_pages(), azos_limits::PMM_ZONE_MAX_PAGES as usize)
}

/// Its free list first, else a fresh frame tagged on the way out. `free_page` needs no zone.
/// `OutOfMemory` at [`zone_bound`] with nothing free. With zones off, this is `alloc_page`.
#[cfg_attr(feature = "page-owner", track_caller)]
pub fn alloc_page_zone(z: Zone) -> KResult<PhysAddr> {
    if !zones_on() { return alloc_page(); }
    let t = table();
    {
        let mut l = ZONE_LISTS[z.index()].lock_irqsave();
        if let Some(p) = l.take_run(&t, 1) {
            drop(l);
            stamp(p, 1);
            let a = PhysAddr::new(p.phys());
            zero_new_page(a);
            return Ok(a);
        }
        if !l.grow(zone_bound(z)) {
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

/// `n` contiguous zeroed frames of zone `z`: a pooled run of the zone first, else a fresh run tagged on the way out. [`free_run`] gives the run back to the zone.
/// `OutOfMemory` when growing by `n` would pass [`zone_bound`] and no pooled run fits. With zones off, this is `alloc_contiguous`.
#[cfg_attr(feature = "page-owner", track_caller)]
pub fn alloc_run_zone(z: Zone, n: usize) -> KResult<PhysAddr> {
    if n == 1 { return alloc_page_zone(z); }
    if n == 0 || !zones_on() { return alloc_contiguous(n); }
    let t = table();
    {
        let mut l = ZONE_LISTS[z.index()].lock_irqsave();
        if let Some(p) = l.take_run(&t, n) {
            drop(l);
            stamp(p, n);
            let a = PhysAddr::new(p.phys());
            zero_run(a, n);
            return Ok(a);
        }
        if !l.grow_by(n, zone_bound(z)) {
            return Err(KernelError::OutOfMemory);
        }
    }
    match claim_run(n, 0) {
        Ok(a) => {
            for i in 0..n {
                tag_frame(&t, Pfn::from_phys(a.as_usize() + i * PAGE_SIZE), z);
            }
            zero_run(a, n);
            Ok(a)
        }
        Err(e) => {
            ZONE_LISTS[z.index()].lock_irqsave().ungrow_by(n);
            Err(e)
        }
    }
}

/// The claimed run `i0 .. i0 + n` back to its zone, whole when every frame carries the same tag, else frame by frame (an untagged one to the buddy lists).
/// `false`: no frame is zoned, and the caller frees the run as usual.
fn zone_free_run(t: &FrameTable, i0: usize, n: usize) -> bool {
    if !zones_on() { return false; }
    let tag = t.at(i0).zone.load(Ordering::Relaxed);
    let uniform = (i0..i0 + n).all(|i| t.at(i).zone.load(Ordering::Relaxed) == tag);
    if uniform && tag == 0 { return false; }
    if uniform && !cfg!(feature = "zone-share-canary") {
        if let Some(z) = Zone::of_tag(tag) {
            ZONE_LISTS[z.index()].lock_irqsave().push_run(t, i0, n);
            return true;
        }
    }
    for i in i0..i0 + n {
        if !zone_free(t, i) {
            t.at(i).flags.store(F_FREE, Ordering::Relaxed);
            BUDDY.release(t, t.pfn(i), 0);
        }
    }
    true
}

/// Its frames in nobody's use, and all it owns.
pub fn zone_pages(z: Zone) -> (usize, usize) {
    let l = ZONE_LISTS[z.index()].lock_irqsave();
    (l.pooled(), l.total())
}

pub fn frame_zone(phys: usize) -> Option<Zone> {
    desc_of(phys).and_then(|d| Zone::of_tag(d.zone.load(Ordering::Relaxed)))
}

/// The calling CPU is stopping (offline, or before it halts): its frame cache goes back to the lists and stays out of use until [`cpu_cache_start`], so no frame waits where no CPU takes it. Run on that CPU, as its last allocation.
/// Canary `cpu-cache-kept-canary`: the cache is left as it is.
pub fn cpu_cache_stop() {
    if cfg!(feature = "cpu-cache-kept-canary") { return; }
    let _ = with_cache(|pcp, t| {
        pcp.set_off(true);
        flush(pcp, t);
    });
}

/// The calling CPU is back: its cache takes frames again. Run on that CPU before its first allocation.
pub fn cpu_cache_start() {
    let _ = with_cache(|pcp, _| pcp.set_off(false));
}

/// Frames in every hart's cache. Not a snapshot.
pub fn cached_frames() -> usize {
    PCP.iter().map(Pcp::len).sum()
}

/// The whole cache goes to the lists, whose lock is taken with interrupts masked.
fn flush(pcp: &Pcp, t: &FrameTable) {
    let n = pcp.len();
    XFER_OUT.fetch_add(n, Ordering::Relaxed);
    fence(Ordering::Release);
    let all = pcp.detach(t, n);
    BUDDY.release_chain(t, all, &XFER_OUT, n);
}

/// Boot time only.
fn flush_local_cache() {
    let _ = with_cache(flush);
}

/// Ask `cpu` to give its cache back. It does so in [`serve_cache_want`], which an interrupt from the caller makes it run.
pub fn want_cache(cpu: usize) {
    if let Some(pcp) = PCP.get(cpu) {
        pcp.want();
    }
}

/// `cpu` was asked for its cache and has not served the request.
pub fn cache_wanted(cpu: usize) -> bool {
    PCP.get(cpu).is_some_and(Pcp::is_wanted)
}

/// Give the calling CPU's cache back if another CPU asked for it ([`want_cache`]). From an interrupt too.
/// Mutant `asked-cache-kept`.
#[inline]
pub fn serve_cache_want() {
    let _ = with_cache(|pcp, t| {
        if pcp.take_wanted() {
            flush(pcp, t);
        }
    });
}

#[cfg_attr(feature = "page-owner", track_caller)]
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
#[cfg_attr(feature = "page-owner", track_caller)]
pub unsafe fn alloc_page_uninit() -> KResult<PhysAddr> {
    alloc_page_raw()
}

/// Frames just allocated that nothing else reaches, in a row, so their bytes are their owner's alone. Dropped, they go back to the allocator, each by itself.
pub struct NewFrames {
    first: PhysAddr,
    n: usize,
}

impl NewFrames {
    /// One frame, holding what the RAM held: the owner overwrites every byte before it hands the frame over.
    #[cfg_attr(feature = "page-owner", track_caller)]
    pub fn one() -> KResult<Self> {
        alloc_page_raw().map(|first| Self { first, n: 1 })
    }

    /// `n` frames from a multiple of `align`, as [`Self::one`].
    #[cfg_attr(feature = "page-owner", track_caller)]
    pub fn run(n: usize, align: usize) -> KResult<Self> {
        // SAFETY: the contract of this type: nobody reads the frames before their owner wrote them.
        unsafe { alloc_contiguous_aligned_uninit(n, align) }.map(|first| Self { first, n })
    }

    /// `n` frames of zeros.
    #[cfg_attr(feature = "page-owner", track_caller)]
    pub fn zeroed(n: usize) -> KResult<Self> {
        let first = if n == 1 { alloc_page()? } else { alloc_contiguous(n)? };
        Ok(Self { first, n })
    }

    /// One frame holding what the frame at `phys` holds, as [`copy_frame`]. `InvalidArg`: `phys` is not a frame in use.
    #[cfg_attr(feature = "page-owner", track_caller)]
    pub(crate) fn copy_of(phys: usize) -> KResult<Self> {
        let from = PhysAddr::new(phys);
        if !whole_frame(from) {
            return Err(KernelError::InvalidArg);
        }
        let page = Self::one()?;
        copy_frame(from, page.first);
        Ok(page)
    }

    pub fn phys(&self) -> usize {
        self.first.as_usize()
    }

    fn raw(&self) -> *mut [u8] {
        core::ptr::slice_from_raw_parts_mut(crate::addr::phys_to_virt(self.phys()) as *mut u8, self.n * PAGE_SIZE)
    }

    pub fn bytes(&mut self) -> &mut [u8] {
        // SAFETY: whole frames of the direct map, reached by nobody but `self` until `hand_over`.
        unsafe { &mut *self.raw() }
    }

    pub fn words(&mut self) -> &mut [usize] {
        // SAFETY: as `bytes`. A frame is aligned for any word, and its size is a multiple of one.
        unsafe { core::slice::from_raw_parts_mut(self.raw().cast::<usize>(), self.n * PAGE_SIZE / core::mem::size_of::<usize>()) }
    }

    pub fn zero(&mut self) {
        zero_run(self.first, self.n);
    }

    /// The instructions written here can be fetched once [`crate::shoot::code`] has run.
    pub fn clean_code(&self) {
        if azos_arch::ARCH.icache_needs_dcache_clean() {
            // SAFETY: frames of the direct map; cleaning writes nothing.
            unsafe { azos_arch::ARCH.dcache_clean(self.raw().cast::<u8>() as usize, self.n * PAGE_SIZE) };
        }
    }

    /// The first frame, all of them now somebody's to map and to free.
    #[must_use = "the frames are no longer freed by themselves"]
    pub fn hand_over(self) -> PhysAddr {
        core::mem::ManuallyDrop::new(self).first
    }

    /// The bytes, their holder's until [`free_bytes`].
    pub fn leak(self) -> &'static mut [u8] {
        let kept = core::mem::ManuallyDrop::new(self);
        // SAFETY: as `bytes`, and nothing frees the frames while the one reference to them lives.
        unsafe { &mut *kept.raw() }
    }
}

impl Drop for NewFrames {
    fn drop(&mut self) {
        free_each(self.first, self.n);
    }
}

fn free_each(first: PhysAddr, n: usize) {
    (0..n).for_each(|i| free_page(PhysAddr::new(first.as_usize() + i * PAGE_SIZE)));
}

/// The end of [`NewFrames::leak`].
pub fn free_bytes(bytes: &'static mut [u8]) {
    free_each(PhysAddr::new(crate::addr::virt_to_phys(bytes.as_ptr() as usize)), bytes.len() / PAGE_SIZE);
}

/// The start of a managed frame in use: allocated, or reserved since boot. A free or a cached one is the next allocation's. Whose frame it is, the caller answers for.
fn whole_frame(p: PhysAddr) -> bool {
    p.is_page_aligned() && frame_state(p.as_usize()).is_some_and(|f| f & (F_FREE | F_CACHED) == 0)
}

/// The bytes of one frame in use into another. The caller keeps both. What a program stores in `from` meanwhile may be in the copy or not.
pub(crate) fn copy_frame(from: PhysAddr, to: PhysAddr) {
    assert!(from != to && whole_frame(from) && whole_frame(to), "pmm: a copy between what are not two frames in use");
    // SAFETY: two whole frames of RAM (above), both in the direct map.
    unsafe {
        core::ptr::copy_nonoverlapping(crate::addr::phys_to_virt(from.as_usize()) as *const u8, crate::addr::phys_to_virt(to.as_usize()) as *mut u8, PAGE_SIZE);
    }
}

/// Read words of the managed frame at `phys` from byte `off`, each by one volatile load: what its holder or a memory error does meanwhile shows in the words and nowhere else.
/// `false` with nothing read: not a frame of the allocator, or past its end.
pub(crate) fn peek(phys: usize, off: usize, out: &mut [u64]) -> bool {
    let end = out.len().checked_mul(8).and_then(|n| n.checked_add(off));
    if phys % PAGE_SIZE != 0 || off % 8 != 0 || end.is_none_or(|e| e > PAGE_SIZE) || desc_of(phys).is_none() {
        return false;
    }
    let first = (crate::addr::phys_to_virt(phys) + off) as *const u64;
    for (i, w) in out.iter_mut().enumerate() {
        // SAFETY: an aligned word inside one frame of RAM (above), which the direct map covers for the whole boot.
        *w = unsafe { core::ptr::read_volatile(first.add(i)) };
    }
    true
}

/// Spare pages of the buddy block are returned, so the run is power-of-two aligned. `n == 0` is `InvalidArg`.
#[cfg_attr(feature = "page-owner", track_caller)]
pub fn alloc_contiguous(n: usize) -> KResult<PhysAddr> {
    alloc_run(n, 0)
}

/// `n` zeroed frames whose last byte is at or below physical address `top`, from the node that starts lowest first: the calling CPU's node does not matter to a device that reaches only low addresses.
/// `OutOfMemory` when no node has a run there, and claims nothing. Free with [`free_run`].
#[cfg_attr(feature = "page-owner", track_caller)]
pub fn alloc_contiguous_below(n: usize, top: u64) -> KResult<PhysAddr> {
    if n == 0 {
        return Err(KernelError::InvalidArg);
    }
    let limit = usize::try_from(top.saturating_add(1) / PAGE_SIZE as u64).unwrap_or(usize::MAX);
    let pfn = BUDDY.alloc_run_below(&table(), n, 0, limit);
    note_free_level(BUDDY.free_frames());
    let pfn = pfn.ok_or(KernelError::OutOfMemory)?;
    stamp(pfn, n);
    let addr = PhysAddr::new(pfn.phys());
    for i in 0..n {
        zero_new_page(PhysAddr::new(addr.as_usize() + i * PAGE_SIZE));
    }
    Ok(addr)
}

/// A level-1 leaf needs its physical base aligned to the leaf. `OutOfMemory` claims nothing.
#[cfg_attr(feature = "page-owner", track_caller)]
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
#[cfg_attr(feature = "page-owner", track_caller)]
pub unsafe fn alloc_contiguous_aligned_uninit(n: usize, align: usize) -> KResult<PhysAddr> {
    if n == 0 || !align.is_power_of_two() || align < PAGE_SIZE {
        return Err(KernelError::InvalidArg);
    }
    claim_run(n, order_for(align / PAGE_SIZE))
}

#[cfg_attr(feature = "page-owner", track_caller)]
fn claim_run(n: usize, min_order: usize) -> KResult<PhysAddr> {
    if n == 0 {
        return Err(KernelError::InvalidArg);
    }
    let pfn = BUDDY.alloc_run(&table(), n, min_order, local_node());
    note_free_level(BUDDY.free_frames());
    let pfn = pfn.ok_or(KernelError::OutOfMemory)?;
    stamp(pfn, n);
    Ok(PhysAddr::new(pfn.phys()))
}

#[cfg_attr(feature = "page-owner", track_caller)]
fn alloc_run(n: usize, min_order: usize) -> KResult<PhysAddr> {
    let addr = claim_run(n, min_order)?;
    zero_run(addr, n);
    Ok(addr)
}

fn zero_run(addr: PhysAddr, n: usize) {
    for i in 0..n {
        zero_new_page(PhysAddr::new(addr.as_usize() + i * PAGE_SIZE));
    }
}

/// [`alloc_contiguous`] at a place `word` picks among all the free ones. It walks the free lists under their locks: boot only.
#[cfg_attr(feature = "page-owner", track_caller)]
pub fn alloc_contiguous_at(n: usize, word: u64) -> KResult<PhysAddr> {
    let pfn = BUDDY.alloc_run_at(&table(), n, word);
    note_free_level(BUDDY.free_frames());
    let pfn = pfn.ok_or(KernelError::OutOfMemory)?;
    stamp(pfn, n);
    let addr = PhysAddr::new(pfn.phys());
    zero_run(addr, n);
    Ok(addr)
}

/// Kconfig CHAOS, point `frame-alloc`: an injected failure is `OutOfMemory` before any list is touched.
#[inline(always)]
#[cfg_attr(feature = "page-owner", track_caller)]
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

/// No lock held. Through `phys_to_virt`: the raw physical number is not a kernel VA once a user table is installed.
fn zero_new_page(addr: PhysAddr) {
    unsafe {
        azos_arch::ARCH.zero_memory(crate::addr::phys_to_virt(addr.as_usize()), PAGE_SIZE);
    }
}

/// For the holder of an allocated frame. Any other address is a bug of this kernel and halts it: zeros there would be somebody else's bytes.
pub(crate) fn zero_frame(addr: PhysAddr) {
    let held = frame_state(addr.as_usize()).is_some_and(|f| f & F_ALLOCATED != 0);
    assert!(held, "pmm: zeroing what is not an allocated frame");
    zero_new_page(addr)
}

/// A run this kernel allocated. A refusal is reported by [`bad_free`].
pub fn free_run(addr: PhysAddr, n: usize) {
    if let Err(e) = try_free_run(addr, n) { bad_free(addr.as_usize(), n, e, Books::Kernel) }
}

/// [`free_run`], and whether it was accepted.
pub fn free_run_accepted(addr: PhysAddr, n: usize) -> bool {
    let r = try_free_run(addr, n);
    if let Err(e) = r { bad_free(addr.as_usize(), n, e, Books::Kernel) }
    r.is_ok()
}

/// Nothing is freed when any frame of the run is not allocated.
#[must_use = "a refused free is a corrupt frame: `free_run` reports it"]
pub fn try_free_run(addr: PhysAddr, n: usize) -> KResult<()> {
    give_run(addr, n, F_ALLOCATED)
}

/// `n` records of `T` in a run of frames of their own, all `fill` at first and given back when it drops. The records are the owner's: nothing else maps the run.
pub struct FrameRecords<T: Copy + 'static> {
    first: PhysAddr,
    pages: usize,
    n: usize,
    _of: core::marker::PhantomData<T>,
}

impl<T: Copy + 'static> FrameRecords<T> {
    const FITS: () = assert!(core::mem::align_of::<T>() <= PAGE_SIZE && core::mem::size_of::<T>() != 0);

    /// `OutOfMemory` claims nothing. `n == 0` is `InvalidArg`.
    pub fn new(n: usize, fill: T) -> KResult<Self> {
        let () = Self::FITS;
        if n == 0 {
            return Err(KernelError::InvalidArg);
        }
        let pages = n.checked_mul(core::mem::size_of::<T>()).ok_or(KernelError::InvalidArg)?.div_ceil(PAGE_SIZE);
        let first = alloc_contiguous(pages)?;
        let base = crate::addr::phys_to_virt(first.as_usize()) as *mut T;
        for i in 0..n {
            // SAFETY: `i < n` records fit in the `pages` frames just allocated, which are page aligned and ours alone.
            unsafe { base.add(i).write(fill) };
        }
        Ok(Self { first, pages, n, _of: core::marker::PhantomData })
    }

    pub fn as_slice(&self) -> &[T] {
        // SAFETY: `n` records, all written in `new`, in frames this value owns for as long as the borrow lasts.
        unsafe { core::slice::from_raw_parts(crate::addr::phys_to_virt(self.first.as_usize()) as *const T, self.n) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [T] {
        // SAFETY: as `as_slice`, and `&mut self` is the only way to the records.
        unsafe { core::slice::from_raw_parts_mut(crate::addr::phys_to_virt(self.first.as_usize()) as *mut T, self.n) }
    }
}

impl<T: Copy + 'static> Drop for FrameRecords<T> {
    fn drop(&mut self) {
        free_run(self.first, self.pages);
    }
}

/// Frames the boot reserved (`reserve_range`) and no longer needs. Never the frame table's own.
pub fn release_reserved(addr: PhysAddr, n: usize) {
    let r = if addr.as_usize() < RESERVED_FLOOR.load(Ordering::Relaxed) {
        Err(KernelError::InvalidArg)
    } else {
        give_run(addr, n, F_RESERVED)
    };
    if let Err(e) = r { bad_free(addr.as_usize(), n, e, Books::Kernel) }
}

fn give_run(addr: PhysAddr, n: usize, want: u32) -> KResult<()> {
    let phys = addr.as_usize();
    #[cfg(feature = "pt-pool")]
    if crate::ptpool::overlaps(phys, n.saturating_mul(PAGE_SIZE)) {
        return Err(KernelError::PermissionDenied);
    }
    if n == 0 || !addr.is_page_aligned() || phys < table().first().phys() {
        return Err(KernelError::InvalidArg);
    }
    let lo = Pfn::from_phys(phys);
    if want == F_ALLOCATED && range_has_retired(lo.0, n) {
        return (0..n).try_for_each(|i| try_free(Pfn(lo.0 + i), 0));
    }
    for i in 0..n {
        if let Err(e) = claim(Pfn(lo.0 + i), 0, want) {
            if i > 0 {
                unclaim(table().index(lo).expect("claimed"), i, want);
            }
            return Err(e);
        }
    }
    let t = table();
    let i0 = t.index(lo).expect("claimed");
    if want == F_ALLOCATED && zone_free_run(&t, i0, n) {
        return Ok(());
    }
    for i in i0..i0 + n {
        t.at(i).flags.store(F_FREE, Ordering::Relaxed);
    }
    BUDDY.release_range(&t, lo, Pfn(lo.0 + n));
    Ok(())
}

/// A page this kernel allocated. A refusal is reported by [`bad_free`].
pub fn free_page(addr: PhysAddr) {
    free_page_of(addr, Books::Kernel);
}

/// [`free_page`] of a frame that `books` name.
pub fn free_page_of(addr: PhysAddr, books: Books) {
    if let Err(e) = try_free_page(addr) { bad_free(addr.as_usize(), 1, e, books) }
}

#[must_use = "a refused free is a corrupt frame: `free_page` reports it"]
pub fn try_free_page(addr: PhysAddr) -> KResult<()> {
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
    try_free(Pfn::from_phys(phys), 0)
}

pub fn total_pages() -> usize {
    FRAME_COUNT.load(Ordering::Relaxed)
}

pub fn managed_range() -> (usize, usize) {
    (FIRST_PFN.load(Ordering::Relaxed) * PAGE_SIZE, FRAME_COUNT.load(Ordering::Relaxed) * PAGE_SIZE)
}

/// The physical range `[start, end)` of the frame descriptors, reserved for good.
pub fn descriptor_span() -> (usize, usize) {
    (crate::addr::virt_to_phys(DESCS.load(Ordering::Relaxed) as usize), RESERVED_FLOOR.load(Ordering::Relaxed))
}

/// Lists, every hart's cache and every zone free list. A zone's free frames count as free and stay out of the other types' reach.
pub fn free_pages() -> usize {
    let mut n = BUDDY.frozen_total(|lists| {
        let mut n = lists;
        if PCP_ON.load(Ordering::Relaxed) {
            // A refill is lists, chain, cache. A flush is cache, chain, lists. The lists' side is read with every node's operations held off, and the in-flight counts change under the lock of the node a frame moves through.
            // Ordered so a frame is in the cache or in flight, and for a few instructions in both, never in neither.
            if !cfg!(feature = "pmm-inflight-canary") { n += XFER_IN.load(Ordering::Acquire); }
            for c in PCP.iter() { n += c.len(); }
            fence(Ordering::Acquire);
            if !cfg!(feature = "pmm-inflight-canary") { n += XFER_OUT.load(Ordering::Relaxed); }
        }
        n
    });
    if zones_on() {
        for l in ZONE_LISTS.iter() { n += l.lock_irqsave().pooled(); }
    }
    n
}

/// Frames in the lists and the per-hart caches, read without a lock or a wait: for a caller that compares the number with a threshold. Zone free lists and frames in flight are not in it; [`free_pages`] is the exact one, for reports.
pub fn free_pages_hint() -> usize {
    let mut n = BUDDY.free_frames();
    if PCP_ON.load(Ordering::Relaxed) {
        for c in PCP.iter() { n += c.len(); }
    }
    n
}

/// The machine has no frame to give: the lists hold less than one refill of a CPU's cache. What another CPU's cache or a zone
/// holds is out of an allocation's reach, and [`free_pages`] counts it.
/// Mutant `floor-counts-zones`: a zone's free frames hide the shortage.
pub fn at_floor() -> bool {
    BUDDY.free_frames() < BATCH
}

pub fn used_pages() -> usize {
    total_pages() - free_pages()
}

/// Free blocks of exactly `order` in the lists (the caches are not blocks).
pub fn free_blocks(order: usize) -> usize {
    BUDDY.blocks(order)
}

/// Free blocks of `order` or larger: the aligned runs an allocation of that order can take whole.
pub fn free_blocks_from(order: usize) -> usize {
    BUDDY.blocks_from(order)
}

/// One bit per frame of an aligned block of at most `MASK_FRAMES`: the frames a caller names.
pub(crate) type FrameMask = [u64; MASK_FRAMES / 64];
pub(crate) const MASK_FRAMES: usize = 512;

#[inline]
pub(crate) fn mask_has(m: &FrameMask, i: usize) -> bool {
    m[i / 64] >> (i % 64) & 1 != 0
}

/// Takes the free frames of an aligned block off the free lists (they read `F_RESERVED`), so no allocation lands in it. The mask names exactly the frames this took: a frame that was reserved already is not among them.
pub(crate) fn isolate(base: Pfn, pages: usize) -> FrameMask {
    let mut took = [0u64; MASK_FRAMES / 64];
    if pages > MASK_FRAMES {
        return took;
    }
    BUDDY.carve(&table(), base, Pfn(base.0 + pages), |p| {
        let i = p.0 - base.0;
        took[i / 64] |= 1 << (i % 64);
    });
    took
}

/// Gives back the frames [`isolate`] took that are still reserved: only the ones the mask names.
pub(crate) fn unisolate(base: Pfn, pages: usize, took: &FrameMask) {
    let t = table();
    for i in 0..pages.min(MASK_FRAMES) {
        let pfn = base.0 + i;
        if mask_has(took, i) && t.get(Pfn(pfn)).is_some_and(|d| d.state() == F_RESERVED) {
            let _ = give_run(PhysAddr::new(pfn * PAGE_SIZE), 1, F_RESERVED);
        }
    }
}

/// A block whose every frame the caller names goes back as one: `took` are the frames [`isolate`] took (still `F_RESERVED`), `held` the frames the caller allocated and still holds (`F_ALLOCATED`). A frame that is neither, or whose state is not the one the caller expects, is another task's or another path's: the block is refused and nothing changes.
pub(crate) fn merge_held(base: Pfn, order: usize, took: &FrameMask, held: &FrameMask) -> KResult<()> {
    claim_held(base, order, took, held)?;
    let t = table();
    let i0 = t.index(base).expect("claimed");
    for i in i0..i0 + (1usize << order) {
        t.at(i).flags.store(F_FREE, Ordering::Relaxed);
    }
    BUDDY.release_range(&t, base, Pfn(base.0 + (1usize << order)));
    Ok(())
}

/// Every frame of the block is named and moves to `F_CACHED` in one compare-and-swap each, so a retirement that lands after the look finds the frame busy and the free below cannot overwrite it. One frame that is not as named gives every frame back its state and refuses the block.
pub(crate) fn claim_held(base: Pfn, order: usize, took: &FrameMask, held: &FrameMask) -> KResult<()> {
    let t = table();
    let n = 1usize << order;
    if order > MAX_ORDER || n > MASK_FRAMES || base.0 & (n - 1) != 0 {
        return Err(KernelError::NotAligned);
    }
    let Some(i0) = t.index(base) else { return Err(KernelError::InvalidArg) };
    if i0 + n > t.len() {
        return Err(KernelError::InvalidArg);
    }
    for i in 0..n {
        let d = t.at(i0 + i);
        let f = d.state();
        let named = if cfg!(feature = "compact-merge-any-canary") {
            f & (F_ALLOCATED | F_RESERVED) != 0
        } else {
            (mask_has(took, i) && f == F_RESERVED) || (mask_has(held, i) && f == F_ALLOCATED)
        };
        let claimed = named
            && f & (F_FREE | F_CACHED | F_PINNED) == 0
            && (cfg!(feature = "merge-held-late-store-canary")
                || d.flags.compare_exchange(f, F_CACHED, Ordering::AcqRel, Ordering::Relaxed).is_ok());
        if !claimed {
            for j in 0..i {
                let back = if mask_has(took, j) { F_RESERVED } else { F_ALLOCATED };
                let _ = t.at(i0 + j).flags.compare_exchange(F_CACHED, back, Ordering::Release, Ordering::Relaxed);
            }
            return Err(KernelError::InvalidArg);
        }
    }
    Ok(())
}

/// This hart's cache is flushed first. Another hart's cache is not touched. Frames in use stay.
pub fn reserve_range(start: usize, size: usize) {
    flush_local_cache();
    let lo = Pfn::from_phys(start);
    let hi = Pfn::from_phys(start.saturating_add(size).saturating_add(PAGE_SIZE - 1));
    BUDDY.carve(&table(), lo, hi, |_| {});
}

/// A cached frame is not free. `reserve_range` skips pages in use, so a range it reserved can still hold another owner's page.
pub fn range_is_free(start: usize, size: usize) -> bool {
    flush_local_cache();
    let t = table();
    let first = Pfn::from_phys(start);
    let pages = (size + PAGE_SIZE - 1) / PAGE_SIZE;
    let Some(off) = first.0.checked_sub(t.first().0) else { return false };
    if off.saturating_add(pages) > t.len() { return false; }
    (off..off + pages).all(|i| t.at(i).state() == F_FREE)
}

pub fn next_free_addr() -> usize {
    flush_local_cache();
    let t = table();
    match (0..t.len()).find(|&i| t.at(i).state() == F_FREE) {
        Some(i) => t.pfn(i).phys(),
        None => t.end().phys(),
    }
}

/// The first free frame can sit in a gap too small for the kernel heap.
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

/// Once, at boot, before anything can fragment them. A second call is `InvalidArg`. `pages == 0` succeeds.
pub fn reserve_dma_pool(pages: usize) -> KResult<PhysAddr> {
    if DMA_POOL_PAGES.load(Ordering::Acquire) != 0 {
        return Err(KernelError::InvalidArg);
    }
    if pages == 0 {
        return Ok(PhysAddr::new(0));
    }
    // A run is only found among the lists. Frames just freed sit in this hart's cache, so a refused candidate's neighbours would hide the next run.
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
        free_page(PhysAddr::new(base + i * PAGE_SIZE));
    }
}

pub fn dma_pool() -> (usize, usize) {
    (DMA_POOL_BASE.load(Ordering::Acquire), DMA_POOL_PAGES.load(Ordering::Acquire))
}

/// Blocks walked for a seed not seen yet. It folds the seed in, so the next call is 0.
#[cfg(feature = "ktest")]
pub fn ktest_unseen_seed_walk() -> usize {
    let before = BUDDY.rotation_steps();
    let next = BUDDY.seen().wrapping_add(2) | 1;
    BUDDY.observe(&table(), next);
    BUDDY.rotation_steps() - before
}

/// Armed on one hart. Each tick there allocates and frees one order-1 block, past the per-hart cache.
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

    pub fn from_tick() {
        // percpu-hint: the timer interrupt: interrupts are off
        if HART.load(Ordering::Acquire) != azos_arch::Cpu::hart_id(&azos_arch::ARCH) { return; }
        match super::alloc(1, super::ANY_COLOUR, super::ANY_NODE) {
            Some(p) => {
                super::free(p, 1);
                OK.fetch_add(1, Ordering::Relaxed);
            }
            None => { DRY.fetch_add(1, Ordering::Relaxed); }
        }
    }
}
