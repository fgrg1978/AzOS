// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The slot word decides, never the PTE. The pool entry stays until the restored frame is installed, then drops by generation. The pool lock is a leaf: never under a space lock or `RESVS`, and above the page allocator.
//! `mmap` and `brk` charge every reserved page up front. A restore cannot be refused. A slot-word chunk past the inline slots is the one charge a fault may be refused. The superpage lock is held across the allocator only for the promotion's page-table swap. `munmap` drops the mapping before the sweep. No path holds two spaces' locks.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use azos_arch::ARCH;
use azos_arch_api::{MemType, Mmu, PagePerms, PAGE_SIZE};
use azos_common::error::{KResult, KernelError};
use azos_sync::SpinLock;

use crate::addr::{self, PhysAddr};
use crate::aging;
use crate::anon_obj::{self, Spare};
use crate::aspace::Space;
pub use crate::aspace::{MmHeld, MmLock, SpaceRef};
pub use crate::mapping::{Backing, LeaseOp, MapError, MapSet, Mapping, NO_LEASE};
use crate::slot::{self, PageMarker, Resolve, SlotWords};
// Core-only, so a host suite can `#[path]` this sibling.
#[path = "page_backing.rs"]
mod page_backing;
pub use page_backing::{fill_page, valid_len, write_back_page, PageBacking, PageIoError, PageKey, PAGE_KEY_LEN};
use crate::resv::{self, Claim, Filled, ResvTable};
use crate::zpool::{self, Fetched, Lookup, Packed, Reclaimee};
use crate::swap;
use crate::swap_extents;
use crate::memobj::{ObjLook, self, MemObjError, PagedError};
use crate::pmm::{self, NewFrames};
use crate::vmm;

pub const DEMAND_PAGING: bool = azos_limits::MM_DEMAND_PAGING;
pub const PRECOMMIT_RT: bool = azos_limits::MM_PRECOMMIT_RT;
/// Is a program's memory taken whole when it is given, so that no later touch faults? The other programs' is taken page by page.
pub const fn taken_whole(locked: bool, realtime: bool) -> bool {
    !DEMAND_PAGING || locked || (PRECOMMIT_RT && realtime)
}
pub const STACK_ON_DEMAND: bool = azos_limits::MM_STACK_ON_DEMAND;
/// Is a program's stack below its top page taken page by page? A real-time program's never is, whatever `MM_PRECOMMIT_RT` says.
pub const fn stack_on_demand(locked: bool, realtime: bool) -> bool {
    STACK_ON_DEMAND && DEMAND_PAGING && !locked && !realtime
}
/// 64 MiB. One `mmap` may not promise more, slot chunks and page tables included.
pub const MAX_MAP_BYTES: usize = 64 * 1024 * 1024;
pub const MAPPINGS_PER_SPACE: usize = azos_limits::MM_REGIONS_PER_SPACE as usize;

#[derive(Clone, Copy, Debug)]
pub struct PageRequest {
    pub obj: usize,
    pub page: usize,
    pub write: bool,
    pub space: usize,
    pub va: usize,
    /// Kind and generation of a pool entry, when the slot held a marker.
    pub stored: Option<(PageMarker, u32)>,
}

#[derive(Clone, Copy, Debug)]
pub enum Supply {
    /// Owned by the caller from here.
    Frame(PhysAddr),
    /// Drop `gen` with `zpool_release` after install, not before. `owner` is the Domain to charge.
    Restored(PhysAddr, u32, usize),
    /// No in-kernel pager returns this.
    Pending,
    /// Another thread restored it. Nothing to install.
    Raced,
}

/// `supply` runs in the fault with no lock held.
pub trait Pager {
    fn supply(&self, req: &PageRequest) -> KResult<Supply>;
}

fn file_err(e: PagedError) -> KernelError {
    match e {
        PagedError::Io(_) => KernelError::IoError,
        PagedError::Obj(MemObjError::NoMem) => KernelError::OutOfMemory,
        PagedError::Obj(MemObjError::Busy) => KernelError::Busy,
        PagedError::Obj(_) => KernelError::NotMapped,
    }
}

pub struct AnonPager;

impl Pager for AnonPager {
    #[inline]
    fn supply(&self, req: &PageRequest) -> KResult<Supply> {
        if let Some((kind, gen)) = req.stored {
            // The marker names a copy: it is restored, or the fault says why
            // not. A copy another thread restored first is no zero page.
            return match zpool_restore(req.space, req.va, kind, gen)? {
                Some((f, gen, owner)) => Ok(Supply::Restored(f, gen, owner)),
                None => Ok(Supply::Raced),
            };
        }
        // `alloc_page` zero-fills, and that is the only zero: a task must
        // never see a previous owner's bytes.
        match pmm::alloc_page() {
            // The allocator ran dry: reservations hold frames no page uses
            // yet. Give one back and ask again.
            Err(KernelError::OutOfMemory) if resv::ENABLED && reclaim_reservation() => {
                Ok(Supply::Frame(pmm::alloc_page()?))
            }
            r => Ok(Supply::Frame(r?)),
        }
    }
}

/// Segments are page-allocator frames, taken and returned under the pool's
/// lock (so the allocator's lock is below it).
struct PmmBacking;

impl zpool::Backing for PmmBacking {
    /// Not zeroed: the pool reads a segment only below the bytes it has written.
    fn alloc(&self, bytes: usize) -> Option<&'static mut [u8]> {
        NewFrames::run(bytes / PAGE_SIZE, PAGE_SIZE).ok().map(NewFrames::leak)
    }

    fn free(&self, seg: &'static mut [u8]) {
        pmm::free_bytes(seg);
    }
}

type KernelPool = zpool::Pool<
    PmmBacking,
    { zpool::ENTRIES },
    { zpool::SLOTS },
    { zpool::SEGMENTS },
    { zpool::OWNERS },
    { zpool::SEGMENT_BYTES },
    { zpool::DEFAULT_QUOTA },
    { zpool::SWAP_SEGMENTS },
    { zpool::SWAP_OWNERS },
    { zpool::SWAP_DEFAULT_QUOTA },
>;


static ZPOOL: SpinLock<KernelPool> = SpinLock::new(KernelPool::new(PmmBacking));

static ZCODEC: SpinLock<Option<zpool::Codec>> = SpinLock::new(None);
/// Read without the lock. While it is zero those paths cost one load.
static ZSTORED: AtomicUsize = AtomicUsize::new(0);
/// Pages out of their table and not in the pool yet.
static RECLAIMING: AtomicU32 = AtomicU32::new(0);
/// Read before the slot. An end between the two cannot be missed.
static MARKER_SEQ: AtomicU32 = AtomicU32::new(0);

static MARKER_WAIT: azos_sync::waitqueue::WaitQueue = azos_sync::waitqueue::WaitQueue::new();
/// Only that store's end replaces the marker.
static TICKET: AtomicU32 = AtomicU32::new(1);
azos_common::ro_hook! {
    /// Charges the Domain in a slot for the page a fault restored, once it is
    /// installed. Called with the pool's lock held (see [`set_restore_hook`]).
    static RESTORE_HOOK: fn(usize) -> bool;
}

/// `mm` cannot name the scheduler. Unset, a restore charges nothing. `f` answers whether a Domain was charged.
pub fn set_restore_hook(f: fn(usize) -> bool) {
    RESTORE_HOOK.set(f);
}

azos_common::ro_hook! {
    /// The lease of a private file mapping: asked whether it lives, told when a mapping takes or drops a hold on it (see [`set_private_lease_hook`]).
    static PRIVATE_LEASE_HOOK: fn(u32, LeaseOp) -> bool;
}

/// `mm` cannot name the capability layer. Unset, a leased mapping reads nothing from the cache.
pub fn set_private_lease_hook(f: fn(u32, LeaseOp) -> bool) {
    PRIVATE_LEASE_HOOK.set(f);
}

#[cfg(not(target_os = "none"))]
pub fn __clear_private_lease_hook_for_tests() {
    PRIVATE_LEASE_HOOK.clear_for_tests();
}

fn lease_alive(lease: u32) -> bool {
    lease == NO_LEASE || cfg!(feature = "file-private-lease-ignored-canary") || PRIVATE_LEASE_HOOK.get().is_some_and(|f| f(lease, LeaseOp::Alive))
}

/// A mapping record that names `lease` appears (`Take`) or goes away with its space (`Drop`).
fn lease_hold(lease: u32, op: LeaseOp) {
    if lease != NO_LEASE {
        if let Some(f) = PRIVATE_LEASE_HOOK.get() {
            f(lease, op);
        }
    }
}

azos_common::ro_hook! {
    /// What a restore does once its charge is made (for a shared object's page
    /// the object's hold makes it): back off a Domain at its limit.
    static RESTORE_WAIT_HOOK: fn(usize);
}


pub fn set_restore_wait_hook(f: fn(usize)) {
    RESTORE_WAIT_HOOK.set(f);
}

fn restore_wait(owner: usize) {
    if let Some(f) = RESTORE_WAIT_HOOK.get() {
        f(owner);
    }
}

fn restore_hook(owner: usize) -> bool {
    RESTORE_HOOK.get().is_some_and(|f| f(owner))
}


pub(crate) fn store_ended() {
    MARKER_SEQ.fetch_add(1, Ordering::AcqRel);
    MARKER_WAIT.wake_all();
}


fn with_pool<R>(f: impl FnOnce(&mut KernelPool) -> R) -> R {
    let mut p = ZPOOL.lock();
    let r = f(&mut p);
    ZSTORED.store(p.len(), Ordering::Relaxed);
    r
}


pub fn zpool_stats() -> zpool::Stats {
    let empty = zpool::Stats { entries: 0, blobs: 0, segments: 0, swapped: 0, live_bytes: 0, resident_bytes: 0 };
    if !zpool::ENABLED || ZSTORED.load(Ordering::Relaxed) == 0 {
        return empty;
    }
    with_pool(|p| p.stats())
}

/// Pages of the Domain in table slot `owner` that are in the pool or on swap.
pub fn stored_pages(owner: usize) -> u32 {
    if !zpool::ENABLED || ZSTORED.load(Ordering::Relaxed) == 0 {
        return 0;
    }
    with_pool(|p| p.pages_of(owner))
}

// Full segments go to the swap partition. The sleeping mutex covers seal, open
// and a counter only, always before the pool spinlock and never across the
// device. Two steps of a kind do not overlap: the second sees `Busy`.

type KernelSwap = swap::Swap<'static, { zpool::SWAP_SEGMENTS }, { zpool::SEGMENT_BYTES }>;

struct SwapState(Option<KernelSwap>);

// SAFETY: the one member that is not `Send` is the `&'static dyn SwapDev`,
// the kernel's block-queue device: a zero-sized value over the block layer's
// free functions, which any hart may call (they take the queue's own lock).
unsafe impl Send for SwapState {}

static SWAP: azos_sync::kmutex::Mutex<SwapState> = azos_sync::kmutex::Mutex::new(SwapState(None));
/// Callers ask this and never take the mutex when swap is not there.
static SWAP_ON: AtomicBool = AtomicBool::new(false);


pub fn swap_on() -> bool {
    SWAP_ON.load(Ordering::Acquire)
}

static SWAP_STEPS: AtomicU32 = AtomicU32::new(0);
static SWAP_WAIT: azos_sync::waitqueue::WaitQueue = azos_sync::waitqueue::WaitQueue::new();


struct PoolLock;

impl swap::Locked<KernelPool> for PoolLock {
    fn with<R>(&self, f: impl FnOnce(&mut KernelPool) -> R) -> R {
        with_pool(f)
    }
}

/// A step's end rings the faults that were told `Busy`.
struct SwapLock;

impl swap::Locked<KernelSwap> for SwapLock {
    fn with<R>(&self, f: impl FnOnce(&mut KernelSwap) -> R) -> R {
        let mut st = SWAP.lock();
        f(st.0.as_mut().expect("swap attached before the first step"))
    }

    fn step_end(&self) {
        SWAP_STEPS.fetch_add(1, Ordering::AcqRel);
        SWAP_WAIT.wake_all();
    }
}

/// Once at boot, before the first task: the slots of the area. An error leaves swap off, and says why.
pub fn swap_attach(
    dev: &'static dyn swap::SwapDev, area_sectors: u64, key: &[u8; 32], policy: swap::Policy,
) -> Result<usize, swap_extents::AttachError> {
    use swap_extents::AttachError;
    if !zpool::SWAP {
        return Err(AttachError::Off);
    }
    let slots = swap::slots_for(area_sectors, zpool::SEGMENT_BYTES, zpool::SWAP_SEGMENTS);
    if slots == 0 {
        return Err(AttachError::Empty);
    }
    let reader = reader().ok_or(AttachError::NoMemory)?;
    let mut st = SWAP.lock();
    if st.0.is_some() {
        drop(st);
        zpool::Backing::free(&PmmBacking, reader);
        return Err(AttachError::Busy);
    }
    // Before the pool takes the slots: an area with no memory for its records leaves nothing to undo.
    let Some(mut area) = swap::Swap::new(dev, policy, key) else {
        drop(st);
        zpool::Backing::free(&PmmBacking, reader);
        return Err(AttachError::NoMemory);
    };
    if !with_pool(|p| p.swap_attach(slots)) {
        drop(st);
        zpool::Backing::free(&PmmBacking, reader);
        return Err(AttachError::Busy);
    }
    let _ = area.set_reader(Some(reader));
    st.0 = Some(area);
    SWAP_ON.store(true, Ordering::Release);
    Ok(slots)
}

/// The buffer an attached area keeps for [`swap::swap_read`].
fn reader() -> Option<&'static mut [u8]> {
    zpool::Backing::alloc(&PmmBacking, zpool::SEGMENT_BYTES)
}

/// The area has `new` for its buffer, or none; the one it had goes back to the allocator.
fn change_reader(new: Option<&'static mut [u8]>) {
    let old = SWAP.lock().0.as_mut().and_then(|s| s.set_reader(new));
    if let Some(buf) = old {
        zpool::Backing::free(&PmmBacking, buf);
    }
}

/// Attach the extents an azvol mount handed over, the boot's one caller. The key is drawn here, once per attach: a re-attach after [`swap_detach_extents`] restarts the nonce, so a key from an earlier attach would repeat every counter block.
pub fn swap_attach_extents<const N: usize, I: swap_extents::RunIo + 'static>(
    grant: Option<&swap_extents::Grant>,
    ext: &dyn swap_extents::Extents,
    area: &'static swap_extents::RunsDev<N, I>,
    draw: fn(&mut [u8; 32]) -> bool,
    policy: swap::Policy,
) -> Result<usize, swap_extents::AttachError> {
    use swap_extents::AttachError;
    if !zpool::SWAP {
        return Err(AttachError::Off);
    }
    if swap_on() {
        return Err(AttachError::Busy);
    }
    let sectors = swap_extents::load(grant, ext, area)?;
    let Some(reader) = reader() else {
        area.clear();
        return Err(AttachError::NoMemory);
    };
    let first = SWAP.lock().0.is_none();
    let r = if first {
        let mut key = [0u8; 32];
        if !draw(&mut key) {
            area.clear();
            zpool::Backing::free(&PmmBacking, reader);
            return Err(AttachError::NoKey);
        }
        let slots = swap::slots_for(sectors, zpool::SEGMENT_BYTES, zpool::SWAP_SEGMENTS);
        let r = match swap::Swap::new(area, policy, &key) {
            None => Err(AttachError::NoMemory),
            Some(made) if slots != 0 && with_pool(|p| p.swap_attach(slots)) => {
                SWAP.lock().0 = Some(made);
                Ok(slots)
            }
            Some(_) => Err(AttachError::Busy),
        };
        azos_crypto::ct::secure_zero(&mut key);
        r
    } else {
        swap::swap_reattach(&PoolLock, &SwapLock, area, sectors, &|k| draw(k)).map_err(|()| AttachError::Busy)
    };
    match r {
        Ok(_) => {
            change_reader(Some(reader));
            SWAP_ON.store(true, Ordering::Release);
        }
        Err(_) => {
            area.clear();
            zpool::Backing::free(&PmmBacking, reader);
        }
    }
    r
}

/// Give the extents back. Segments in flight end first (`idle` runs between looks and says whether to look again), then `release` runs. `Err(InUse)`: a segment is parked in the area; no step was stopped, or the writing steps stopped for the wait are on again.
pub fn swap_detach_extents<const N: usize, I: swap_extents::RunIo>(
    area: &swap_extents::RunsDev<N, I>,
    idle: &dyn Fn() -> bool,
    release: &dyn Fn(),
) -> Result<(), swap::DetachError> {
    if !zpool::SWAP || SWAP.lock().0.is_none() {
        return Err(swap::DetachError::NotAttached);
    }
    swap::swap_detach(&PoolLock, &SwapLock, idle, &|| {
        SWAP_ON.store(false, Ordering::Release);
        change_reader(None);
        area.clear();
        release();
    })
}

/// A suspend is taking the swap device down: no step touches it from here until [`swap_release`], and the ones on it have ended (`idle` runs between looks and says whether to look again). `false`: `idle` gave up and swap is not held.
pub fn swap_hold(idle: &dyn Fn() -> bool) -> bool {
    if !zpool::SWAP || SWAP.lock().0.is_none() {
        return true;
    }
    swap::swap_hold(&SwapLock, idle)
}

/// The device is back: the page-ins that waited go on.
pub fn swap_release() {
    if zpool::SWAP && SWAP.lock().0.is_some() {
        swap::swap_release(&SwapLock);
    }
}

/// `Err(Busy)` leaves the pool untouched. The device wait holds no lock.
fn swap_out(rt_hart: bool, max_segments: u32, done: &dyn Fn() -> bool) -> Result<swap::SwapRecord, swap::SwapError> {
    if rt_hart {
        return Err(swap::SwapError::RtHart);
    }
    if !SWAP_ON.load(Ordering::Acquire) {
        return Err(zpool::Error::NoSwap.into());
    }
    swap::swap_out_storm(&PoolLock, &SwapLock, &PmmBacking, rt_hart, max_segments, done)
}

/// Always `false` with swap off or on a real-time hart.
pub fn swap_segment(rt_hart: bool) -> bool {
    if !zpool::SWAP || !swap_out(rt_hart, 1, &|| false).is_ok_and(|r| r.paid()) {
        return false;
    }
    mark_swapped();
    true
}

/// `false` with swap off, on a partition, or while the area is in use.
pub fn swap_trim() -> bool {
    zpool::SWAP && SWAP_ON.load(Ordering::Acquire) && swap::swap_trim(&PoolLock, &SwapLock).is_some()
}

/// The pool lock is never held across a page-table write, so a moving entry can be missed.
fn mark_swapped() {
    let mut buf = [zpool::Stored { obj: 0, page: 0, gen: 0 }; 32];
    let mut at = 0;
    loop {
        let (n, next) = with_pool(|p| p.parked_from(at, &mut buf));
        for st in buf[..n].iter().filter(|st| memobj::container_ident(st.obj).is_none()) {
            retag(st.obj as usize, st.page as usize * PAGE_SIZE, PageMarker::Compressed, PageMarker::Swapped, st.gen);
        }
        match next {
            Some(i) => at = i,
            None => return,
        }
    }
}


fn retag(key: usize, va: usize, from: PageMarker, to: PageMarker, gen: u32) -> bool {
    // SAFETY: a pool entry's container is a space's key (`zkey`).
    let Some((_, sp)) = (unsafe { SpaceRef::of_key(key) }) else { return false };
    anon_slot(&sp, va).is_some_and(|slot| {
        slot.compare_exchange(slot::marker(from, gen), slot::marker(to, gen), Ordering::AcqRel, Ordering::Acquire).is_ok()
    })
}

/// Bring back the segment holding the page `(obj, pg)`, if swap has it. `true`:
/// there is no room for it, and the page has to be read out of it
/// ([`swap_read_page`]). A failure is the faulting task's: the page is not
/// replaced by zeros. A step of the same kind in flight (`Busy`) is waited for,
/// with no lock held, on the count of steps that have ended: it cannot be missed
/// (the count is read before the attempt, and the sleep tests it). A page-in
/// that meets a running detach (`Busy`) waits the same way: it is never failed
/// for it.
fn swap_bring_in(obj: u64, pg: u64) -> KResult<bool> {
    if !zpool::SWAP {
        return Ok(false);
    }
    loop {
        let seen = SWAP_STEPS.load(Ordering::Acquire);
        let Some(sw) = with_pool(|p| p.swapped(obj, pg)) else { return Ok(false) };
        segment_found_out();
        // An area goes with no segment left on it: this one came back since the look, and the read asks the pool first.
        if !SWAP_ON.load(Ordering::Acquire) {
            return Ok(true);
        }
        segment_found_out();
        match swap::swap_in(&PoolLock, &SwapLock, &PmmBacking, &sw) {
            Err(swap::SwapError::Busy) => swap_step_wait(seen),
            Ok(()) => return Ok(false),
            // Canary `swap-fault-dies-when-full-canary`: the program ends for its own page.
            Err(e) if e.page_is_there() && !cfg!(feature = "swap-fault-dies-when-full-canary") => return Ok(true),
            Err(_) => return Err(KernelError::IoError),
        }
    }
}

/// Sleep until a swap step ends after the count was `seen`.
fn swap_step_wait(seen: u32) {
    SWAP_WAIT.wait_if_for(azos_sync::waitstat::Site::PagerSwap, || SWAP_STEPS.load(Ordering::Acquire) == seen);
}

/// The compressed bytes of the page `(obj, pg)` into `out`, from the pool or straight from its segment on swap, which stays
/// there: it needs room in neither. Never [`Lookup::Parked`]. A step in flight is waited for as in [`swap_bring_in`].
fn swap_read_page(obj: u64, pg: u64, gen: Option<u32>, out: &mut [u8]) -> KResult<Lookup> {
    loop {
        let seen = SWAP_STEPS.load(Ordering::Acquire);
        let here = with_pool(|p| zpool_look(p, obj, pg, gen, out));
        if !matches!(here, Lookup::Parked) {
            return Ok(here);
        }
        let Some(sw) = with_pool(|p| p.swapped(obj, pg)) else { continue };
        segment_found_out();
        match swap::swap_read(&PoolLock, &SwapLock, &sw, |p: &KernelPool, img: &[u8]| p.fetch_parked(&sw, img, obj, pg, gen, out)) {
            // It moved meanwhile.
            Ok(None | Some(Lookup::Parked)) => {}
            Ok(Some(found)) => return Ok(found),
            Err(swap::SwapError::Busy) => swap_step_wait(seen),
            // The segment may have come back, and the area gone, since the look.
            Err(_) => {
                return match with_pool(|p| zpool_look(p, obj, pg, gen, out)) {
                    Lookup::Parked => Err(KernelError::IoError),
                    here => Ok(here),
                }
            }
        }
    }
}

/// Host suites only: run at each point where a fault that found its page's segment on swap goes on to the area, with no lock held.
#[cfg(not(target_os = "none"))]
static FOUND_OUT_HOOK: SpinLock<Option<fn()>> = SpinLock::new(None);

#[cfg(not(target_os = "none"))]
pub fn shim_set_found_out_hook(hook: Option<fn()>) {
    *FOUND_OUT_HOOK.lock() = hook;
}

#[cfg(not(target_os = "none"))]
fn segment_found_out() {
    let hook = *FOUND_OUT_HOOK.lock();
    if let Some(h) = hook {
        h();
    }
}

#[cfg(target_os = "none")]
#[inline(always)]
fn segment_found_out() {}

/// `gen`: the entry a marker names, or whatever is stored for the page's only mover.
fn zpool_look(p: &KernelPool, obj: u64, pg: u64, gen: Option<u32>, out: &mut [u8]) -> Lookup {
    match gen {
        Some(g) => p.fetch_named(obj, pg, g, out),
        None => p.fetch_current(obj, pg, out),
    }
}

/// A page's name in the pool: the container is the address space's key
/// ([`SpaceRef::key`]: a private object has that one mapper), the page its
/// virtual page number.
#[inline]
fn zkey(space: usize, va: usize) -> (u64, u64) {
    (space as u64, (va / PAGE_SIZE) as u64)
}

/// Make the boot key from the entropy pool on first use, and keep it in RAM
/// only. `NoKey` while the pool is unseeded: nothing is stored without it.
fn init_codec() -> Result<(), zpool::Error> {
    if ZCODEC.lock().is_some() {
        return Ok(());
    }
    let mut key = [0u8; 16];
    // The entropy pool's own lock does not keep preemption off (its crate
    // cannot use `azos_sync`), so the caller does.
    let seeded = {
        let _cs = azos_sync::critical_section();
        azos_crypto::entropy::fill(&mut key)
    };
    if seeded {
        let mut slot = ZCODEC.lock();
        // A thread that got here first keeps its key; this one's is dropped.
        if slot.is_none() {
            *slot = Some(zpool::Codec::new(&key, zpool::MAX_RATIO_PCT));
        }
    }
    azos_crypto::ct::secure_zero(&mut key);
    if seeded { Ok(()) } else { Err(zpool::Error::NoKey) }
}

/// Run `f` on the codec under its lock: the key is never copied out (a stack
/// copy would outlive the call, unzeroed). A leaf lock: `f` takes none.
fn with_codec<R>(f: impl FnOnce(&zpool::Codec) -> R) -> Result<R, zpool::Error> {
    init_codec()?;
    ZCODEC.lock().as_ref().map(f).ok_or(zpool::Error::NoKey)
}

/// Compress `frame` into the pool, charged to Domain slot `owner`. The caller
/// keeps the page unreachable until this returns, or a fault could install a
/// zero page. `Ok((bytes, gen))`; the caller publishes the marker. `Full` does
/// not write swap. The range must still be reserved.
fn zpool_store(owner: usize, space: usize, va: usize, frame: PhysAddr) -> Result<(usize, u32), zpool::Error> {
    let (obj, pg) = zkey(space, va);
    zpool_store_at(owner, obj, pg, frame)
}

/// [`zpool_store`] for the page the pool names `(obj, pg)`.
fn zpool_store_at(owner: usize, obj: u64, pg: u64, frame: PhysAddr) -> Result<(usize, u32), zpool::Error> {
    if !zpool::ENABLED {
        return Err(zpool::Error::Disabled);
    }
    init_codec()?;
    // The staging page: `pack` writes what is read of it.
    let mut scratch = NewFrames::one().map_err(|_| zpool::Error::Full)?;
    let buf = scratch.bytes();
    // The frame is out of the table and shot down (above), so no thread writes it.
    let packed = pmm::with_frame_read(frame.as_usize(), |page| with_codec(|c| c.pack(page, buf))).unwrap_or(Err(zpool::Error::BadPageSize));
    let r = packed.and_then(|r| r).and_then(|packed| match packed {
        Packed::Skip => Err(zpool::Error::Incompressible),
        Packed::Fill(w) => with_pool(|p| p.insert_fill(owner, obj, pg, w).map(|()| (0, p.gen_of(obj, pg)))),
        Packed::Blob { len, nonce } => {
            with_pool(|p| p.insert_blob(owner, obj, pg, nonce, &buf[..len]).map(|()| (len + 8, p.gen_of(obj, pg))))
        }
    });
    // The staging page holds ciphertext, except after a skip: the coder wrote
    // part of the plaintext stream before giving up.
    if r == Err(zpool::Error::Incompressible) {
        scratch.zero();
    }
    drop(scratch);
    // The entry was just inserted under the lock, by the only thread that
    // stores this key: it is there.
    r.and_then(|(n, gen)| gen.map(|g| (n, g)).ok_or(zpool::Error::Corrupt))
}

/// A fresh frame for the pool entry `kind`/`gen` names, or `None` if another
/// thread already restored it. The entry stays until [`zpool_release`] after
/// install. Frames are taken before the pool lock; decrypt runs after it
/// drops. Two frames (page and staging); if the allocator cannot give both,
/// the fault fails. A page-in cannot reserve first.
fn zpool_restore(space: usize, va: usize, kind: PageMarker, gen: u32) -> KResult<Option<(PhysAddr, u32, usize)>> {
    let (obj, pg) = zkey(space, va);
    zpool_restore_at(obj, pg, kind, Some(gen))
}

/// [`zpool_restore`] for the page the pool names `(obj, pg)`; `gen` is the
/// entry's generation when a marker names one, `None` when the caller is the
/// page's only mover.
fn zpool_restore_at(obj: u64, pg: u64, kind: PageMarker, gen: Option<u32>) -> KResult<Option<(PhysAddr, u32, usize)>> {
    // The segment that was brought back can be written out again by a storm
    // before this fault fetches its page: ask again, never take "gone" for
    // "zero". The last round reads the page out of the segment, which no storm
    // can take from it.
    let mut kind = kind;
    for round in 0..RESTORE_ROUNDS {
        match zpool_restore_once(obj, pg, kind, gen, round + 1 == RESTORE_ROUNDS)? {
            Restored::Again => kind = PageMarker::Swapped,
            Restored::Gone => return Ok(None),
            Restored::Page(f, gen, owner) => return Ok(Some((f, gen, owner))),
        }
    }
    Err(KernelError::IoError)
}

/// Times a restore looks for its page before it gives up.
const RESTORE_ROUNDS: u32 = 4;

enum Restored {
    Gone,
    /// The frame, the entry's generation, and the Domain slot it is charged to.
    Page(PhysAddr, u32, usize),
    /// The page's segment is (or went) out to swap: bring it in and ask again.
    Again,
}

/// `last`: the segment stays out, and the page alone is read.
fn zpool_restore_once(obj: u64, pg: u64, kind: PageMarker, gen: Option<u32>, last: bool) -> KResult<Restored> {
    if !zpool::ENABLED {
        // A marker with no pool behind it: nothing in this build writes one.
        return Err(KernelError::InvalidArg);
    }
    // A `Swapped` marker says the entry's segment is out: no look at the pool
    // first, straight to the swap step.
    let alone = zpool::SWAP && kind == PageMarker::Swapped && (last || swap_bring_in(obj, pg)?);
    let alloc = || match NewFrames::one() {
        // The allocator ran dry: reservations hold frames no page uses yet.
        Err(KernelError::OutOfMemory) if resv::ENABLED && reclaim_reservation() => NewFrames::one(),
        r => r,
    };
    // Every byte of the page is written below before it is returned.
    let (mut dst, mut scratch) = (alloc()?, alloc()?);
    let (page, buf) = (dst.bytes(), scratch.bytes());
    let found = if alone { swap_read_page(obj, pg, gen, buf)? } else { with_pool(|p| zpool_look(p, obj, pg, gen, buf)) };
    let restored = match found {
        Lookup::Page(Fetched::Fill(w), g, o) => {
            zpool::fill_page(w, page);
            Ok(Some((g, o)))
        }
        Lookup::Page(Fetched::Blob { len, nonce }, g, o) => {
            let r = with_codec(|c| c.unpack(nonce, len, buf, page)).and_then(|r| r);
            if cfg!(feature = "restore-flip-canary") {
                page[0] ^= 1;
            }
            // The decrypted stream is the page in another form.
            scratch.zero();
            r.map(|()| Some((g, o)))
        }
        // Its segment is out in swap (a storm took it since the marker was
        // written, or since the segment was brought back), or the entry is
        // gone (the thread that installed it removed it): `None`, and the
        // pool says which below.
        Lookup::Parked | Lookup::Gone => Ok(None),
        Lookup::Wrong => Err(zpool::Error::Corrupt),
    };
    drop(scratch);
    match restored {
        Ok(Some((g, o))) => Ok(Restored::Page(dst.hand_over(), g, o as usize)),
        Ok(None) => {
            drop(dst);
            Ok(if zpool::SWAP && with_pool(|p| p.swapped(obj, pg)).is_some() { Restored::Again } else { Restored::Gone })
        }
        Err(_) => {
            // A pool entry that does not decode, or is not the one the marker
            // names: the page is lost, and the task that touched it dies as it
            // does for any unresolved fault.
            Err(KernelError::InvalidArg)
        }
    }
}

/// The restored frame of the page at `va` is installed: drop the compressed
/// copy `gen` named. Keyed to that copy, not to the address: if the reclaimer
/// already stored the installed frame again, the new copy is the page's only
/// one and stays. The frame is charged in the same hold of the pool's lock, which
/// [`payer_joins`] takes too: to the Domain that pays now, not the `owner` the pool named before the install.
fn zpool_release(space: SpaceRef, va: usize, gen: u32, owner: usize) {
    let (obj, pg) = zkey(space.key(), va);
    let (payer, own) = with_pool(|p| {
        let payer = p.take_back(obj, pg, gen).unwrap_or_else(|| p.payer_now(owner));
        (payer, restore_hook(payer))
    });
    if own {
        space.bill_restored();
    }
    restore_wait(payer);
}

/// Index entries one hold of the pool's lock looks at in [`take_over_pages`].
const TAKE_OVER_STEP: usize = 64;

/// The last task of the Domain in slot `from` joins the one in slot `to`: `join` moves it. A page that comes back is charged to
/// `from` before the move or to `to` after it. [`take_over_pages`] must follow before `from` is another Domain's.
/// The caller holds no lock of this module, and no storm of `from` runs.
pub fn payer_joins<R>(from: usize, to: usize, join: impl FnOnce() -> R) -> R {
    if !zpool::ENABLED {
        return join();
    }
    with_pool(|p| {
        p.payer_leaves(from, to);
        join()
    })
}

/// The stored pages of the Domain that left ([`payer_joins`]) go into the ledgers of the one it joined, a few in each hold of the
/// pool's lock. With none stored it is one look.
pub fn take_over_pages() {
    let mut at = Some(0).filter(|_| zpool::ENABLED);
    while let Some(i) = at {
        at = with_pool(|p| p.take_over(i, TAKE_OVER_STEP));
    }
}

/// Host suites only: how many stores and bookings have ended ([`MARKER_SEQ`]).
#[cfg(not(target_os = "none"))]
pub fn shim_marker_seq() -> u32 {
    MARKER_SEQ.load(Ordering::Acquire)
}

/// Host suites only: the pool starts empty again, with no swap area. A test's arena is given back
/// whole between tests (`shim_reset`), frames of the pool's retained segment
/// with it, so the pool must not keep a pointer into them.
#[cfg(not(target_os = "none"))]
pub fn shim_forget_pool() {
    SWAP_ON.store(false, Ordering::Release);
    SWAP.lock().0 = None;
    let mut p = ZPOOL.lock();
    // The segment's frames are the arena's again: nothing to give back.
    core::mem::forget(core::mem::replace(&mut *p, KernelPool::new(PmmBacking)));
    ZSTORED.store(0, Ordering::Relaxed);
}

/// Every page the pool holds for the container `container` goes (a shared
/// object ended, [`memobj::pool_container`]).
pub(crate) fn forget_object(container: u64) {
    if !zpool::ENABLED || ZSTORED.load(Ordering::Relaxed) == 0 {
        return;
    }
    with_pool(|p| p.remove_obj(container));
}

/// The object's pages in the pool or on swap count for no Domain from now on: who paid for them stopped.
pub(crate) fn disown_object(container: u64) {
    if zpool::ENABLED && ZSTORED.load(Ordering::Relaxed) != 0 {
        with_pool(|p| p.disown_obj(container));
    }
}

/// The pages of `[s, e)` stop existing (`munmap`, `mprotect(PROT_NONE)`).
fn zpool_discard(space: usize, s: usize, e: usize) {
    if !zpool::ENABLED || ZSTORED.load(Ordering::Relaxed) == 0 {
        return;
    }
    let (obj, lo) = zkey(space, s);
    let (_, hi) = zkey(space, e.saturating_add(PAGE_SIZE - 1));
    with_pool(|p| p.remove_range(obj, lo, hi));
}

/// Every page of the address space whose key is `space` goes (it ends).
fn zpool_forget(space: usize) {
    forget_object(space as u64);
}

/// The child of a fork gets the parent's compressed pages (shared, not copied),
/// each charged to the Domain that holds the parent's. `Err`: the pool had no
/// room or the quota refused, and the child has none of them.
fn zpool_dup(parent: usize, child: usize) -> Result<(), zpool::Error> {
    if !zpool::ENABLED || ZSTORED.load(Ordering::Relaxed) == 0 {
        return Ok(());
    }
    with_pool(|p| p.dup_obj(parent as u64, child as u64)).map(|_| ())
}

#[path = "pager_reclaim.rs"]
mod pager_reclaim;
pub use pager_reclaim::*;
#[path = "pager_compact.rs"]
mod pager_compact;
pub use pager_compact::*;
#[path = "pager_fault.rs"]
mod pager_fault;
pub use pager_fault::*;
#[path = "pager_restore.rs"]
mod pager_restore;
pub use pager_restore::*;
#[path = "pager_ops.rs"]
mod pager_ops;
pub use pager_ops::*;
#[path = "pager_seal.rs"]
mod pager_seal;
pub use pager_seal::*;
