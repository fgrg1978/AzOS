// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Demand paging for `mmap` through pagers (DEMANDPAGE).
//!
//! The kernel owns the address space; a pager owns what is *in* a page. `mmap`
//! records a reserved range (a [`Mapping`] of an object) instead of committing
//! frames, and the first touch of each page faults here: the object's pager
//! supplies the page and the kernel installs it with the mapping's exact
//! permissions. The split is GNU Mach's external-pager idea (the kernel asks,
//! the pager answers), not a port of it.
//!
//! **Anonymous memory is an object.** A private anonymous `mmap` is a mapping
//! of an unnamed object of the space's own ([`crate::anon_obj`]), and a page's
//! state is its slot word ([`crate::slot`]): empty, resident in a frame, in
//! transit, compressed or swapped. **The slot decides**: a fault reads the
//! slot, never the page-table entry ([`slot::resolve`]), and the entry is a
//! cache of the slot, written when a page is installed and cleared when it
//! leaves. [`AnonPager`] supplies an empty slot's page zero-filled and a marked
//! one's from the compressed-page pool (Kconfig `MM_RECLAIM_COMPRESS`,
//! `crate::zpool`).
//!
//! * File pages come from the page cache: a file-backed page is a frame of a
//!   `MemKind::Paged` MemObj (storage L11, `azos_ipc::memobj`), the one page
//!   cache, and what it reads and writes back through is the
//!   [`PageBacking`] callback defined below. The file layer has the
//!   positional read and write it needs (`FileSystem::read_at`/`write_at`, an
//!   `InodeKey` naming the file), and `azos_fs::FsPageBacking` is the
//!   implementation. A file `mmap` is a [`Backing::File`] mapping whose `obj`
//!   and `off` name the cache object and the page in it; the object table is
//!   `crate::memobj`'s, which the fault path calls directly. Two kinds:
//!   **`MAP_SHARED`** maps the cache's own frame (the cache frame IS the mapped
//!   frame: every mapper sees every store, and the page is written back to the
//!   file); **`MAP_PRIVATE`** takes a copy of the cache page at the first touch
//!   into a frame of the task's own, charged and freed like anonymous memory,
//!   so its stores never reach the cache or the file. See [`resolve_file_fault`].
//! * A named shared object (`SYS_MO_MAP`) is mapped as a [`Backing::Obj`]
//!   mapping: its resident frames are mapped when the mapping is made, a page
//!   of a swappable object that is out is supplied by the fault
//!   ([`resolve_obj_fault`]), and the space's records are where the mapping is placed,
//!   cut out whole and torn down ([`unmap_shared`]). The object's mapper list
//!   ([`crate::memobj`]'s holders) is the reverse map.
//! * An IPC pager (a ring-3 server answering page requests) is what
//!   [`Supply::Pending`] and [`PageRequest`] are shaped for: a pager that cannot
//!   answer at once returns `Pending`, the faulting task waits, and the
//!   server's reply installs the page through the same mapping re-check
//!   [`resolve_fault`] does. Not implemented; no pager returns `Pending` today,
//!   and a `Pending` answer is treated as unresolved.
//!
//! **The compressed pool** (see [`AnonReclaim`] and the section below). The
//! reclaimer takes a resident page out of an address space, compresses it into
//! the pool and leaves a *page marker* in its object's slot
//! ([`slot::PageMarker`] over [`slot::SlotWords`], the protocol is
//! `crate::zpool`'s; its leaf is cleared): `InTransit` while the store runs,
//! `Compressed` (`Swapped` once its segment is on the swap area) after it. A
//! fault decides from the word it reads, never from a look at the pool: an
//! empty slot is a zero page, `InTransit` is waited for (so a fault that
//! races a store neither zero-fills nor restores a copy that is not there yet),
//! and a marker is restored, the pool's entry being the one whose generation
//! the marker carries. Three rules keep that sound. The pool's entry stays
//! until the restored frame is *installed* (a thread that loses the install
//! race, or a mapping that changed under the fault, leaves it for the retry)
//! and is then dropped by generation, the copy the fault restored and no other;
//! whatever ends the address range (`munmap`, `mprotect(PROT_NONE)`, the
//! space's end) clears the markers and drops the entries; and a `fork` gives
//! the child a marker, and a pool entry sharing the parent's blob, for each
//! page the parent has out: it waits for the stores in flight first (a page
//! in transit would be in neither) and holds the parent until the child's
//! mappings are cloned ([`ForkHold`]: no store, no restore meanwhile). The pool's entries are keyed by the space
//! and the page's address, which a private object's single mapper makes
//! unique and the same name as the object and its page index. A key by object
//! would need an object handle that outlives reuse (a generation, as the
//! space's key has) and a per-object duplicate, discard and retag: the shape
//! objects with several mappers need, not these. The pool's lock is a leaf: taken with
//! neither a space's lock nor `RESVS` held, and over the page allocator, never the
//! other way round.
//!
//! **Accounting.** Reserve-time charging, from the page-budget model and owner
//! decision 102 (charge the whole request before taking a frame): `mmap` and
//! `brk` charge every reserved page to
//! the task's quota when it reserves, so a fault never refuses on quota — the
//! same reason a copy-on-write break is "observed, not charged". A page the
//! reclaimer stores gives its charge back (`PageBudget::storm_note_stored`),
//! so a page behind a marker is not charged; the fault that restores it
//! charges it again without refusing it ([`set_restore_hook`],
//! `PageBudget::charge_restore`), and `munmap` of a marked page gives nothing
//! back ([`release_range`]). Overcommit
//! policy: the per-task quota is never overcommitted; physical frames are,
//! within what memory admission allows, so a fault that finds the page
//! allocator empty kills the task, as a COW break does. The intermediate
//! page-table frames a first touch allocates are not in the reservation's
//! charge (a range's tables are built as its pages are touched), so the fault
//! takes each from the Domain whatever the limit says
//! ([`crate::vmm::TableCharge::Promised`]): the charge overshoots by at most
//! one frame per 2 MiB block the reservation touches, plus the upper levels
//! (the next reservation is then refused), and the touch is never refused for
//! a table. The kernel-memory ledger's own ceiling (`kmem_kib`) still applies
//! to a table. The one charge a fault may be refused is a chunk of slot words
//! an anonymous object takes past its inline slots (`crate::anon_obj`): kernel
//! memory the reservation did not count, charged within the limit.
//!
//! **Superpage reservations** (Kconfig `MM_THP_RESV`, `crate::resv`). The first
//! fault in a block-aligned part of an anonymous mapping that one record covers
//! whole, and where nothing is mapped yet, takes a contiguous run; this and
//! the following faults fill 4 KiB pages from it, and the fault that fills the
//! last one replaces the level-0 table with one level-1 leaf. A cut of the
//! mapping (`munmap`, `mprotect`), a fork, the task's exit, or an allocator that
//! ran dry breaks the reservation: the frames not yet handed out go back. The
//! reservation table has its own lock, never held across the page allocator
//! and never with a space's lock held (the promotion is the one place one is held
//! over a page-table swap, and takes no other lock). The task's quota is
//! unaffected: a reservation lies inside a mapping, which was charged whole.
//!
//! **State.** One [`MapSet`] per address space, in the space's object
//! ([`crate::aspace`]), under its IRQ-safe lock held only for lookups and the
//! install itself, never across the 4 KiB zero or a table walk. The space's
//! lock is also its anonymous objects' (each has that one mapper), so a fault
//! takes one lock twice, as before objects. Every install happens under it
//! after re-finding the mapping and its slot, and `munmap` removes the mapping
//! under it before sweeping the committed pages: a commit can never land after
//! the sweep. No path holds two spaces' locks at once.

use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use azos_arch::ARCH;
use azos_arch_api::{MemType, Mmu, PagePerms, PAGE_SIZE};
use azos_common::error::{KResult, KernelError};
use azos_sync::SpinLock;

use crate::addr::{self, PhysAddr};
use crate::aging;
use crate::anon_obj::{self, Spare};
use crate::aspace::{Space, SpaceRef};
pub use crate::mapping::{Backing, MapError, MapSet, Mapping};
use crate::slot::{self, PageMarker, Resolve, SlotWords};
// Core-only, so the object table, the file layer and the host suites link the
// one source (`#[path]`: it is a sibling of this file, not a crate module).
#[path = "page_backing.rs"]
mod page_backing;
pub use page_backing::{fill_page, valid_len, write_back_page, PageBacking, PageIoError, PageKey, PAGE_KEY_LEN};
use crate::resv::{self, Claim, Filled, ResvTable};
use crate::zpool::{self, Fetched, Lookup, Packed, Reclaimee};
use crate::swap;
use crate::memobj::{ObjLook, self, MemObjError, PagedError};
use crate::{pmm, vmm};

/// Kconfig `MM_DEMAND_PAGING`: anonymous `mmap` reserves instead of commits.
pub const DEMAND_PAGING: bool = azos_limits::MM_DEMAND_PAGING;
/// Kconfig `MM_PRECOMMIT_RT`: real-time-class tasks' mappings are committed
/// at map time.
pub const PRECOMMIT_RT: bool = azos_limits::MM_PRECOMMIT_RT;
/// The most bytes one anonymous mapping request (`mmap`) may reserve: 64 MiB,
/// 16,384 pages. A bound on what one call makes the kernel promise, its slot
/// chunks and page tables included, before any frame is taken.
pub const MAX_MAP_BYTES: usize = 64 * 1024 * 1024;
/// Mapping records per address space (Kconfig `MM_REGIONS_PER_SPACE`).
pub const MAPPINGS_PER_SPACE: usize = azos_limits::MM_REGIONS_PER_SPACE as usize;

/// What a pager is asked for: page `page` of object `obj`, which is the page
/// at `va` of the address space whose pool key is `space` (`SpaceRef::key`).
#[derive(Clone, Copy, Debug)]
pub struct PageRequest {
    pub obj: usize,
    pub page: usize,
    pub write: bool,
    pub space: usize,
    pub va: usize,
    /// The page marker the fault found in the slot, if any: the page is in the
    /// pool, and this is the kind and generation of its entry.
    pub stored: Option<(PageMarker, u32)>,
}

/// A pager's answer.
#[derive(Clone, Copy, Debug)]
pub enum Supply {
    /// A frame holding the page's contents, owned by the caller from now on.
    Frame(PhysAddr),
    /// As `Frame`, and the contents are the page's compressed copy in the pool
    /// (the generation names it), which the caller drops with
    /// [`zpool_release`] once the frame is installed (and not before: see the
    /// module doc). The third is the Domain slot the pool entry was charged to:
    /// the Domain the storm that stored the page gave its charge back to, and
    /// so the one the restore charges (see [`set_restore_hook`]).
    Restored(PhysAddr, u32, usize),
    /// The answer comes later (an IPC pager's server has to be asked). No
    /// in-kernel pager returns this.
    Pending,
    /// The page the marker named was restored by another thread of the space
    /// while this one fetched it: there is nothing to install, the fault
    /// looks at the slot again.
    Raced,
}

/// The pager interface. `supply` runs in the faulting task's trap context with
/// no lock held (see [`resolve_fault`]); an in-kernel pager answers at once,
/// a pager that has to wait answers `Pending` instead.
pub trait Pager {
    fn supply(&self, req: &PageRequest) -> KResult<Supply>;
}

fn file_err(e: PagedError) -> KernelError {
    match e {
        PagedError::Io(_) => KernelError::IoError,
        PagedError::Obj(MemObjError::NoMem | MemObjError::Busy) => KernelError::OutOfMemory,
        PagedError::Obj(_) => KernelError::NotMapped,
    }
}

/// Zero-filled anonymous memory.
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

// ── The compressed-page pool ─────────────────────────────────────────────────

/// Segments are page-allocator frames, taken and returned under the pool's
/// lock (so the allocator's lock is below it).
struct PmmBacking;

impl zpool::Backing for PmmBacking {
    fn alloc(&self, bytes: usize) -> Option<NonNull<u8>> {
        // SAFETY: the pool reads a segment only below the bytes it has written.
        let pa = unsafe { pmm::alloc_contiguous_aligned_uninit(bytes / PAGE_SIZE, PAGE_SIZE) }.ok()?;
        NonNull::new(addr::phys_to_virt(pa.as_usize()) as *mut u8)
    }

    fn free(&self, p: NonNull<u8>, bytes: usize) {
        let base = addr::virt_to_phys(p.as_ptr() as usize);
        for i in 0..bytes / PAGE_SIZE {
            let _ = pmm::free_page(PhysAddr::new(base + i * PAGE_SIZE));
        }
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

/// The pool. Task context only (faults, the reclaimer, `munmap`, `fork`, exit):
/// the plain lock, which keeps preemption off, is enough. A leaf lock; see the
/// module doc for its place among the others.
static ZPOOL: SpinLock<KernelPool> = SpinLock::new(KernelPool::new(PmmBacking));
/// The boot key and threshold, made on the first store.
static ZCODEC: SpinLock<Option<zpool::Codec>> = SpinLock::new(None);
/// Pages in the pool, for the paths that only have work when it holds some
/// (`munmap`, `fork`, the space's end) to read without the lock: while it is
/// zero, they cost one load.
static ZSTORED: AtomicUsize = AtomicUsize::new(0);
/// Stores in flight, in every space: pages out of their table and not in the
/// pool yet. `munmap` looks for markers to clear while this or the pool is not
/// empty.
static RECLAIMING: AtomicU32 = AtomicU32::new(0);
/// Counts the ends of stores and of bookings of a shared object's mapping. A
/// fault that finds a page in transit, or a mapping being booked, reads it
/// before it reads the slot and sleeps only while it is unchanged, so an end
/// between the two cannot be missed (as `SWAP_STEPS`).
static MARKER_SEQ: AtomicU32 = AtomicU32::new(0);
/// The faults and forks waiting for a store to end.
static MARKER_WAIT: azos_sync::waitqueue::WaitQueue = azos_sync::waitqueue::WaitQueue::new();
/// Names a store: its `InTransit` marker carries it, and only that store's end
/// replaces the marker.
static TICKET: AtomicU32 = AtomicU32::new(1);
azos_common::ro_hook! {
    /// What a fault that restored a marked page does for the accounting, once it
    /// installed the page (see [`set_restore_hook`]).
    static RESTORE_HOOK: fn(usize);
}

/// Install the hook a fault calls after it installed a page it restored from
/// the pool: the kernel charges the page again (`PageBudget::charge_restore`;
/// the reclaimer discharged it when it took the page out) to the Domain slot
/// the hook is given, the one the pool entry was stored for, whichever task
/// (or none: a kernel-side fault) is running. `mm` cannot name the scheduler,
/// so it is a hook, as the page table charge is (`vmm::set_table_hook`). Unset
/// (host tests) it does nothing.
pub fn set_restore_hook(f: fn(usize)) {
    RESTORE_HOOK.set(f);
}

azos_common::ro_hook! {
    /// What a restore of a shared object's page does once its charge is made
    /// (the object's hold makes it): back off a Domain at its limit.
    static RESTORE_WAIT_HOOK: fn(usize);
}

/// Install the hook a restore of a shared object's page calls after it
/// installed the page ([`set_restore_hook`] does the charge for the private
/// pages; the object's own hold does it for these).
pub fn set_restore_wait_hook(f: fn(usize)) {
    RESTORE_WAIT_HOOK.set(f);
}

fn restore_wait(owner: usize) {
    if let Some(f) = RESTORE_WAIT_HOOK.get() {
        f(owner);
    }
}

fn restore_hook(owner: usize) {
    if let Some(f) = RESTORE_HOOK.get() {
        f(owner);
    }
}

/// A store ended (or none started), or a booking of a shared object's mapping
/// did ([`memobj`]'s map, inherit and unmap ends): wake the faults and forks that
/// waited.
pub(crate) fn store_ended() {
    MARKER_SEQ.fetch_add(1, Ordering::AcqRel);
    MARKER_WAIT.wake_all();
}

/// Run `f` on the pool, and publish how many pages it holds afterwards.
fn with_pool<R>(f: impl FnOnce(&mut KernelPool) -> R) -> R {
    let mut p = ZPOOL.lock();
    let r = f(&mut p);
    ZSTORED.store(p.len(), Ordering::Relaxed);
    r
}

/// What the compressed pool holds now (all zero when the pool is compiled out
/// or empty). One lock, for the introspection tree's `metrics/memory/zpool`.
pub fn zpool_stats() -> zpool::Stats {
    let empty = zpool::Stats { entries: 0, blobs: 0, segments: 0, swapped: 0, live_bytes: 0, resident_bytes: 0 };
    if !zpool::ENABLED || ZSTORED.load(Ordering::Relaxed) == 0 {
        return empty;
    }
    with_pool(|p| p.stats())
}

// ── Swap (Kconfig `MM_SWAP_BACKEND`) ─────────────────────────────────────────
//
// Full segments of the pool go to the swap partition (`crate::swap`); a fault
// on a page of one brings the segment back first. The keys and slot records
// are behind a sleeping mutex that a step takes only for `seal`, `open` and a
// counter (owner rule F1: no mutex is held across the device wait), always
// before the pool's spinlock and never inside it. Two steps of a kind never
// overlap: the pool answers `Busy` to the second, and a fault waits on
// `SWAP_WAIT` for the first to end.

type KernelSwap = swap::Swap<'static, { zpool::SWAP_SEGMENTS }, { zpool::SEGMENT_BYTES }>;

struct SwapState(Option<KernelSwap>);

// SAFETY: the one member that is not `Send` is the `&'static dyn SwapDev`,
// the kernel's block-queue device: a zero-sized value over the block layer's
// free functions, which any hart may call (they take the queue's own lock).
unsafe impl Send for SwapState {}

static SWAP: azos_sync::kmutex::Mutex<SwapState> = azos_sync::kmutex::Mutex::new(SwapState(None));
/// Swap is attached (set once at boot, after `SWAP` holds the state): the
/// callers ask this and never take the mutex for a swap that is not there.
static SWAP_ON: AtomicBool = AtomicBool::new(false);

/// Is swap attached (its area is on the block medium)?
pub fn swap_on() -> bool {
    SWAP_ON.load(Ordering::Acquire)
}
/// Swap steps that have ended, and the faults that wait for one to.
static SWAP_STEPS: AtomicU32 = AtomicU32::new(0);
static SWAP_WAIT: azos_sync::waitqueue::WaitQueue = azos_sync::waitqueue::WaitQueue::new();

/// The pool behind its spinlock, as `swap.rs` reaches it.
struct PoolLock;

impl swap::Locked<KernelPool> for PoolLock {
    fn with<R>(&self, f: impl FnOnce(&mut KernelPool) -> R) -> R {
        with_pool(f)
    }
}

/// The swap state behind its sleeping mutex, as `swap.rs` reaches it: held for
/// the closure only. A step's end rings the faults that were told `Busy`.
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

/// Turn swap on: the area is `area_sectors` sectors of `dev`, the boot secret
/// `key` makes its keys, `policy` says which Domains are pinned and where a
/// storm's record goes. Call once at boot, before the first task, with the
/// entropy pool seeded. How many segments the area holds (0: swap stays off,
/// also with `MM_SWAP_BACKEND` off).
pub fn swap_attach(dev: &'static dyn swap::SwapDev, area_sectors: u64, key: &[u8; 32], policy: swap::Policy) -> usize {
    if !zpool::SWAP {
        return 0;
    }
    let slots = swap::slots_for(area_sectors, zpool::SEGMENT_BYTES, zpool::SWAP_SEGMENTS);
    let mut st = SWAP.lock();
    if slots == 0 || st.0.is_some() || !with_pool(|p| p.swap_attach(slots)) {
        return 0;
    }
    st.0 = Some(swap::Swap::new(dev, policy, key));
    SWAP_ON.store(true, Ordering::Release);
    slots
}

/// One eviction storm: write full segments of the pool out until `done` says
/// there is room again, `max_segments` are out, or nothing more can go. Its
/// one user is [`swap_segment`], the reclaim pass's third stage; one
/// `Rule::SwapOut` record is written for it (the policy's `record`).
///
/// **Never waits for another swap step**: `Err(Busy)` when a segment is already
/// leaving (another storm, or a restore making room for itself), with the pool
/// untouched. The step's own device wait holds no lock (see the section header),
/// so nothing here can deadlock on the swap mutex either.
fn swap_out(rt_hart: bool, max_segments: u32, done: &dyn Fn() -> bool) -> Result<swap::SwapRecord, swap::SwapError> {
    if rt_hart {
        return Err(swap::SwapError::RtHart);
    }
    if !SWAP_ON.load(Ordering::Acquire) {
        return Err(zpool::Error::NoSwap.into());
    }
    swap::swap_out_storm(&PoolLock, &SwapLock, &PmmBacking, rt_hart, max_segments, done)
}

/// Stage 3 of a reclaim pass: the pool is full, so write one segment to the
/// swap area, and say whether one went (the pass then runs the compression
/// stage again). The pages of the segment that went have their markers turned
/// from `Compressed` to `Swapped`, so their faults go straight to the swap
/// step. Always `false` with swap off or on a real-time hart.
pub fn swap_segment(rt_hart: bool) -> bool {
    if !zpool::SWAP || !swap_out(rt_hart, 1, &|| false).is_ok_and(|r| r.paid()) {
        return false;
    }
    mark_swapped();
    true
}

/// A reclaim pass found no pressure: give an elastic swap area (a swap file,
/// Kconfig `MM_SWAP_BACKEND_FILE`) its free tail back once nothing has moved
/// through it for `MM_SWAP_FILE_SHRINK_POLLS` passes. `true`: the area shrank.
/// Always `false` with swap off, on a partition, or when the area is in use.
/// The one caller is the reclaim task, which holds no lock here.
pub fn swap_trim() -> bool {
    zpool::SWAP && SWAP_ON.load(Ordering::Acquire) && swap::swap_trim(&PoolLock, &SwapLock).is_some()
}

/// Turn the `Compressed` marker of every page whose segment is on swap into a
/// `Swapped` one (a shared object's page has no marker: its restore asks the
/// pool). Best effort, and only an optimisation of the fault: a
/// marker left `Compressed` still finds its entry parked (the lookup says so)
/// and brings the segment in. The pool is read a handful of entries at a time
/// (its lock is never held across a page-table write), and an entry that
/// moves while the scan is between two reads may be missed.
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

/// Change the marker of the page at `va` of the space whose pool key is `key`
/// from `from` to `to` (same generation), if it is `from`. `false`: the space
/// or the marker is not there.
fn retag(key: usize, va: usize, from: PageMarker, to: PageMarker, gen: u32) -> bool {
    // SAFETY: a pool entry's container is a space's key (`zkey`).
    let Some((_, sp)) = (unsafe { SpaceRef::of_key(key) }) else { return false };
    anon_slot(&sp, va).is_some_and(|slot| {
        slot.compare_exchange(slot::marker(from, gen), slot::marker(to, gen), Ordering::AcqRel, Ordering::Acquire).is_ok()
    })
}

/// Bring back the segment holding the page `(obj, pg)`, if swap has it. Any
/// failure is the faulting task's: the page is not replaced by zeros. A step
/// of the same kind in flight (`Busy`) is waited for, with no lock held, on
/// the count of steps that have ended: it cannot be missed (the count is read
/// before the attempt, and the sleep tests it).
fn swap_bring_in(obj: u64, pg: u64) -> KResult<()> {
    if !zpool::SWAP {
        return Ok(());
    }
    let Some(sw) = with_pool(|p| p.swapped(obj, pg)) else { return Ok(()) };
    if !SWAP_ON.load(Ordering::Acquire) {
        return Err(KernelError::IoError);
    }
    loop {
        let seen = SWAP_STEPS.load(Ordering::Acquire);
        match swap::swap_in(&PoolLock, &SwapLock, &PmmBacking, &sw) {
            Err(swap::SwapError::Busy) => SWAP_WAIT.wait_if_for(azos_sync::waitstat::Site::PagerSwap, || SWAP_STEPS.load(Ordering::Acquire) == seen),
            r => return r.map_err(|_| KernelError::IoError),
        }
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

/// Run `f` on the codec, where it lives: the key is never copied out of the
/// lock (a copy on a stack would outlive the call, unzeroed), so the
/// compression and the cipher run under it and the codec's users take turns.
/// A leaf lock: `f` takes none.
fn with_codec<R>(f: impl FnOnce(&zpool::Codec) -> R) -> Result<R, zpool::Error> {
    init_codec()?;
    ZCODEC.lock().as_ref().map(f).ok_or(zpool::Error::NoKey)
}

/// The bytes of a frame the caller owns (or, for the store, that no thread can
/// write: the reclaimer has unmapped it).
///
/// # Safety
/// `f` is a page-allocator frame no one else accesses for `'a`.
unsafe fn frame_bytes<'a>(f: PhysAddr) -> &'a mut [u8] {
    // SAFETY: the direct map covers every frame; exclusivity is the caller's.
    unsafe { core::slice::from_raw_parts_mut(addr::phys_to_virt(f.as_usize()) as *mut u8, PAGE_SIZE) }
}

/// Compress the resident page at `va` of the address space whose key is
/// `space` (`frame`) into the pool, charged to Domain slot `owner`. The caller is the
/// reclaimer ([`AnonReclaim`]). **It must keep the page out of every thread's
/// reach until this returns**: its slot holds an `InTransit` marker and the
/// translation is shot down on every hart, so no thread can write the frame
/// and no fault can install a zero page for the address meanwhile (it waits,
/// see [`resolve_fault`]). On `Ok` the caller publishes the page's marker,
/// frees the frame and takes the page off the space's committed count (it is
/// reserved, not committed, from now on: the restore counts it again); on
/// `Err` the page stays resident as it was. `Ok((n, gen))`: the bytes the pool
/// holds for it, 0 for a zero or same-filled page, and the generation of its
/// entry, which the marker carries. `Incompressible`, `Quota` and `Full` are
/// the ordinary reasons to leave a page where it is; `Full` ends the storm and
/// calls for the pass's swap stage ([`swap_segment`]), this store does not
/// write to swap itself.
///
/// The page's address range must be mapped (`reserve`d, not `release_range`d):
/// a stored page of an unreserved range could never be asked for, and would
/// stay until the space ends.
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
    // SAFETY: the staging page is never read before `pack` writes what is read.
    let scratch = unsafe { pmm::alloc_page_uninit() }.map_err(|_| zpool::Error::Full)?;
    // SAFETY: the staging frame is ours; the source frame is out of the table
    // and shot down (above).
    let (page, buf) = unsafe { (&*frame_bytes(frame), frame_bytes(scratch)) };
    let r = with_codec(|c| c.pack(page, buf)).and_then(|r| r).and_then(|packed| match packed {
        Packed::Skip => Err(zpool::Error::Incompressible),
        Packed::Fill(w) => with_pool(|p| p.insert_fill(owner, obj, pg, w).map(|()| (0, p.gen_of(obj, pg)))),
        Packed::Blob { len, nonce } => {
            with_pool(|p| p.insert_blob(owner, obj, pg, nonce, &buf[..len]).map(|()| (len + 8, p.gen_of(obj, pg))))
        }
    });
    // The staging page holds ciphertext, except after a skip: the coder wrote
    // part of the plaintext stream before giving up.
    if r == Err(zpool::Error::Incompressible) {
        pmm::zero_frame(scratch);
    }
    let _ = pmm::free_page(scratch);
    // The entry was just inserted under the lock, by the only thread that
    // stores this key: it is there.
    r.and_then(|(n, gen)| gen.map(|g| (n, g)).ok_or(zpool::Error::Corrupt))
}

/// The restore half of a fault: a fresh frame holding the page the pool has
/// for `va`, in the entry of generation `gen` that the page's marker (`kind`)
/// names, or `None` when the entry is gone (another thread of the space
/// restored the page first and removed it). The entry stays in the pool; the
/// caller removes it with [`zpool_release`], given the generation returned
/// with the frame, after it installed the frame. Frames are taken before the
/// pool lock, and the decryption and decompression run after it is dropped.
/// Two frames are taken (the page and a staging page for the stream): when the
/// allocator cannot give both, even after a reservation is broken, the fault
/// fails and the task dies, as for a zero page it cannot get. A page-in cannot
/// reserve its memory first.
fn zpool_restore(space: usize, va: usize, kind: PageMarker, gen: u32) -> KResult<Option<(PhysAddr, u32, usize)>> {
    let (obj, pg) = zkey(space, va);
    zpool_restore_at(obj, pg, kind, Some(gen))
}

/// [`zpool_restore`] for the page the pool names `(obj, pg)`; `gen` is the
/// entry's generation when a marker names one, `None` when the caller is the
/// page's only mover.
fn zpool_restore_at(obj: u64, pg: u64, kind: PageMarker, gen: Option<u32>) -> KResult<Option<(PhysAddr, u32, usize)>> {
    // The segment that was brought back can be written out again by a storm
    // before this fault fetches its page: ask again (it is hot now, so a few
    // rounds are plenty), never take "gone" for "zero".
    let mut kind = kind;
    for _ in 0..4 {
        match zpool_restore_once(obj, pg, kind, gen)? {
            Restored::Again => kind = PageMarker::Swapped,
            Restored::Gone => return Ok(None),
            Restored::Page(f, gen, owner) => return Ok(Some((f, gen, owner))),
        }
    }
    Err(KernelError::IoError)
}

enum Restored {
    Gone,
    /// The frame, the entry's generation, and the Domain slot it is charged to.
    Page(PhysAddr, u32, usize),
    /// The page's segment is (or went) out to swap: bring it in and ask again.
    Again,
}

fn zpool_restore_once(obj: u64, pg: u64, kind: PageMarker, gen: Option<u32>) -> KResult<Restored> {
    if !zpool::ENABLED {
        // A marker with no pool behind it: nothing in this build writes one.
        return Err(KernelError::InvalidArg);
    }
    // A `Swapped` marker says the entry's segment is out: no look at the pool
    // first, straight to the swap step.
    if kind == PageMarker::Swapped {
        swap_bring_in(obj, pg)?;
    }
    let alloc = || match unsafe { pmm::alloc_page_uninit() } {
        // The allocator ran dry: reservations hold frames no page uses yet.
        Err(KernelError::OutOfMemory) if resv::ENABLED && reclaim_reservation() => unsafe { pmm::alloc_page_uninit() },
        r => r,
    };
    // SAFETY (both): every byte of the frame is written below before anything
    // reads it, and on any failure the frame is freed unseen.
    let dst = alloc()?;
    let scratch = match alloc() {
        Ok(f) => f,
        Err(e) => {
            let _ = pmm::free_page(dst);
            return Err(e);
        }
    };
    // SAFETY: both frames are ours alone until freed or returned.
    let (page, buf) = unsafe { (frame_bytes(dst), frame_bytes(scratch)) };
    let restored = match with_pool(|p| match gen {
        Some(g) => p.fetch_named(obj, pg, g, buf),
        None => p.fetch_current(obj, pg, buf),
    }) {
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
            pmm::zero_frame(scratch);
            r.map(|()| Some((g, o)))
        }
        // Its segment is out in swap (a storm took it since the marker was
        // written, or since the segment was brought back), or the entry is
        // gone (the thread that installed it removed it): `None`, and the
        // pool says which below.
        Lookup::Parked | Lookup::Gone => Ok(None),
        Lookup::Wrong => Err(zpool::Error::Corrupt),
    };
    let _ = pmm::free_page(scratch);
    match restored {
        Ok(Some((g, o))) => Ok(Restored::Page(dst, g, o as usize)),
        Ok(None) => {
            let _ = pmm::free_page(dst);
            Ok(if zpool::SWAP && with_pool(|p| p.swapped(obj, pg)).is_some() { Restored::Again } else { Restored::Gone })
        }
        Err(_) => {
            // A pool entry that does not decode, or is not the one the marker
            // names: the page is lost, and the task that touched it dies as it
            // does for any unresolved fault.
            let _ = pmm::free_page(dst);
            Err(KernelError::InvalidArg)
        }
    }
}

/// The restored frame of the page at `va` is installed: drop the compressed
/// copy `gen` named. Keyed to that copy, not to the address: if the reclaimer
/// already stored the installed frame again, the new copy is the page's only
/// one and stays.
fn zpool_release(space: usize, va: usize, gen: u32) {
    let (obj, pg) = zkey(space, va);
    with_pool(|p| p.remove_if(obj, pg, gen));
}

/// Host suites only: how many stores and bookings have ended ([`MARKER_SEQ`]).
#[cfg(not(target_os = "none"))]
pub fn shim_marker_seq() -> u32 {
    MARKER_SEQ.load(Ordering::Acquire)
}

/// Host suites only: the pool starts empty again. A test's arena is given back
/// whole between tests (`shim_reset`), frames of the pool's retained segment
/// with it, so the pool must not keep a pointer into them.
#[cfg(not(target_os = "none"))]
pub fn shim_forget_pool() {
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
#[path = "pager_fault.rs"]
mod pager_fault;
pub use pager_fault::*;
#[path = "pager_ops.rs"]
mod pager_ops;
pub use pager_ops::*;
