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

// ── The reclaimer's victims ──────────────────────────────────────────────────

/// Is `w` a leaf whose page the reclaimer may take: a valid 4 KiB user leaf,
/// not shared copy-on-write, not one of a contiguous run (one member of a
/// run cannot change on its own) and not executable: a page of module text
/// (`DOMAIN_MODULE_MAP_X`) is pinned, since it would come back writable and
/// not executable.
#[inline]
fn victim_leaf(w: u64) -> bool {
    let p = ARCH.pte_perms(w);
    ARCH.pte_is_valid(w) && ARCH.pte_is_leaf(w, 0) && p.user && !p.exec && !ARCH.pte_is_cow(w) && !ARCH.pte_is_contig(w)
}

/// A page the reclaimer may take: where it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Victim {
    /// A page of a private anonymous mapping.
    Anon {
        /// The space's page-table root.
        space: usize,
        va: usize,
    },
    /// A page of a shared object that opted in (`ATTR_SWAPPABLE`): the object's
    /// packed reference and the page's number in it.
    Obj { ident: u32, idx: usize },
}

/// The kernel's page-age table (Kconfig `MM_AGING_CHUNKS`): `age_slots` feeds
/// it, [`AnonReclaim`] reads the order of its victims from it.
pub type Ages = aging::AgeTable<{ aging::CHUNKS }>;

/// A store in flight: the page is out of the table, its object's slot holds
/// the `InTransit` marker `ticket` names.
#[derive(Clone, Copy)]
struct Flight {
    space: SpaceRef,
    va: usize,
    frame: PhysAddr,
    /// The leaf word that mapped the page, for a store that does not happen.
    original: u64,
    ticket: u32,
    state: FlightState,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FlightState {
    /// Not stored yet (or refused): the slot holds the marker.
    Out,
    /// The pool holds it and the slot says so.
    Published,
    /// The range was unmapped meanwhile: the slot is not ours any more, the
    /// pool's copy is dropped, the frame is what is left.
    Gone,
}

/// The pages of one Domain, as a reclaim storm's source ([`Reclaimee`]): the
/// resident pages of its address spaces' private anonymous mappings and of the
/// shared objects charged to it that opted in, oldest generation first
/// ([`aging::AgeTable::pick`]: the Accessed bit through [`age_slots`] and
/// [`age_objects`], four generations, address order inside one), skipping the
/// ones the compressor gave up on until they are touched.
///
/// Per victim: `next` finds it, `unmap` takes it out of its object (a private
/// page: its slot turns into an `InTransit` marker, its leaf is cleared and the
/// translation shot down on every hart; a shared object's: every recorded
/// mapping loses its leaf and the page goes in transit,
/// [`memobj::memobj_swap_take`]), `store` compresses it into the pool and
/// publishes that (a `Compressed` marker, or the object's `out` bit), `free`
/// frees the frame (or `keep` puts the page back and, for one whose range or
/// object ended meanwhile, frees the frame). A fault on the page meanwhile
/// waits ([`resolve_fault`]).
///
/// What it never offers or takes: a file mapping's page; a page shared with
/// another space (a fork's copy-on-write sharing, counted in the frame's
/// reference count); a page of a block promoted to one superpage or of a
/// contiguous run; any page of a space with a fork walking it; a shared object
/// that did not opt in, or that any mapper pins (`memobj`, "Swappable objects").
/// A Domain on a `mem = "locked"` row, and a real-time hart, are the storm's
/// gate (`PageBudget::storm_begin`), not asked here; a real-time task's pages
/// are committed eagerly and have no mapping, so they are not offered either.
pub struct DomainReclaim<'a> {
    spaces: &'a [Option<SpaceRef>],
    /// The Domain's key, which the shared objects charged to it name.
    key: u32,
    owner: usize,
    ages: &'a mut Ages,
    cursor: aging::Cursor,
    flight: Option<Flight>,
    held: Option<ObjFlight>,
    /// The last objects a pinned mapper kept this storm from, so each is
    /// recorded once ([`Rule::ReclaimSkip`]).
    skipped: [u32; SKIPPED_MEMORY],
    skipped_at: usize,
}

/// Objects remembered as skipped; past that the oldest is forgotten.
const SKIPPED_MEMORY: usize = 16;

/// A shared object's page in a store: its frame is the reclaimer's.
#[derive(Clone, Copy)]
struct ObjFlight {
    ident: u32,
    idx: usize,
    frame: PhysAddr,
    state: FlightState,
}

impl<'a> DomainReclaim<'a> {
    /// A source over `spaces` (the Domain's threads' address spaces, each
    /// once; a `None` is skipped) and the shared objects charged to Domain
    /// `key`, whose pool entries are charged to Domain slot `owner`; `ages` is
    /// the table [`age_slots`] and [`age_objects`] fed.
    pub fn new(spaces: &'a [Option<SpaceRef>], key: u32, owner: usize, ages: &'a mut Ages) -> Self {
        DomainReclaim {
            spaces,
            key,
            owner,
            ages,
            cursor: aging::Cursor::default(),
            flight: None,
            held: None,
            skipped: [0; SKIPPED_MEMORY],
            skipped_at: 0,
        }
    }

    /// The space of the source whose root is `root`.
    fn space_of(&self, root: usize) -> Option<SpaceRef> {
        self.spaces.iter().flatten().copied().find(|r| r.root() == root)
    }

    /// End the flight: the space counts one store fewer, the waiters are woken.
    fn finish(f: Flight) {
        if let Some(mut sp) = f.space.lock().filter(|sp| sp.recorded) {
            sp.reclaiming = sp.reclaiming.saturating_sub(1);
        }
        RECLAIMING.fetch_sub(1, Ordering::AcqRel);
        store_ended();
    }

    /// The slot of the flight's page, under the space's lock (`sp`, which the
    /// caller holds): `None` when no anonymous mapping holds the page any more
    /// (the range was unmapped meanwhile).
    fn slot_of<'t>(sp: &'t Space, f: &Flight) -> Option<&'t AtomicU64> {
        anon_slot(sp, f.va)
    }

    /// The flight's page's leaf entry, under the space's lock: `None` when the
    /// space has no records or no table there.
    fn leaf_of<'t>(sp: &'t Space, f: &Flight) -> Option<&'t AtomicU64> {
        if !sp.recorded {
            return None;
        }
        let p = vmm::walk(f.space.root(), f.va, false).ok()?;
        // SAFETY: an aligned entry of a live table page: the space has
        // records, and `forget` (which precedes the teardown of its tables)
        // takes the lock the caller holds.
        Some(unsafe { &*(p as *const AtomicU64) })
    }
}

/// The slot of the anonymous page at `va` of the space whose records are `sp`
/// (its lock held): `None` outside every anonymous mapping, or while the page
/// has no slot storage (an `Empty` slot).
fn anon_slot(sp: &Space, va: usize) -> Option<&AtomicU64> {
    if !sp.recorded {
        return None;
    }
    let (m, o) = sp.anon_at(va)?;
    o.slot(m.page_index(va))
}

impl Reclaimee for DomainReclaim<'_> {
    type Victim = Victim;

    fn next(&mut self) -> Option<Victim> {
        let (spaces, key) = (self.spaces, self.key);
        let (holder, page) = self.ages.pick(&mut self.cursor, |s| match memobj::container_ident(s as u64) {
            Some(_) => memobj::memobj_swap_owned(s as u64, key),
            None => spaces.iter().flatten().any(|r| r.root() == s),
        })?;
        Some(match memobj::container_ident(holder as u64) {
            Some(ident) => Victim::Obj { ident, idx: page },
            None => Victim::Anon { space: holder, va: page * PAGE_SIZE },
        })
    }

    fn unmap(&mut self, v: Victim) -> bool {
        match v {
            Victim::Anon { space, va } => self.unmap_anon(space, va),
            Victim::Obj { ident, idx } => self.unmap_obj(ident, idx),
        }
    }

    fn store(&mut self, v: Victim) -> Result<u32, zpool::Error> {
        match v {
            Victim::Anon { .. } => self.store_anon(),
            Victim::Obj { .. } => self.store_obj(),
        }
    }

    fn free(&mut self, v: Victim) {
        match v {
            Victim::Anon { .. } => self.free_anon(),
            Victim::Obj { .. } => self.free_obj(),
        }
    }

    fn keep(&mut self, v: Victim) {
        match v {
            Victim::Anon { .. } => self.keep_anon(),
            Victim::Obj { .. } => self.keep_obj(),
        }
    }
}

impl DomainReclaim<'_> {
    fn unmap_obj(&mut self, ident: u32, idx: usize) -> bool {
        debug_assert!(self.held.is_none());
        let frame = match memobj::memobj_swap_take(ident, idx, self.key) {
            memobj::Take::Frame(frame) => frame,
            memobj::Take::Pinned { mapper, pages } => {
                self.note_skip(ident, mapper, pages);
                return false;
            }
            memobj::Take::Not => return false,
        };
        self.held = Some(ObjFlight { ident, idx, frame: PhysAddr::new(frame), state: FlightState::Out });
        true
    }

    /// The storm left object `ident` alone for its pinned `mapper`: one record
    /// per object (the storm offers its pages one by one).
    ///
    /// Canaries `swap-skip-unrecorded-canary`: no record; `swap-skip-every-page-canary`:
    /// one per page offered.
    fn note_skip(&mut self, ident: u32, mapper: u32, pages: usize) {
        let seen = self.skipped.contains(&ident) && !cfg!(feature = "swap-skip-every-page-canary");
        if seen || cfg!(feature = "swap-skip-unrecorded-canary") {
            return;
        }
        self.skipped[self.skipped_at] = ident;
        self.skipped_at = (self.skipped_at + 1) % SKIPPED_MEMORY;
        azos_decision::record(
            azos_decision::Rule::ReclaimSkip,
            azos_decision::Verdict::Refuse,
            self.key,
            [u64::from(ident), u64::from(mapper), pages as u64],
        );
    }

    fn store_obj(&mut self) -> Result<u32, zpool::Error> {
        let Some(f) = self.held.as_mut() else { return Err(zpool::Error::Incompressible) };
        let container = memobj::pool_container(f.ident);
        let (bytes, gen) = match zpool_store_at(self.owner, container, f.idx as u64, f.frame) {
            Ok(stored) => stored,
            Err(e) => {
                if e == zpool::Error::Incompressible {
                    self.ages.mark_incompressible(container as usize, f.idx);
                }
                return Err(e);
            }
        };
        if memobj::memobj_swap_publish(f.ident, f.idx) {
            f.state = FlightState::Published;
            // A fault that found the page in transit sleeps until a store ends.
            store_ended();
            return Ok(bytes as u32);
        }
        // The object ended while the page was being stored: nobody can ask for
        // this copy.
        if !cfg!(feature = "swap-gone-entry-kept-canary") {
            with_pool(|p| p.remove_if(container, f.idx as u64, gen));
        }
        f.state = FlightState::Gone;
        Err(zpool::Error::Incompressible)
    }

    fn free_obj(&mut self) {
        if let Some(f) = self.held.take() {
            self.ages.evicted(memobj::pool_container(f.ident) as usize, f.idx);
            let _ = pmm::free_page(f.frame);
        }
    }

    fn keep_obj(&mut self) {
        let Some(f) = self.held.take() else { return };
        // The frame is the object's again unless the object ended meanwhile;
        // no leaf is written, the next access faults and installs it.
        let back = f.state == FlightState::Out && memobj::memobj_swap_put_back(f.ident, f.idx, f.frame.as_usize());
        if !back {
            let _ = pmm::free_page(f.frame);
        }
        store_ended();
    }

    fn unmap_anon(&mut self, root: usize, va: usize) -> bool {
        debug_assert!(self.flight.is_none());
        let Some(space) = self.space_of(root) else { return false };
        // A reservation's frames are handed out in order and the block is
        // promoted when the last is in; a page that leaves and comes back in
        // another frame must not be the run's. Outside the space's lock (the
        // reservations' lock is never taken under it).
        break_range(root, va, va + PAGE_SIZE);
        let ticket = TICKET.fetch_add(1, Ordering::Relaxed);
        RECLAIMING.fetch_add(1, Ordering::AcqRel);
        let taken = space.lock().and_then(|mut sp| Self::take_out_locked(&mut sp, root, va, ticket));
        let Some((frame, original)) = taken else {
            RECLAIMING.fetch_sub(1, Ordering::AcqRel);
            return false;
        };
        // No hart may write the frame once this returns; until it does one
        // can still, through a translation it cached.
        crate::vmm::user_shootdown(root, va, PAGE_SIZE);
        self.flight = Some(Flight { space, va, frame, original, ticket, state: FlightState::Out });
        true
    }

    fn store_anon(&mut self) -> Result<u32, zpool::Error> {
        let Some(f) = self.flight.as_mut() else { return Err(zpool::Error::Incompressible) };
        let (bytes, gen) = match zpool_store(self.owner, f.space.key(), f.va, f.frame) {
            Ok(stored) => stored,
            Err(e) => {
                // The coder gave up on the bytes: not offered again until the
                // page is touched (a storm would unmap and shoot it down for
                // the same answer).
                if e == zpool::Error::Incompressible {
                    self.ages.mark_incompressible(f.space.root(), f.va / PAGE_SIZE);
                }
                return Err(e);
            }
        };
        let published = f.space.lock().is_some_and(|mut sp| match Self::slot_of(&sp, f) {
            // The range is still mapped: `release_range` takes the mapping out
            // before it drops the pool's pages of it, so a publish that finds
            // the mapping here is followed by that drop and the slot's clear,
            // and one that does not was preceded by them.
            Some(slot) if zpool::publish(&SlotWords, slot, f.ticket, PageMarker::Compressed, gen) => {
                sp.committed = sp.committed.saturating_sub(1);
                true
            }
            _ => false,
        });
        if published {
            f.state = FlightState::Published;
            return Ok(bytes as u32);
        }
        // The range was unmapped (or the space ended) while the page was
        // being stored: nobody can ask for this copy.
        let (obj, pg) = zkey(f.space.key(), f.va);
        with_pool(|p| p.remove_if(obj, pg, gen));
        f.state = FlightState::Gone;
        // Not stored, not a refusal of the pool: the storm goes on, and
        // `keep` frees the frame. (`Incompressible` is the one answer that
        // does not end a storm.)
        Err(zpool::Error::Incompressible)
    }

    fn free_anon(&mut self) {
        if let Some(f) = self.flight.take() {
            self.ages.evicted(f.space.root(), f.va / PAGE_SIZE);
            let _ = pmm::free_page(f.frame);
            Self::finish(f);
        }
    }

    fn keep_anon(&mut self) {
        let Some(f) = self.flight.take() else { return };
        // The slot first, then the leaf, both under the lock: a fault that
        // finds the slot `InTransit` waits, so nothing installed a leaf here,
        // and a slot that is not this store's any more gets no leaf at all.
        let back = f.state == FlightState::Out
            && f.space.lock().is_some_and(|mut sp| {
                let Some(slot) = Self::slot_of(&sp, &f) else { return false };
                let leaf = Self::leaf_of(&sp, &f);
                let put = slot::put_back_page(slot, f.ticket, f.frame.as_usize(), || {
                    leaf.is_some_and(|l| {
                        crate::pt::pt_cas(l, ARCH.pte_empty(), f.original).is_ok()
                    })
                });
                // An emptied slot is a reserved page that is not committed.
                if put == slot::PutBack::Emptied {
                    sp.committed = sp.committed.saturating_sub(1);
                }
                put == slot::PutBack::Back
            });
        if back {
            ARCH.flush_tlb_page(f.va);
        } else {
            // The page is gone (unmapped meanwhile): the frame was never
            // anyone else's.
            let _ = pmm::free_page(f.frame);
        }
        Self::finish(f);
    }

    /// Under the space's lock (`sp`): check the page again, turn its slot into
    /// the `InTransit` marker and clear its leaf. The frame and the leaf word
    /// it held.
    fn take_out_locked(sp: &mut Space, root: usize, va: usize, ticket: u32) -> Option<(PhysAddr, u64)> {
        if !sp.recorded {
            return None;
        }
        // A fork walks the space: the pages it passes must stay.
        if sp.forking != 0 || vmm::write_would_enter_kernel_table(root, va) {
            return None;
        }
        // A leaf of 4 KiB: a promoted block's level-1 word is no page of ours
        // (promotion runs under this lock, so the answer holds).
        if vmm::leaf_level(root, va) != Some(0) {
            return None;
        }
        let slot = anon_slot(sp, va)?;
        let p = vmm::walk(root, va, false).ok()?;
        // SAFETY: an aligned entry of a live table page (the space has a slot).
        let leaf = unsafe { &*(p as *const AtomicU64) };
        let w = leaf.load(Ordering::Acquire);
        let frame = ARCH.pte_phys(w);
        // Shared with another space (a fork, a copy-on-write sibling), not a
        // frame the allocator tracks, or not the frame the slot names: not ours
        // to free.
        if !victim_leaf(w)
            || slot::frame_of(slot.load(Ordering::Acquire)) != Some(frame)
            || pmm::desc_of(frame).is_none()
            || crate::cow_table::page_is_shared(frame)
        {
            return None;
        }
        zpool::take_out(&SlotWords, slot, ticket).ok()?;
        // The leaf may have changed since the read (the hardware's Accessed or
        // Dirty bit): the page stays.
        if crate::pt::pt_cas(leaf, w, ARCH.pte_empty()).is_err() {
            slot.store(slot::frame(frame), Ordering::Release);
            return None;
        }
        sp.reclaiming += 1;
        Some((PhysAddr::new(frame), w))
    }
}

/// One aging pass over the anonymous objects of the space `r`, for Domain slot
/// `owner`: feed `ages` (between `AgeTable::begin` and `end` of the caller) the
/// pages the reclaimer could take now and the ones used since the last pass.
/// Which pages are resident comes from the object's slots ([`slot::frame_of`]),
/// never from a page-table entry: a slot names a frame exactly when the
/// reclaimer may offer the page, and a leaf is only a cache of it. The one
/// fact the slots cannot give is a leaf larger than a page (a promoted block,
/// which `take_out_locked` refuses): a window inside one is not offered. The
/// Accessed bit lives in the leaf, so the harvest (`Mmu::harvest_accessed`)
/// reads and clears it for the pages the slots named, each 64-page window with
/// the space's lock held: it clears bits in the page tables, and a table freed
/// under it would be a stray write into a frame the allocator has reissued;
/// `forget` takes this lock before the space's tables go, so a space that has
/// records here has them. The mapping list is read a few records at a time; a
/// record added or cut meanwhile only makes this look at a page twice or not at
/// all, and aging is a hint.
///
/// `false`: a chunk did not fit in the table (`MM_AGING_CHUNKS`).
pub fn age_slots(r: SpaceRef, owner: usize, ages: &mut Ages) -> bool {
    if aging::CHUNKS == 0 {
        return true;
    }
    let mut maps = [Mapping::anon(0, 0, false, 0, 0); FORK_BATCH];
    let span = aging::WINDOW * PAGE_SIZE;
    let mut fit = true;
    let mut at = 0;
    loop {
        let n = mappings_from(r, at, &mut maps);
        if n == 0 {
            return fit;
        }
        at += n;
        fit &= age_mappings(r, owner, ages, &maps[..n], span);
    }
}

/// One aging pass over the shared objects charged to the Domain `key`, for its
/// slot `owner`, as [`age_slots`] does for its private mappings: the objects'
/// slots say what is resident, and every recorded mapping of an object is
/// asked for the Accessed bits of its pages (the object's holders are its
/// reverse map). `false`: a chunk did not fit in the table.
pub fn age_objects(key: u32, owner: usize, ages: &mut Ages) -> bool {
    if aging::CHUNKS == 0 {
        return true;
    }
    let harvest = |root: usize, va: usize, pages: usize| ARCH.harvest_accessed(root, va, pages);
    let mut fit = true;
    let mut from = 0;
    while let Some(o) = memobj::memobj_age_next(key, from, &harvest) {
        from = o.next;
        fit &= ages.observe(owner, memobj::pool_container(o.ident) as usize, 0, bits(0, o.pages), o.resident, o.accessed);
    }
    fit
}

/// The resident pages of the window of `span` bytes at `base`, in the bits of
/// `scope`, and the ones the harvest found used: both read with the space's
/// lock held. `None`: the space ended.
fn look_window(r: SpaceRef, base: usize, first: usize, last: usize, obj: usize) -> Option<(u64, u64)> {
    let sp = r.lock().filter(|sp| sp.recorded)?;
    let (m, o) = sp.anon_at(base + first * PAGE_SIZE).filter(|(m, _)| m.anon_obj() == Some(obj))?;
    let mut resident = 0u64;
    for i in first..last {
        let va = base + i * PAGE_SIZE;
        if va < m.start || va >= m.end {
            continue;
        }
        let frame = slot::frame_of(o.look(m.page_index(va)).0);
        // Canary `age-slots-ignored-canary`: every page of the window counts as
        // resident, whatever its slot says.
        if frame.is_some_and(|f| pmm::desc_of(f).is_some() && !crate::cow_table::page_is_shared(f))
            || cfg!(feature = "age-slots-ignored-canary")
        {
            resident |= 1 << i;
        }
    }
    if resident == 0 || vmm::leaf_level(r.root(), base + resident.trailing_zeros() as usize * PAGE_SIZE) != Some(0) {
        return Some((0, 0));
    }
    // Only the span that holds them: the Accessed bit of a page another
    // mapping owns is not ours to clear.
    let (lo, hi) = (resident.trailing_zeros() as usize, 64 - resident.leading_zeros() as usize);
    Some((resident, ARCH.harvest_accessed(r.root(), base + lo * PAGE_SIZE, hi - lo) << lo))
}

/// [`age_slots`] over `maps`: `false` when a chunk did not fit.
fn age_mappings(r: SpaceRef, owner: usize, ages: &mut Ages, maps: &[Mapping], span: usize) -> bool {
    let root = r.root();
    let mut fit = true;
    for reg in maps {
        let Some(obj) = reg.anon_obj() else { continue };
        let mut base = reg.start & !(span - 1);
        while base < reg.end {
            // The pages of this window inside the mapping.
            let first = reg.start.max(base).div_ceil(PAGE_SIZE) - base / PAGE_SIZE;
            let last = reg.end.min(base + span).div_ceil(PAGE_SIZE) - base / PAGE_SIZE;
            let scope = bits(first, last);
            let Some((resident, accessed)) = look_window(r, base, first, last, obj) else { return fit };
            let vpn = base / PAGE_SIZE;
            match u32::try_from(vpn >> aging::WINDOW_SHIFT) {
                Ok(chunk) => fit &= ages.observe(owner, root, chunk, scope, resident, accessed),
                Err(_) => fit = false,
            }
            base += span;
        }
    }
    fit
}

/// Bits `[first, last)` of a `u64`.
fn bits(first: usize, last: usize) -> u64 {
    let upto = if last >= 64 { u64::MAX } else { (1u64 << last) - 1 };
    upto & !((1u64 << first) - 1)
}

/// Reservation slots: one per task slot up to 64 (a reservation is a block of
/// an address space with a fault in flight in it; the pool runs out long
/// before the task table does, and a fault that finds it full takes a plain
/// page). None when reservations are off.
const RESV_SLOTS: usize = if !resv::ENABLED {
    0
} else if (azos_limits::MAX_TASKS as usize) < 8 {
    8
} else if (azos_limits::MAX_TASKS as usize) > 64 {
    64
} else {
    azos_limits::MAX_TASKS as usize
};

/// The reservations. Taken for lookups and bit flips only, IRQ-safe, never
/// held across the page allocator, a zero, or a space's lock.
static RESVS: SpinLock<ResvTable<RESV_SLOTS>> = SpinLock::new(ResvTable::new());

/// Free blocks the allocator must still have for a new reservation: a
/// reservation is a bet that its whole block gets used, not worth placing
/// while memory is tight.
const RESV_MIN_FREE_BLOCKS: usize = 4;

/// Give the frames of a broken reservation that no thread holds back to the
/// allocator.
fn release_unused(r: resv::Resv) {
    for pa in r.unused() {
        let _ = pmm::free_page(PhysAddr::new(pa));
    }
}

/// Break every reservation of `root` whose block overlaps `[s, e)`.
fn break_range(root: usize, s: usize, e: usize) {
    if !resv::ENABLED {
        return;
    }
    loop {
        let r = RESVS.lock_irqsave().take_overlapping(root, s, e);
        match r {
            Some(r) => release_unused(r),
            None => return,
        }
    }
}

/// Before a fork copies the space `r` (`cow::fork_cow_shared_held`, then
/// [`fork_clone`]): wait for the stores in flight in it to end and keep the
/// reclaimer from starting more, stop any block of it being promoted, break its
/// reservations, and split the blocks already promoted (the clone shares 4 KiB
/// leaves only). `false`: a block could not be split, the fork is to be
/// refused. Call [`fork_end`] after the clone either way. Free for a space
/// without mappings. Forks of one space may overlap (threads forking at once):
/// the space counts them, and promotion and reclaim resume when the last is over.
///
/// A page in transit is in no frame the clone can share and not yet in the pool
/// the child is given a share of; it is the one state a fork cannot copy, which
/// is why it is waited out and not skipped. The wait sleeps (a fork runs in a
/// syscall, outside every lock of this module).
pub fn fork_begin(r: SpaceRef) -> bool {
    if !reclaim_hold(r) {
        return true;
    }
    if !resv::ENABLED {
        return true;
    }
    // A promotion that passed its checks before the flag went up finished
    // under the space's lock, which the block above took after it.
    break_root(r.root());
    vmm::demote_all_user_megas(r.root())
}

/// The fork of `r` is over (its walk, and the clone of its mappings into the
/// child's, [`fork_clone`]): the parent's pages are copy-on-write, so nothing
/// of it can be promoted until it is filled afresh, and the reclaimer may take
/// pages of it again and its faults restore them.
pub fn fork_end(r: SpaceRef) {
    reclaim_release(r);
}

/// A fork's hold on its parent's space ([`fork_begin`] to [`fork_end`]), from
/// its walk until the child's mappings are cloned: while it lives the
/// reclaimer takes no page of the parent and no restore of the parent installs
/// (one decided before the hold is refused at its install and waits), so the
/// clone of the parent's objects ([`fork_clone`]) finds every page out of
/// memory still out, behind the marker the pool's share names. Dropping it is
/// the fork's end.
pub struct ForkHold(Option<SpaceRef>);

impl ForkHold {
    /// A hold on `r`, whose [`fork_begin`] succeeded (none: a root without
    /// records).
    pub(crate) fn new(r: Option<SpaceRef>) -> Self {
        // Canary `fork-hold-canary`: the hold ends with the walk, so a
        // sibling's restore or store runs while the markers are copied.
        if cfg!(feature = "fork-hold-canary") {
            if let Some(r) = r {
                fork_end(r);
            }
            return ForkHold(None);
        }
        ForkHold(r)
    }
}

impl Drop for ForkHold {
    fn drop(&mut self) {
        if let Some(r) = self.0.take() {
            fork_end(r);
        }
    }
}

/// Wait for the stores in flight in `r` to end and keep the reclaimer from
/// starting more until [`reclaim_release`]. Counted, so holds nest and overlap.
/// `false`: the space has no records (no mappings), so nothing is held.
/// Sleeps while a store is in flight: call it outside every lock of this module.
fn reclaim_hold(r: SpaceRef) -> bool {
    loop {
        let seen = MARKER_SEQ.load(Ordering::Acquire);
        {
            let Some(mut sp) = r.lock().filter(|sp| sp.recorded) else { return false };
            if sp.reclaiming == 0 {
                sp.forking += 1;
                return true;
            }
        }
        MARKER_WAIT.wait_if_for(azos_sync::waitstat::Site::PagerStore, || MARKER_SEQ.load(Ordering::Acquire) == seen);
    }
}

fn reclaim_release(r: SpaceRef) {
    if let Some(mut sp) = r.lock().filter(|sp| sp.recorded) {
        sp.forking = sp.forking.saturating_sub(1);
    }
    // The restores that waited for the hold to end.
    store_ended();
}

/// The reclaimer takes no page out of a space for as long as this lives, and
/// none is in flight when it is made ([`reclaim_pause`]).
pub struct ReclaimPause(SpaceRef);

impl Drop for ReclaimPause {
    fn drop(&mut self) {
        reclaim_release(self.0);
    }
}

/// Hold the reclaimer off `r` while its leaves are rewritten in place
/// (`mprotect`): a leaf the reclaimer swaps for its `InTransit` marker between
/// the rewrite's read and its store would be overwritten with a valid leaf on a
/// frame the store then frees, and a store that fails (`keep`) puts back the
/// leaf it took out, with the permission it had then.
pub fn reclaim_pause(r: SpaceRef) -> Option<ReclaimPause> {
    reclaim_hold(r).then_some(ReclaimPause(r))
}

/// Break every reservation of `root`.
fn break_root(root: usize) {
    if !resv::ENABLED {
        return;
    }
    loop {
        let r = RESVS.lock_irqsave().take_root(root);
        match r {
            Some(r) => release_unused(r),
            None => return,
        }
    }
}

/// Break the richest reservation of any space, for an allocator that ran dry.
/// `false` when there is none.
fn reclaim_reservation() -> bool {
    let r = RESVS.lock_irqsave().take_richest();
    match r {
        Some(r) => {
            release_unused(r);
            true
        }
        None => false,
    }
}

/// Where a faulting page's frame comes from.
#[derive(Clone, Copy)]
enum Source {
    /// A page of its own, already zeroed.
    Plain(PhysAddr),
    /// The frame the slot already names (its leaf is missing): nothing to give back.
    Held(PhysAddr),
    /// Frame `idx` of the block's reservation (`run` is the run's base), zeroed.
    Run { run: usize, idx: usize, frame: PhysAddr },
}

impl Source {
    /// A frame whose install did not happen: back to where it came from.
    fn give_back(self, root: usize, block: usize) {
        match self {
            Source::Plain(f) => {
                let _ = pmm::free_page(f);
            }
            Source::Held(_) => {}
            Source::Run { run, idx, frame } => {
                // The reservation takes it back; if it is gone, the frame is
                // this thread's to free.
                if !RESVS.lock_irqsave().unclaim(root, block, run, idx) {
                    let _ = pmm::free_page(frame);
                }
            }
        }
    }
}

/// Make a reservation for the block at `block` of `root`, if the block is
/// untouched and memory allows. `true` when the table holds one for the block
/// afterwards (also when another thread made it first).
fn make_reservation(root: usize, block: usize) -> bool {
    if pmm::free_pages() < RESV_MIN_FREE_BLOCKS * resv::BLOCK_PAGES || !vmm::user_block_untouched(root, block) {
        return false;
    }
    // SAFETY: no frame of the run reaches a reader before `claim` hands it out
    // and the fault path zeroes it (`resolve_fault`).
    let Ok(run) = (unsafe { pmm::alloc_contiguous_aligned_uninit(resv::BLOCK_PAGES, resv::BLOCK_SIZE) }) else {
        return false;
    };
    let kept = RESVS.lock_irqsave().insert(root, block, run.as_usize()).is_ok();
    if !kept {
        // Full, or another thread's was in first: ours goes back whole.
        for i in 0..resv::BLOCK_PAGES {
            let _ = pmm::free_page(PhysAddr::new(run.as_usize() + i * PAGE_SIZE));
        }
        return RESVS.lock_irqsave().find(root, block).is_some();
    }
    true
}

/// The frame for the fault at `page` from the block's reservation, making the
/// reservation first when the block qualifies. `None`: take a plain page.
fn run_frame(root: usize, page: usize, m: &Mapping) -> Option<Source> {
    let block = resv::block_of(page);
    if m.anon_obj().is_none() || !resv::covers(m.start, m.end, block) {
        return None;
    }
    let idx = resv::index_of(page);
    let mut made = false;
    loop {
        let c = RESVS.lock_irqsave().claim(root, block, idx);
        match c {
            Claim::Frame { run, pa } => {
                let frame = PhysAddr::new(pa);
                // The one zero of this page, outside every lock.
                pmm::zero_frame(frame);
                return Some(Source::Run { run, idx, frame });
            }
            // Another thread holds this page's frame and is about to install
            // it. Not waited for: that thread may be preempted between its
            // claim and its install, and a retry loop here would spin against
            // it on one hart. A plain page races it for the entry; the loser
            // gives its frame back (the reservation takes its own back, and
            // the block then never completes, so it is not promoted).
            Claim::Busy => return None,
            Claim::Installed => return None,
            Claim::None if !made => {
                made = true;
                if !make_reservation(root, block) {
                    return None;
                }
            }
            Claim::None => return None,
        }
    }
}

/// A page of a reservation is installed: when it was the last, swap the
/// block's table for one leaf.
fn after_install(r: SpaceRef, block: usize, run: usize, idx: usize, write: bool) {
    let root = r.root();
    let filled = RESVS.lock_irqsave().installed(root, block, run, idx);
    if !matches!(filled, Filled::Complete(_)) {
        return;
    }
    // Under the space's lock: the mapping is still the one whole record that
    // lets a leaf map the block, so no `munmap` or `mprotect` has cut it, and
    // none can start its sweep before the swap is done. The block's slots keep
    // naming its frames, one each.
    let old = r.lock().filter(|sp| sp.recorded).and_then(|sp| {
        let whole = sp.set.find(block).is_some_and(|m| {
            resv::covers(m.start, m.end, block) && m.write == write && m.anon_obj().is_some()
        }) && sp.forking == 0;
        if whole { vmm::promote_user_block(root, block, run, write) } else { None }
    });
    if let Some((l0, flushed)) = old {
        vmm::promote_finish(root, block, l0, flushed);
    }
}

/// Reserve `[start, end)` in the address space `r` as anonymous memory,
/// readable and writable iff `write`: a mapping of the object of the
/// anonymous mapping next to it with the same permission (below or above it,
/// whose record it then folds into), or of a new object of the space's.
/// Commits nothing. `Full` when the space's records are exhausted (or it is
/// no space any more, or no object can be made): the caller commits the range
/// eagerly instead.
///
/// `Overlap` when the range is not vacant: a mapping holds part of it, or
/// something is mapped or marked there in the page table (or reaching it
/// enters a kernel-shared table): the eager path refuses such a range
/// through `map`'s `AlreadyMapped`, and so must a reservation.
pub fn reserve(r: SpaceRef, start: usize, end: usize, write: bool) -> Result<(), MapError> {
    if start >= end {
        return Err(MapError::Invalid);
    }
    if !vmm::user_range_vacant(r.root(), start, end) {
        return Err(MapError::Overlap);
    }
    // The object's page numbers are addresses (`anon_obj` module doc).
    let (lo, hi) = (start / PAGE_SIZE, end / PAGE_SIZE);
    {
        let mut sp = r.lock().ok_or(MapError::Full)?;
        if sp.recorded {
            if sp.set.covered_pages(start, end) != 0 {
                return Err(MapError::Overlap);
            }
            let below = sp.set.ending_at(start).map(|m| m.start);
            let above = sp.set.find(end).filter(|m| m.start == end).map(|m| m.start);
            let beside = below.into_iter().chain(above).find_map(|at| {
                let (m, o) = sp.anon_at(at)?;
                (m.write == write && o.holds(lo, hi)).then_some(m.anon_obj()).flatten()
            });
            if let Some(h) = beside {
                return sp.set.insert(Mapping::anon(start, end, write, h, lo));
            }
        }
    }
    let h = anon_obj::create(lo, hi - lo).ok_or(MapError::Full)?;
    let res = match r.lock() {
        Some(mut sp) => {
            sp.open();
            let res = sp.set.insert(Mapping::anon(start, end, write, h, lo));
            if res.is_err() && sp.set.is_empty() {
                sp.close();
            }
            res
        }
        None => Err(MapError::Full),
    };
    if res.is_err() {
        // SAFETY: never mapped.
        unsafe { anon_obj::destroy(h, r.root()) };
    }
    res
}

/// Reserve `[start, end)` as one piece of a file mapping: pages `off..` of the
/// page-cache object `obj`, readable and writable iff `write`; `shared` is
/// `MAP_SHARED`. Commits nothing, and charges nothing (the caller charges a
/// private mapping as it does `mmap`'s anonymous ones; a shared one is the
/// cache's memory). The mapping counts as one user of `obj`
/// ([`memobj::memobj_paged_region_add_ref`]) until it ends.
///
/// `Overlap` when the page table is not vacant there or a mapping holds part
/// of the range; `Full` when the space's records are exhausted.
pub fn reserve_file(
    r: SpaceRef,
    start: usize,
    end: usize,
    write: bool,
    shared: bool,
    obj: u32,
    off: usize,
) -> Result<(), MapError> {
    if !vmm::user_range_vacant(r.root(), start, end) {
        return Err(MapError::Overlap);
    }
    {
        let mut sp = r.lock().ok_or(MapError::Full)?;
        sp.open();
        let res = sp.set.insert(Mapping::file(start, end, write, shared, obj, off));
        if res.is_err() {
            if sp.set.is_empty() {
                sp.close();
            }
            return res;
        }
    }
    memobj::memobj_paged_region_add_ref(obj);
    Ok(())
}

/// Record `[start, end)` as a mapping of the shared object `obj` (a packed
/// reference): pages `0..` of the object. The caller placed the range, which its placement found vacant, and maps the
/// object's frames in it (before or after this). Charges nothing: the frames
/// are the object's.
///
/// `Overlap` when a mapping holds part of the range; `Full` when the space's
/// records are exhausted.
pub fn reserve_obj(r: SpaceRef, start: usize, end: usize, obj: u32) -> Result<(), MapError> {
    let mut sp = r.lock().ok_or(MapError::Full)?;
    sp.open();
    let res = sp.set.insert(Mapping::obj(start, end, obj, 0));
    if res.is_err() && sp.set.is_empty() {
        sp.close();
    }
    res
}

/// Record `[start, end)` as the physical range at `pa`, cached as `mem`,
/// readable and writable iff `write`; `inherit`: a fork gives the child the
/// same range. The caller placed the range and maps the frames in it after this
/// returns (a failure to map releases the record, which takes the leaves done
/// with it). Charges nothing: the range is the caller's to account for. Never
/// executable: a record carries no execute bit and the exec flip refuses it.
///
/// `Overlap` when a mapping holds part of the range; `Full` when the space's
/// records are exhausted.
pub fn reserve_phys(
    r: SpaceRef,
    start: usize,
    end: usize,
    write: bool,
    pa: usize,
    mem: MemType,
    inherit: bool,
) -> Result<(), MapError> {
    let mut sp = r.lock().ok_or(MapError::Full)?;
    sp.open();
    let res = sp.set.insert(Mapping::phys(start, end, write, pa, mem, inherit));
    if res.is_err() && sp.set.is_empty() {
        sp.close();
    }
    res
}

/// Has a mapping of an object been taken from its holder since `r` last looked
/// for stale records ([`reap_stale`])? One load.
#[inline]
pub fn stale_pending(r: SpaceRef) -> bool {
    r.stale_seen().load(Ordering::Relaxed) != memobj::memobj_stale_epoch()
}

/// Drop the records of `r`'s shared-object mappings that their object no longer
/// books: a MOVE, a revoke or a purge took the mapping's leaves away and left
/// the record to its own space; `dropped` is told each range, for the caller
/// to give its address back. Under the group's layout lock.
pub fn reap_stale(r: SpaceRef, mut dropped: impl FnMut(usize, usize)) {
    let epoch = memobj::memobj_stale_epoch();
    r.stale_seen().store(epoch, Ordering::Relaxed);
    let root = r.root();
    let mut buf = [Mapping::anon(0, 0, false, 0, 0); FORK_BATCH];
    let mut at = 0;
    loop {
        let n = mappings_from(r, at, &mut buf);
        if n == 0 {
            return;
        }
        let mut gone = 0;
        for m in &buf[..n] {
            if let Backing::Obj { obj } = m.backing {
                if !memobj::memobj_books_ref(obj, root, m.start) && release_range(r, m.start, m.end).is_ok() {
                    dropped(m.start, m.end);
                    gone += 1;
                }
            }
        }
        at += n - gone;
    }
}

/// Does any mapping hold a page of `[s, e)`?
pub fn covers(r: SpaceRef, s: usize, e: usize) -> bool {
    r.lock().is_some_and(|sp| sp.recorded && sp.set.covered_pages(s, e) != 0)
}

/// Does `[s, e)` touch a mapping of a shared object?
pub fn has_obj(r: SpaceRef, s: usize, e: usize) -> bool {
    r.lock().is_some_and(|sp| sp.recorded && sp.set.has_obj(s, e))
}

/// Is the one mapping of `r` that starts at `s` the physical range
/// `[s, e)` at `pa`?
pub fn is_phys_range(r: SpaceRef, s: usize, e: usize, pa: usize) -> bool {
    r.lock().is_some_and(|sp| {
        sp.recorded
            && sp.set.find(s).is_some_and(|m| {
                m.start == s && m.end == e && matches!(m.backing, Backing::Phys { .. }) && m.off == pa >> azos_arch_api::PAGE_SHIFT
            })
    })
}

/// Does `[s, e)` touch a physical range?
pub fn has_phys(r: SpaceRef, s: usize, e: usize) -> bool {
    r.lock().is_some_and(|sp| sp.recorded && sp.set.has_phys(s, e))
}

/// Clear the leaves of a mapping of frames another owner holds: the shared
/// file's cache frames, a shared object's, a physical range. The space's sweeps
/// free every user leaf they find, so these are cleared first, with the
/// shootdown and without a free.
///
/// Canary `mm-rmap-missing-canary`: the leaves stay, and the sweep frees the
/// object's frames under its other mappers.
fn unmap_shared(root: usize, a: usize, b: usize) {
    if cfg!(feature = "mm-rmap-missing-canary") {
        return;
    }
    vmm::unmap_user_range_keep(root, a, b);
}

/// A file mapping as [`file_regions_in`] reports it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FileRegion {
    pub start: usize,
    pub end: usize,
    pub obj: u32,
    /// The page of the object `start` is.
    pub off: usize,
    pub shared: bool,
}

impl FileRegion {
    /// What an array of them starts as.
    pub const NONE: FileRegion = FileRegion { start: 0, end: 0, obj: 0, off: 0, shared: false };
}

/// The file mappings `[s, e)` touches, into `out`; how many. `Invalid` when
/// the range would cut one (a file mapping goes whole or not at all), `Full`
/// when `out` is too short. Nothing changes.
pub fn file_regions_in(r: SpaceRef, s: usize, e: usize, out: &mut [FileRegion]) -> Result<usize, MapError> {
    let Some(sp) = r.lock().filter(|sp| sp.recorded) else { return Ok(0) };
    let set = &sp.set;
    if !set.whole_cut_ok(s, e) {
        return Err(MapError::Invalid);
    }
    let mut n = 0;
    for m in set.as_slice() {
        if let Backing::File { obj, shared } = m.backing {
            if m.start < e && s < m.end {
                if n == out.len() {
                    return Err(MapError::Full);
                }
                out[n] = FileRegion { start: m.start, end: m.end, obj, off: m.off, shared };
                n += 1;
            }
        }
    }
    Ok(n)
}

/// Does `[s, e)` touch a file piece or a shared object's mapping?
pub fn has_whole(r: SpaceRef, s: usize, e: usize) -> bool {
    r.lock().is_some_and(|sp| sp.recorded && sp.set.has_whole(s, e))
}

/// Resolve a fault in a file mapping (`r`, copied out of the set, of the
/// object `obj`; `page` the faulting page). The same two phases as
/// [`resolve_fault`]: the page is supplied with no lock held, then the mapping
/// is found again and the entry installed under the lock.
///
/// * **Shared**: the cache's frame ([`memobj::memobj_paged_frame_pinned_ref`]) is installed with the
///   mapping's permissions. The mapper's record in the object (made by the
///   syscall layer when it mapped) is what lets the cache drop the page from
///   this space, so after the install the cache is asked again: the same frame
///   means the install is covered, anything else means the page was dropped
///   between the lookup and the install, and the install is undone (the retry
///   faults again).
/// * **Private**: a frame of the task's own, the page's bytes copied in from the
///   cache and zeros after them. It is owned (munmap and the space's end free
///   it) and was charged when the mapping was reserved.
fn resolve_file_fault(space: SpaceRef, page: usize, r: &Mapping, obj: u32, shared: bool) -> KResult<()> {
    let idx = r.page_index(page);
    let mut _pin = InstallHold(None);
    let frame = if shared {
        let f = memobj::memobj_paged_frame_pinned_ref(obj, idx, r.write).map(PhysAddr::new).map_err(file_err)?;
        _pin = InstallHold(Some((obj, idx)));
        f
    } else {
        // SAFETY: filled right below, before the entry that exposes it exists.
        let f = unsafe { pmm::alloc_page_uninit()? };
        // SAFETY: a frame this call owns, mapped by the direct map.
        let bytes = unsafe { core::slice::from_raw_parts_mut(addr::phys_to_virt(f.as_usize()) as *mut u8, PAGE_SIZE) };
        match memobj::memobj_paged_read_ref(obj, idx * PAGE_SIZE, bytes).map_err(file_err) {
            Ok(n) => bytes[n.min(PAGE_SIZE)..].fill(0),
            Err(e) => {
                let _ = pmm::free_page(f);
                return Err(e);
            }
        }
        f
    };
    // A private mapping was charged whole when it was made; a shared one is the
    // cache's memory and promised nothing.
    let kind = if shared { Leaf::Cache { obj, idx } } else { Leaf::Owned };
    install_leaf(space, page, r, frame, r.write, kind)
}

/// The object's hold on a frame a fault is about to put in a leaf, until the
/// install is over (`memobj_fault_look`, `memobj_paged_frame_pinned_ref`).
struct InstallHold(Option<(u32, usize)>);

impl Drop for InstallHold {
    fn drop(&mut self) {
        if let Some((obj, idx)) = self.0 {
            memobj::memobj_install_done_ref(obj, idx);
        }
    }
}

/// Whose frame an [`install_leaf`] puts in a leaf.
#[derive(Clone, Copy)]
enum Leaf {
    /// A private copy of a file page: the space owns it and frees it if the
    /// install does not happen.
    Owned,
    /// A frame the file cache keeps: page `idx` of `obj`, which must still
    /// name the frame once the leaf is written, or the leaf goes. The space
    /// counts the page as committed.
    Cache { obj: u32, idx: usize },
    /// A frame a shared object keeps: page `idx` of `obj`, which must still
    /// map it into this space and name the frame once the leaf is written, or
    /// the leaf goes (an unmap or a revoke ran before the leaf existed). A
    /// shared object's pages are not the space's commitment: its teardown
    /// counts no leaf of one.
    Shared { obj: u32, idx: usize },
}

/// Write the leaf of `page` for `frame` into the space, if the mapping the fault
/// found is still the page's and nothing is mapped there, and settle what the
/// kind of page asks after it ([`Leaf`]). `Ok` also when the install did not
/// happen for a reason the retry decides (the mapping changed, a sibling won).
fn install_leaf(space: SpaceRef, page: usize, r: &Mapping, frame: PhysAddr, write: bool, kind: Leaf) -> KResult<()> {
    let root = space.root();
    let owned = matches!(kind, Leaf::Owned);
    let give_back = |f: PhysAddr| {
        if owned {
            let _ = pmm::free_page(f);
        }
    };
    let pte_ptr = match walk_installing(root, page, owned) {
        Ok(Some(Leaf0(p))) => p,
        // A block leaf maps the page: the access retries on it.
        Ok(None) => {
            give_back(frame);
            return Ok(());
        }
        Err(e) => {
            give_back(frame);
            return Err(e);
        }
    };
    let perms = PagePerms { user: true, read: true, write, exec: false, accessed: true, dirty: write, ..PagePerms::USER_RW };
    let new = match ARCH.pte_make_leaf(frame.as_usize(), perms, 0) {
        Ok(w) => w,
        Err(_) => {
            give_back(frame);
            return Err(KernelError::InvalidArg);
        }
    };

    #[cfg(not(target_os = "none"))]
    {
        let h = INSTALL_HOOK.lock().take();
        if let Some(h) = h {
            h();
        }
    }
    let same = space.lock().filter(|sp| {
        sp.recorded && sp.set.find(page).is_some_and(|now| now.write == r.write && now.backing == r.backing)
    });
    let Some(mut t) = same else {
        // Unmapped or re-protected since the lookup: retry on the new layout.
        give_back(frame);
        return Ok(());
    };
    // SAFETY: `pte_ptr` is an aligned entry of a live table page (the mapping
    // still exists, so `munmap` has not swept it).
    let old = unsafe { core::ptr::read_volatile(pte_ptr) };
    if old != ARCH.pte_empty() {
        drop(t);
        give_back(frame);
        return if ARCH.pte_is_valid(old) { Ok(()) } else { Err(KernelError::AlreadyMapped) };
    }
    // SAFETY: as above.
    let slot = unsafe { &*(pte_ptr as *const AtomicU64) };
    if crate::pt::pt_cas(slot, old, new).is_err() {
        drop(t);
        give_back(frame);
        return Ok(());
    }
    let counted = !matches!(kind, Leaf::Shared { .. });
    if counted {
        t.committed += 1;
    }
    drop(t);
    ARCH.flush_tlb_page(page);
    let covered = match kind {
        Leaf::Owned => return Ok(()),
        Leaf::Cache { obj, idx } => memobj::memobj_page_phys_ref(obj, idx).ok().flatten().map(PhysAddr::new) == Some(frame),
        Leaf::Shared { obj, idx } => memobj::memobj_maps_frame(obj, root, idx, frame.as_usize(), write),
    };
    if !covered {
        // The object let the page go before the install could be covered.
        vmm::unmap(root, page);
        if counted {
            if let Some(mut sp) = space.lock().filter(|sp| sp.recorded) {
                sp.committed = sp.committed.saturating_sub(1);
            }
        }
    }
    Ok(())
}

/// A restore claimed on a shared object's page (`ObjLook::Restore`): given up,
/// and the faults that wait for it woken, unless the restore was installed.
struct RestoreClaim {
    obj: u32,
    idx: usize,
    installed: bool,
}

impl Drop for RestoreClaim {
    fn drop(&mut self) {
        // Canary `swap-abort-leaves-claim-canary`: a restore that failed keeps
        // its claim, and the page cannot be asked for again.
        if !self.installed && !cfg!(feature = "swap-abort-leaves-claim-canary") {
            memobj::memobj_restore_abort(self.obj, self.idx);
        }
        store_ended();
    }
}

/// Bring back page `idx` of the object `obj`, whose restore the caller claimed
/// ([`memobj::ObjLook::Restore`], [`memobj::RestoreClaim::Claimed`]): the claim ends
/// here, installed or given up, and the faults waiting for it are woken. No lock
/// is held across the decompression or the swap device (rule F1).
fn restore_claimed(obj: u32, idx: usize) -> KResult<()> {
    let mut claim = RestoreClaim { obj, idx, installed: false };
    let container = memobj::pool_container(obj);
    // The page is out, so the pool has it; an entry that is gone is a page
    // lost, and the task that touched it dies.
    let (frame, gen, owner) =
        zpool_restore_at(container, idx as u64, PageMarker::Compressed, None)?.ok_or(KernelError::InvalidArg)?;
    // The charge is made in the hold that installs the page.
    if !memobj::memobj_restore_install(obj, idx, frame.as_usize()) {
        // The object ended while the page was fetched.
        let _ = pmm::free_page(frame);
        return Err(KernelError::NotMapped);
    }
    claim.installed = true;
    with_pool(|p| p.remove_if(container, idx as u64, gen));
    restore_wait(owner);
    Ok(())
}

/// Bring back every page of the object `obj` that is out, for a process that
/// is admitted to pinning its memory (a real-time class, a locked Domain): it
/// has none out from then on. A page a store is moving is waited for. `Err` when a page cannot be brought back; nothing is half done
/// that matters, the pages restored stay in memory.
pub fn restore_object(obj: u32, pages: usize) -> KResult<()> {
    for idx in 0..pages {
        let mut tries = 0;
        loop {
            let seq = MARKER_SEQ.load(Ordering::Acquire);
            match memobj::memobj_claim_restore(obj, idx) {
                memobj::RestoreClaim::Claimed => {
                    restore_claimed(obj, idx)?;
                    break;
                }
                memobj::RestoreClaim::Resident | memobj::RestoreClaim::Gone => break,
                memobj::RestoreClaim::Moving => {
                    tries += 1;
                    if tries > FAULT_TRIES {
                        return Err(KernelError::CapacityFull);
                    }
                    MARKER_WAIT.wait_if_for(azos_sync::waitstat::Site::PagerStore, || MARKER_SEQ.load(Ordering::Acquire) == seq);
                }
            }
        }
    }
    Ok(())
}

/// [`restore_object`] for every swappable object the process `tid` holds.
pub fn restore_objects_of(tid: u32) -> KResult<()> {
    restore_each(|from| memobj::memobj_out_object_of(tid, from))
}

/// [`restore_object`] for every swappable object a process of the Domain `key`
/// holds: the Domain is being locked (an exec into a `mem = "locked"` row) with
/// live tasks, and the lock is already in force, so no storm takes another.
///
/// Canary `pin-late-canary`: nothing comes back at the lock; the pages stay out
/// until a mapper touches them, on its real-time path.
pub fn restore_domain_objects(key: u32) -> KResult<()> {
    if cfg!(feature = "pin-late-canary") {
        return Ok(());
    }
    restore_each(|from| memobj::memobj_out_object_in_domain(key, from))
}

/// The admission of a Domain lock with live processes (an exec into a `mem =
/// "locked"` row, `azos_sched::process`): `lock(true)` puts the lock in force
/// first, so a storm takes no more of their objects' pages, then every page they
/// have out comes back ([`restore_domain_objects`]). When one cannot,
/// `lock(false)` takes the lock back and the refusal is a `pin-restore` record
/// of site 4 with `tid`, the task that asked, its subject.
///
/// Canaries: `domain-restore-before-lock-canary` (the pages come back before the
/// lock lands, so a storm in between takes one again), `domain-lock-kept-canary`
/// (a refusal leaves the Domain locked), `domain-lock-unrecorded-canary` (a
/// refusal writes no record).
pub fn admit_domain_lock(key: u32, tid: u32, lock: &dyn Fn(bool)) -> KResult<()> {
    let restored = if cfg!(feature = "domain-restore-before-lock-canary") {
        let r = restore_domain_objects(key);
        between_lock_and_restore();
        lock(true);
        r
    } else {
        lock(true);
        between_lock_and_restore();
        restore_domain_objects(key)
    };
    let Err(e) = restored else { return Ok(()) };
    if !cfg!(feature = "domain-lock-kept-canary") {
        lock(false);
    }
    if !cfg!(feature = "domain-lock-unrecorded-canary") {
        let errno = if e == KernelError::OutOfMemory { azos_abi::error::Status::NoMemory } else { azos_abi::error::Status::Busy };
        azos_decision::record(azos_decision::Rule::PinRestore, azos_decision::Verdict::Refuse, tid, [0, 4, errno.to_syscall_ret().unsigned_abs()]);
    }
    Err(e)
}

/// Host suites only: what runs between a Domain lock and the restore of
/// [`admit_domain_lock`] (a storm, in the row that checks the order).
#[cfg(not(target_os = "none"))]
static ADMIT_HOOK: SpinLock<Option<fn()>> = SpinLock::new(None);

/// Host suites only: install or remove [`ADMIT_HOOK`].
#[cfg(not(target_os = "none"))]
pub fn shim_set_admit_hook(hook: Option<fn()>) {
    *ADMIT_HOOK.lock() = hook;
}

#[inline(always)]
fn between_lock_and_restore() {
    #[cfg(not(target_os = "none"))]
    if let Some(f) = *ADMIT_HOOK.lock() {
        f();
    }
}

fn restore_each(next: impl Fn(usize) -> Option<(usize, u32, usize)>) -> KResult<()> {
    let mut from = 0;
    while let Some((after, obj, pages)) = next(from) {
        restore_object(obj, pages)?;
        from = after;
    }
    Ok(())
}

/// Resolve a fault in a mapping of a shared object (`m`, of the object `obj`),
/// from the object's state ([`memobj::memobj_fault_look`]): a resident page is
/// installed, a page being stored is waited for, and a page that is out is
/// restored from the pool, with no lock held across the decompression or the
/// swap device, then installed by the next attempt. A page with neither frame
/// nor copy is not the pager's.
fn resolve_obj_fault(space: SpaceRef, page: usize, m: &Mapping, obj: u32, seq: u32) -> KResult<Step> {
    let idx = m.page_index(page);
    match memobj::memobj_fault_look(obj, space.root(), idx) {
        ObjLook::Gone => Err(KernelError::NotMapped),
        ObjLook::Wait => {
            MARKER_WAIT.wait_if_for(azos_sync::waitstat::Site::PagerStore, || MARKER_SEQ.load(Ordering::Acquire) == seq);
            Ok(Step::Again)
        }
        ObjLook::Frame { frame, write } => {
            let _hold = InstallHold(Some((obj, idx)));
            install_leaf(space, page, m, PhysAddr::new(frame), write, Leaf::Shared { obj, idx })?;
            Ok(Step::Done)
        }
        ObjLook::Restore => {
            restore_claimed(obj, idx)?;
            Ok(Step::Again)
        }
    }
}

/// Resolve a fault at `va` of the space `r` from its mapping's pager.
///
/// `NotMapped` when no mapping holds `va` (the caller kills the task, as
/// before demand paging). `Ok` when the access should retry: the page is now
/// present (installed here or by another thread first), or the mapping changed
/// under the fault (`mprotect`, `munmap`) and the retry decides afresh.
///
/// Two phases, so interrupts are never off across the pager or the walk: the
/// mapping and the page's slot word are copied out under the lock, the page
/// supplied (4 KiB zeroed) and the tables walked without it, then the lock is
/// retaken, the mapping and the slot found again and the entry installed. The
/// install is the only step under the lock besides the lookups, which is what
/// keeps `release_range`'s promise: no commit lands after a removal, because
/// every install re-finds its mapping. The same shape is what an IPC pager
/// needs: its `Pending` answer is a supply that finishes later.
///
/// **The slot decides.** What an anonymous page is, a zero page, a resident
/// page whose leaf is missing, a page in transit, a page in the pool, is read
/// from its object's slot ([`slot::resolve`]), never from its leaf, before
/// anything is supplied, and the install replaces exactly that slot word and
/// the leaf word read with it: whatever changed either in between (the
/// reclaimer, a fork, another fault) makes the install fail and the fault
/// start again, bounded by [`FAULT_TRIES`]. A page in transit is waited for.
/// The same two steps are why the kernel's own access to a user page
/// ([`vmm::translate_user`]) can rely on this: it does not return before the
/// page is resident or the access is hopeless.
///
/// A wait for a fork's hold on the space is no try: the fault waits as long as
/// the fork runs, so a kernel copy (which does not fault again) does not give
/// up on a page a long fork keeps out.
///
/// `AlreadyMapped` when a leaf maps the page at the first look: the fault was
/// not the pager's (a store to a read-only page, or a sibling's install the
/// caller tells apart, `vmm::handle_user_fault`). A page found mapped after an
/// attempt of this call raced is resolved.
pub fn resolve_fault(r: SpaceRef, va: usize) -> KResult<()> {
    let page = va & !(PAGE_SIZE - 1);
    let mut tries = 0;
    let mut first = true;
    while tries < FAULT_TRIES {
        let step = fault_once(r, page)?;
        if matches!(step, Step::Mapped) && first {
            return Err(KernelError::AlreadyMapped);
        }
        first = false;
        match step {
            Step::Done | Step::Mapped => return Ok(()),
            // Canary `fork-wait-counted-canary`: the wait counts as a try.
            Step::Held if !cfg!(feature = "fork-wait-counted-canary") => {}
            Step::Held | Step::Again => tries += 1,
        }
    }
    // Still racing after every try: the access retries, and faults again.
    Ok(())
}

/// Attempts [`resolve_fault`] makes before it hands the retry back to the
/// access.
const FAULT_TRIES: usize = 8;

/// How one attempt ended.
enum Step {
    /// Resolved, or nothing left to resolve here: the access retries.
    Done,
    /// A leaf maps the page (its frame's, or a promoted block's).
    Mapped,
    /// The slot or the mapping changed under the attempt: look again.
    Again,
    /// A fork holds the space (its clone of the objects runs): waited, look again.
    Held,
}

/// The word that maps `page` under `root` and the level of its entry (0: the
/// page's own 4 KiB leaf slot); empty when its table is not there yet.
fn peek(root: usize, page: usize) -> (u64, usize) {
    match vmm::walk_level(root, page, false, false) {
        // SAFETY: `walk_level` answers an aligned entry of a live table page.
        Ok((p, level)) => (unsafe { core::ptr::read_volatile(p) }, level),
        Err(_) => (ARCH.pte_empty(), 0),
    }
}

/// A page's 4 KiB leaf entry: the only entry a fault installs into.
#[derive(Clone, Copy)]
struct Leaf0(*mut u64);

/// Canary `fault-block-leaf-canary`: a block leaf's word (a promoted block's)
/// is taken for the page's own 4 KiB leaf, by the fault's decision and by its
/// install.
const BLOCK_LEAF_CHECKED: bool = !cfg!(feature = "fault-block-leaf-canary");

/// The walk of a fault that is about to install a page, building the tables it
/// needs. `promised`: the page was charged with its reservation, so a table is
/// taken from the Domain whatever the limit says ([`vmm::TableCharge::Promised`]).
/// `None` when a block leaf maps the page (a promoted block): it is resident,
/// and its word is no 4 KiB leaf to replace.
fn walk_installing(root: usize, page: usize, promised: bool) -> KResult<Option<Leaf0>> {
    // Canary `table-refusable-canary`: the table is refusable like any other,
    // and a touch at the limit dies for it.
    let promised = promised && !cfg!(feature = "table-refusable-canary");
    let (p, level) = vmm::walk_level(root, page, true, promised)?;
    Ok((level == 0 || !BLOCK_LEAF_CHECKED).then_some(Leaf0(p)))
}

fn fault_once(space: SpaceRef, page: usize) -> KResult<Step> {
    let root = space.root();
    // The store counter first, then the slot: a store that ends between the
    // two moves the counter, and the wait below does not sleep.
    let seq = MARKER_SEQ.load(Ordering::Acquire);
    let (m, word, missing, forking) = {
        let sp = space.lock().filter(|sp| sp.recorded).ok_or(KernelError::NotMapped)?;
        match sp.anon_at(page) {
            Some((m, o)) => {
                let (word, missing) = o.look(m.page_index(page));
                (*m, word, missing, sp.forking != 0)
            }
            None => (*sp.set.find(page).ok_or(KernelError::NotMapped)?, slot::EMPTY, 0, false),
        }
    };
    // Mappings are made below the stack and above the null guard, but the
    // walk below allocates tables: never into a table the kernel shares.
    if vmm::write_would_enter_kernel_table(root, page) {
        return Err(KernelError::InvalidArg);
    }
    let (seen, level) = peek(root, page);
    let h = match m.backing {
        Backing::File { .. } if ARCH.pte_is_valid(seen) => return Ok(Step::Mapped),
        Backing::File { obj, shared } => {
            resolve_file_fault(space, page, &m, obj, shared)?;
            return Ok(Step::Done);
        }
        Backing::Obj { .. } | Backing::Phys { .. } if ARCH.pte_is_valid(seen) => return Ok(Step::Mapped),
        // The object's frames were mapped with the mapping: a missing leaf is a
        // page its reclaimer took or another mapper restored, and the object
        // says which.
        Backing::Obj { obj } => return resolve_obj_fault(space, page, &m, obj, seq),
        Backing::Phys { .. } => return Err(KernelError::NotMapped),
        Backing::Anon { obj } => obj,
    };
    let idx = m.page_index(page);
    // A block leaf maps the page (a promoted block): it is resident, and the
    // access retries on it.
    if level != 0 && ARCH.pte_is_valid(seen) && BLOCK_LEAF_CHECKED {
        return Ok(Step::Mapped);
    }
    // A word that is neither empty nor a leaf (a run break's parked entry)
    // is not the pager's to replace.
    if seen != ARCH.pte_empty() && !ARCH.pte_is_valid(seen) {
        return Err(KernelError::AlreadyMapped);
    }
    let leaf = ARCH.pte_is_valid(seen).then(|| ARCH.pte_phys(seen));
    let res = slot::resolve(word, leaf).ok_or(KernelError::InvalidArg)?;
    let stored = match res {
        Resolve::Present => return Ok(Step::Mapped),
        // A leaf the slot does not name is never replaced
        // (`slot::Resolve::Foreign`), and it is not the pager's: at the first
        // look the caller judges it by the access (a refusing leaf kills, as
        // for any mapped page), after a raced attempt the access retries.
        // Canary `fault-foreign-retry-canary`: it is looked at again, and
        // a refusing leaf faults for ever.
        Resolve::Foreign if cfg!(feature = "fault-foreign-retry-canary") => return Ok(Step::Again),
        Resolve::Foreign => return Ok(Step::Mapped),
        Resolve::Wait => {
            MARKER_WAIT.wait_if_for(azos_sync::waitstat::Site::PagerStore, || MARKER_SEQ.load(Ordering::Acquire) == seq);
            return Ok(Step::Again);
        }
        // A fork is copying the space's markers into its child: the page
        // stays out until it is done ([`ForkHold`]), and the fork's end wakes
        // the wait.
        Resolve::Restore(..) if forking => {
            MARKER_WAIT.wait_if_for(azos_sync::waitstat::Site::PagerStore, || MARKER_SEQ.load(Ordering::Acquire) == seq);
            return Ok(Step::Held);
        }
        Resolve::Restore(kind, gen) => Some((kind, gen)),
        Resolve::Supply | Resolve::Install(_) => None,
    };
    let block = resv::block_of(page);
    let mut restored = None;
    // A page the pool holds is not a reservation's to zero.
    let run = if resv::ENABLED && res == Resolve::Supply { run_frame(root, page, &m) } else { None };
    let src = match (res, run) {
        (Resolve::Install(f), _) => Source::Held(PhysAddr::new(f)),
        (_, Some(s)) => s,
        _ => {
            let req = PageRequest { obj: h, page: idx, write: m.write, space: space.key(), va: page, stored };
            match AnonPager.supply(&req)? {
                Supply::Frame(f) => Source::Plain(f),
                Supply::Restored(f, gen, owner) => {
                    restored = Some((gen, owner));
                    Source::Plain(f)
                }
                // Another thread restored the page first, and (the entry
                // being gone) the slot says what it is now.
                Supply::Raced => {
                    let same = space
                        .lock()
                        .is_some_and(|sp| anon_slot(&sp, page).is_some_and(|s| s.load(Ordering::Acquire) == word));
                    // The slot still names a page the pool no longer holds:
                    // it is lost, and the task that touched it dies.
                    return if same { Err(KernelError::InvalidArg) } else { Ok(Step::Again) };
                }
                Supply::Pending => return Err(KernelError::NotMapped),
            }
        }
    };
    let (Source::Plain(frame) | Source::Held(frame) | Source::Run { frame, .. }) = src;
    // The slot's storage, if it has none yet: taken now, never under the lock.
    let mut spare = match missing {
        0 => None,
        n => match Spare::take(root, n) {
            Ok(s) => Some(s),
            // `QuotaRefused`: the Domain is at its limit, which the trap tells
            // from a bad pointer (`vmm::UserFault::QuotaRefused`).
            Err(e) => {
                src.give_back(root, block);
                return Err(e);
            }
        },
    };
    let pte_ptr = match walk_installing(root, page, true) {
        Ok(Some(p)) => p,
        Ok(None) => {
            src.give_back(root, block);
            return Ok(Step::Done);
        }
        Err(e) => {
            src.give_back(root, block);
            return Err(e);
        }
    };
    let perms = PagePerms {
        user: true,
        read: true,
        write: m.write,
        exec: false,
        accessed: true,
        dirty: m.write,
        ..PagePerms::USER_RW
    };
    let new = match ARCH.pte_make_leaf(frame.as_usize(), perms, 0) {
        Ok(w) => w,
        Err(_) => {
            src.give_back(root, block);
            return Err(KernelError::InvalidArg);
        }
    };

    #[cfg(not(target_os = "none"))]
    {
        let h = INSTALL_HOOK.lock().take();
        if let Some(h) = h {
            h();
        }
    }
    let mut held = false;
    let installed = space.lock().filter(|sp| sp.recorded).is_some_and(|mut t| {
        // A fork began holding the space while this restore supplied: its
        // clone must see the page out. The next attempt waits
        // for the fork's end. Canary `fork-install-recheck-canary`.
        if stored.is_some() && t.forking != 0 && !cfg!(feature = "fork-install-recheck-canary") {
            held = true;
            return false;
        }
        // Unmapped or re-protected since the lookup: look again and let the
        // new layout answer (a removed mapping then kills, as any hole does).
        // Canary `mm-install-after-release-canary`: the mapping of the lookup
        // is believed, so a page `munmap` released is installed after it.
        let found = match t.anon_at(page) {
            // SAFETY (canary only): the object of the lookup's mapping, which
            // the row keeps alive through the pages it still maps.
            None if cfg!(feature = "mm-install-after-release-canary") => Some((&m, unsafe { anon_obj::get(h) })),
            f => f,
        };
        let Some((n, o)) = found else { return false };
        if n.write != m.write || n.backing != m.backing || n.page_index(page) != idx {
            return false;
        }
        // A slot with no storage now (its chunk freed by a `munmap` since
        // the first look) is looked at again.
        let slot = match spare.as_mut() {
            None => o.slot(idx),
            Some(sp) => o.slot_fill(idx, sp),
        };
        let Some(slot) = slot else { return false };
        // The entry the walk found must still be the page's: a promotion
        // (under this lock) takes the level-0 table away, and a split after it
        // may put a new table at the same level, so the level alone does not
        // tell. Walked again, without allocating, under the lock that
        // serialises promotion. Canary `fault-entry-rewalk-canary`.
        if !cfg!(feature = "fault-entry-rewalk-canary")
            && !vmm::walk_level(root, page, false, false).is_ok_and(|(p, level)| p == pte_ptr.0 && level == 0)
        {
            return false;
        }
        // SAFETY: `pte_ptr` is the page's level-0 entry in its live table:
        // found again just now, under the lock every promotion holds.
        let leaf_word = unsafe { &*(pte_ptr.0 as *const AtomicU64) };
        // Both words the decision was made on, or nothing: installs are
        // serialised by the space's lock, but the leaf is shared with walkers
        // that do not take it (a fork, `munmap`'s sweep).
        if slot.load(Ordering::Relaxed) != word
            || crate::pt::pt_cas(leaf_word, seen, new).is_err()
        {
            return false;
        }
        slot.store(slot::frame(frame.as_usize()), Ordering::Relaxed);
        if !matches!(src, Source::Held(_)) {
            t.committed += 1;
        }
        true
    });
    drop(spare);
    if held {
        held_hook();
    }
    if !installed {
        src.give_back(root, block);
        return Ok(Step::Again);
    }
    ARCH.flush_tlb_page(page);
    if let Some((gen, owner)) = restored {
        zpool_release(space.key(), page, gen);
        restore_hook(owner);
    }
    if let Source::Run { run, idx, .. } = src {
        after_install(space, block, run, idx, m.write);
    }
    Ok(Step::Done)
}

/// Is `va` reserved and not committed, and would its page be writable? For
/// the kernel's "may I copy into this user range" checks: a reserved page is
/// committed by the copy itself (`vmm::translate_user`).
pub fn reserved_writable(r: SpaceRef, va: usize) -> Option<bool> {
    let sp = r.lock().filter(|sp| sp.recorded)?;
    sp.set.find(va & !(PAGE_SIZE - 1)).map(|m| m.write)
}

/// Does a mapping hold `va`?
pub fn contains(r: SpaceRef, va: usize) -> bool {
    reserved_writable(r, va).is_some()
}

/// Most sub-ranges one removal can produce: one per record.
/// Records one pass of [`release_range`] cuts out; a range over more is cut in
/// passes, so the stack holds a few records, not a Kconfig's worth.
const MAX_PIECES: usize = 8;
/// Most slot chunks one removal frees: those of the largest `munmap`
/// (`MAX_MAP_BYTES`) and one at each end; any past that stay with
/// their object until it ends.
const CHUNKS_FREED: usize = MAX_MAP_BYTES / (anon_obj::PER_CHUNK * PAGE_SIZE) + 2;

/// Take `[s, e)` out of every mapping of the space `r`, for `munmap` and
/// `mprotect(PROT_NONE)`. Returns the reserved pages in the range that were
/// never committed: the caller discharges those itself, and its sweep frees
/// (and discharges) the committed ones. Call it **before** the sweep: once
/// it returns, no fault can commit a page in the range.
///
/// The slots of the anonymous pieces are emptied (their frames are the
/// sweep's to free, their pool pages go here), and an object no mapping names
/// any more goes with them.
///
/// `Full` (nothing changed) when cutting a mapping in two needs a record the
/// space does not have.
pub fn release_range(r: SpaceRef, s: usize, e: usize) -> Result<usize, MapError> {
    // A file or shared-object mapping goes whole or not at all, or the page
    // cache's count of mappings would be wrong (`MapSet::whole_cut_ok`): asked
    // of the whole range first, so no pass leaves a half-done cut.
    if !r.lock().filter(|sp| sp.recorded).is_none_or(|sp| sp.set.whole_cut_ok(s, e)) {
        return Err(MapError::Invalid);
    }
    // A range over more records than one pass holds is cut in passes, each
    // ending at a record's end, with one frame of the stack for all of them.
    // Only a record that holds the whole range needs a free record, and then it
    // is the only one: no later pass is refused.
    let (mut from, mut owed) = (s, 0);
    loop {
        let cut = pass_end(r, from, e);
        owed += release_pass(r, from, cut)?;
        if cut >= e {
            return Ok(owed);
        }
        from = cut;
    }
}

/// Where the pass over `[s, e)` ends: `e`, or the end of the last record that
/// fits [`MAX_PIECES`].
fn pass_end(r: SpaceRef, s: usize, e: usize) -> usize {
    // Canary `release-one-pass-canary`: one pass whatever the count.
    if cfg!(feature = "release-one-pass-canary") {
        return e;
    }
    let Some(sp) = r.lock().filter(|sp| sp.recorded) else { return e };
    if sp.set.overlapping(s, e) <= MAX_PIECES {
        return e;
    }
    let mut end = e;
    let mut k = 0;
    sp.set.for_each_overlap(s, e, |_, b, _| {
        k += 1;
        if k == MAX_PIECES {
            end = b;
        }
    });
    end
}

/// One pass of [`release_range`]: at most [`MAX_PIECES`] records of `[s, e)`.
fn release_pass(r: SpaceRef, s: usize, e: usize) -> Result<usize, MapError> {
    let root = r.root();
    // `(start, end, pays, backing, first object page)` of each piece.
    let mut pieces = [(0usize, 0usize, false, Backing::Anon { obj: 0 }, 0usize); MAX_PIECES];
    let mut np = 0;
    // The objects no mapping names after the cut.
    let mut dead = [0usize; MAX_PIECES];
    let mut nd = 0;
    {
        let Some(mut sp) = r.lock().filter(|sp| sp.recorded) else { return Ok(0) };
        sp.set.for_each_overlap(s, e, |a, b, m| {
            pieces[np] = (a, b, m.charged(), m.backing, m.page_index(a));
            np += 1;
        });
        if np == 0 {
            return Ok(0);
        }
        sp.set.remove_range(s, e)?;
        for &(_, _, _, backing, _) in &pieces[..np] {
            if let Backing::Anon { obj } = backing {
                if sp.set.naming(obj) == 0 && !dead[..nd].contains(&obj) {
                    dead[nd] = obj;
                    nd += 1;
                }
            }
        }
    }
    // The cut breaks every reservation it touches (no new frame comes out of
    // one for the removed part: the fault path needs the block whole).
    break_range(root, s, e);
    // Outside the lock: nothing can commit in these pieces any more, and a
    // piece is up to 16,384 pages (64 MiB) — not with interrupts off.
    // `paid`: reserved pages of the pieces the task paid for; the committed
    // ones of them are the sweep's to discharge, the rest are returned.
    let mut paid = 0usize;
    let mut committed = 0usize;
    let mut paid_committed = 0usize;
    for &(a, b, pays, backing, off) in &pieces[..np] {
        let n = (b - a) / PAGE_SIZE;
        let (here, out) = match backing {
            Backing::Anon { obj } => {
                // The pages of the pool in the piece are gone with it.
                zpool_discard(r.key(), a, b);
                // SAFETY: the object is destroyed below, after this; no
                // mapping names these pages any more, so nothing else reaches
                // their slots (`anon_obj` module doc).
                let o = unsafe { anon_obj::get(obj) };
                let (mut here, mut out) = (0usize, 0usize);
                o.for_each(off, off + n, |_, slot| match slot::decode(slot.swap(slot::EMPTY, Ordering::AcqRel)) {
                    Some(slot::Slot::Frame(_)) => here += 1,
                    // In transit: it was resident and has not given its charge
                    // back, and its store, which fails now, never will; it is a
                    // committed page of the space that the sweep does not see.
                    Some(slot::Slot::Marker(PageMarker::InTransit, _)) => committed += 1,
                    // In the pool (or swap): it gave its charge back when the
                    // reclaimer took it out, so nothing to return for it.
                    Some(slot::Slot::Marker(..)) => out += 1,
                    _ => {}
                });
                (here, out)
            }
            Backing::File { shared, .. } => {
                let mut here = 0usize;
                let mut va = a;
                while va < b {
                    here += matches!(vmm::user_page(root, va), vmm::UserPage::Leaf { .. }) as usize;
                    va += PAGE_SIZE;
                }
                if shared {
                    unmap_shared(root, a, b);
                }
                (here, 0)
            }
            Backing::Obj { .. } | Backing::Phys { .. } => {
                unmap_shared(root, a, b);
                (0, 0)
            }
        };
        committed += here;
        if pays {
            paid += n;
            paid_committed += here + out;
        }
    }
    // The slot chunks of the pieces no mapping of their object covers any
    // more, unhooked under the lock and freed after it.
    let mut chunks = [0usize; CHUNKS_FREED];
    let mut nc = 0;
    if let Some(mut sp) = r.lock().filter(|sp| sp.recorded) {
        sp.committed = sp.committed.saturating_sub(committed);
        if !cfg!(feature = "slot-chunk-kept-canary") {
            for &(a, b, _, backing, _) in &pieces[..np] {
                let Backing::Anon { obj } = backing else { continue };
                if dead[..nd].contains(&obj) {
                    continue;
                }
                let span = anon_obj::PER_CHUNK * PAGE_SIZE;
                let mut c = a / span;
                while c * span < b && nc < CHUNKS_FREED {
                    let (lo, hi) = (c * span, (c + 1) * span);
                    let covered = sp.set.as_slice().iter().any(|m| m.anon_obj() == Some(obj) && m.start < hi && lo < m.end);
                    if !covered {
                        // SAFETY: a mapping of the set named it before the cut
                        // and it is not dead: another mapping still names it.
                        if let Some(p) = unsafe { anon_obj::get(obj) }.take_chunk(c) {
                            chunks[nc] = p;
                            nc += 1;
                        }
                    }
                    c += 1;
                }
            }
        }
        if sp.set.is_empty() {
            sp.close();
        }
    }
    for &p in &chunks[..nc] {
        anon_obj::free_chunk(root, p);
    }
    for &obj in &dead[..nd] {
        // SAFETY: no mapping names it (above).
        unsafe { anon_obj::destroy(obj, root) };
    }
    // The file mappings are gone: their users in the page cache with them.
    for &(_, _, _, backing, _) in &pieces[..np] {
        if let Backing::File { obj, .. } = backing {
            memobj::memobj_paged_region_drop_ref(obj);
        }
    }
    Ok(paid - paid_committed)
}

/// Set the write permission of every mapped page in `[s, e)` (`mprotect` to
/// `PROT_READ` or read-write). Pages already committed are the caller's to
/// re-protect (`vmm::protect_user_range`). `Full`, nothing changed, when a
/// cut needs records the space does not have.
pub fn protect_range(r: SpaceRef, s: usize, e: usize, write: bool) -> Result<(), MapError> {
    let res = match r.lock().filter(|sp| sp.recorded) {
        // A file or shared-object mapping keeps the permission it was mapped
        // with: a shared file's dirty record in the page cache is made from it.
        Some(sp) if sp.set.has_whole(s, e) => Err(MapError::Invalid),
        Some(mut sp) => sp.set.protect_range(s, e, write),
        None => Ok(()),
    };
    // New permissions on part of a block, or the whole of one: the frames not
    // handed out yet go back, and what is installed is the sweep's.
    if res.is_ok() {
        break_range(r.root(), s, e);
    }
    res
}

/// How [`cow_swap`] ended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Swap {
    /// The leaf (and the slot) name the new frame.
    Swapped,
    /// The leaf is not the old word any more: nothing changed.
    Lost,
    /// A fork holds the space: nothing changed, and the break waits for the
    /// fork's end with [`wait_fork_end`] (the counter read before the look).
    Held(u32),
}

/// A copy-on-write break of the page at `va` under `root` swaps its leaf
/// (`leaf`) from `old` to `new`, a leaf on another frame: the leaf and, for a
/// page of an anonymous mapping of the space whose root it is (the running
/// task's, or another task's a kernel write reaches), its slot move together,
/// under the space's lock.
///
/// Not while a fork holds the space: a sibling of the forking thread may still
/// store through a writable translation of the old frame that the fork's
/// shootdown has not reached, and that frame is the child's from the fork on;
/// a break then would leave the store in the child and not in the parent's new
/// frame. The break waits for the fork's end and the store faults again.
/// Canary `cow-break-during-fork-canary`: it goes through.
///
/// Canary `cow-slot-canary`: the slot stays on the old frame.
pub(crate) fn cow_swap(root: usize, va: usize, leaf: &AtomicU64, old: u64, new: u64) -> Swap {
    let seq = MARKER_SEQ.load(Ordering::Acquire);
    let guard = crate::aspace::with_root(root).and_then(|r| r.lock());
    if guard.as_ref().is_some_and(|sp| sp.recorded && sp.forking != 0) && !cfg!(feature = "cow-break-during-fork-canary") {
        drop(guard);
        held_hook();
        return Swap::Held(seq);
    }
    let slot = guard.as_ref().and_then(|sp| anon_slot(sp, va));
    if crate::pt::pt_cas(leaf, old, new).is_err() {
        return Swap::Lost;
    }
    if let Some(s) = slot.filter(|_| !cfg!(feature = "cow-slot-canary")) {
        let _ = s.compare_exchange(
            slot::frame(ARCH.pte_phys(old)),
            slot::frame(ARCH.pte_phys(new)),
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
    Swap::Swapped
}

/// Sleep until the fork that held a space when the marker counter read `seq`
/// has ended (its end bumps the counter and wakes the queue).
pub(crate) fn wait_fork_end(seq: u32) {
    MARKER_WAIT.wait_if_for(azos_sync::waitstat::Site::PagerStore, || MARKER_SEQ.load(Ordering::Acquire) == seq);
}

/// Host suites only: run when a fault or a copy-on-write break finds its space
/// held by a fork and waits (a row tells "it waited" from "it was not looked at").
#[cfg(not(target_os = "none"))]
static HELD_HOOK: SpinLock<Option<fn()>> = SpinLock::new(None);

/// Host suites only: install or remove [`HELD_HOOK`].
#[cfg(not(target_os = "none"))]
pub fn shim_set_held_hook(hook: Option<fn()>) {
    *HELD_HOOK.lock() = hook;
}

#[cfg(not(target_os = "none"))]
fn held_hook() {
    let h = *HELD_HOOK.lock();
    if let Some(h) = h {
        h();
    }
}

#[cfg(target_os = "none")]
#[inline(always)]
fn held_hook() {}

/// The fork of the parent's (`parent`) mappings into its child (`child`): the
/// same records, each anonymous object of the parent cloned into one of the
/// child's ([`clone_slots`]: its slot words, every resident frame shared
/// copy-on-write and every compressed page a share of the pool's entry), and
/// the private file pages the fork's walk shared counted. Returns the reserved
/// pages the child holds uncommitted, for the caller to charge to the child.
///
/// The child's slots and leaves come from one read of each parent slot, so a
/// page a sibling thread commits during the fork is either the child's (read
/// after the commit, shared and counted) or a zero page of its own (read
/// before). The mapping set itself cannot change meanwhile (the caller holds
/// the group's `mm_lock`), and nothing runs on the child's table yet. The
/// child's leaf tables and slot chunks are built under a root that is not the
/// running task's, so the caller charges them (`take_current_pt_build`).
pub fn fork_clone(parent: SpaceRef, child: SpaceRef) -> Result<usize, MapError> {
    let r = fork_clone_twinned(parent, child);
    // The twins served this fork only.
    let mut buf = [Mapping::anon(0, 0, false, 0, 0); FORK_BATCH];
    let mut at = 0;
    loop {
        let n = mappings_from(parent, at, &mut buf);
        if n == 0 {
            break;
        }
        for h in buf[..n].iter().filter_map(Mapping::anon_obj) {
            // SAFETY: the parent's mappings cannot change (the caller holds
            // the group's `mm_lock`), so the object lives.
            unsafe { anon_obj::get(h) }.set_twin(0);
        }
        at += n;
    }
    r
}

fn fork_clone_twinned(parent: SpaceRef, child: SpaceRef) -> Result<usize, MapError> {
    // The records go a few at a time, each batch copied out under one space's
    // lock and in under the other's: no path holds two spaces' locks, and the
    // stack holds a batch, not a set. The parent's set cannot change
    // meanwhile (the caller holds the group's `mm_lock`), so its objects live.
    let mut buf = [Mapping::anon(0, 0, false, 0, 0); FORK_BATCH];
    let mut reserved = 0;
    let mut copied_any = false;
    let mut at = 0;
    loop {
        let n = {
            let Some(sp) = parent.lock().filter(|sp| sp.recorded) else { break };
            if at == 0 {
                reserved = sp.set.charged_pages();
            }
            let rs = &sp.set.as_slice()[at.min(sp.set.len())..];
            let n = rs.len().min(FORK_BATCH);
            buf[..n].copy_from_slice(&rs[..n]);
            n
        };
        if n == 0 {
            break;
        }
        // A shared file mapping is not inherited: its pages are the cache's
        // frames, which the fork walk leaves out of the child, as it does every
        // shared mapping. A physical range is, when its record says so.
        for m in buf[..n].iter().filter(|m| m.inherited()) {
            let mut cm = *m;
            let mut made = None;
            if let Backing::Anon { obj } = m.backing {
                // SAFETY: a mapping of the parent names it (above).
                let o = unsafe { anon_obj::get(obj) };
                if o.twin() == 0 {
                    let Some(t) = anon_obj::create_twin(o) else {
                        drop_records(child);
                        return Err(MapError::Full);
                    };
                    o.set_twin(t);
                    made = Some(t);
                }
                cm.backing = Backing::Anon { obj: o.twin() };
            }
            let res = match child.lock() {
                Some(mut c) => {
                    if !copied_any {
                        c.open();
                        c.committed = 0;
                        copied_any = true;
                    }
                    // In order and never joining (the parent's set is folded):
                    // no record more than the parent's.
                    c.set.insert(cm)
                }
                None => Err(MapError::Full),
            };
            if let Err(e) = res {
                if let Some(t) = made {
                    // SAFETY: just made, named by no mapping (`fork_clone`
                    // clears the parent's twins).
                    unsafe { anon_obj::destroy(t, child.root()) };
                }
                // No page-cache count was taken for the child's records yet.
                drop_records(child);
                return Err(e);
            }
            // The range's leaves, after its record: a refusal's `drop_records`
            // clears what was copied.
            if matches!(m.backing, Backing::Phys { .. }) {
                if let Err(e) = crate::cow::fork_share_range(parent.root(), child.root(), m.start, m.pages(), false) {
                    drop_records(child);
                    return Err(if e == KernelError::OutOfMemory { MapError::Full } else { MapError::Invalid });
                }
            }
        }
        at += n;
    }
    if !copied_any {
        return Ok(0);
    }
    // The private file mappings the child now holds, for the page cache's
    // count: every one before anything below can refuse, so that the
    // `forget` of a refusal gives back exactly what was taken.
    if !LATE_FILE_COUNTS {
        count_files(child, &mut buf);
    }
    // The pages the parent has compressed are the child's too: a share of the
    // pool's entries, whose generations the copied markers name.
    if injected(Inject::PoolShare) || zpool_dup(parent.key(), child.key()).is_err() {
        forget(child);
        return Err(MapError::Full);
    }
    let mut c = Cloned { frames: 0, marked: 0, downgraded: false };
    let r = clone_objects(parent, child, &mut buf, &mut c);
    // The parent's write bits went: no hart may keep a writable translation of
    // a frame the child now shares. Also when the clone is refused, for the
    // leaves it had already downgraded.
    if c.downgraded {
        vmm::user_shootdown(parent.root(), 0, azos_arch_api::TLB_ALL);
    }
    if let Err(e) = r {
        forget(child);
        return Err(e);
    }
    if let Some(mut sp) = child.lock().filter(|sp| sp.recorded) {
        sp.committed = c.frames;
    }
    // A page behind a marker is not charged (the reclaimer gave the charge
    // back), in the child as in the parent.
    Ok(reserved.saturating_sub(c.frames).saturating_sub(c.marked))
}

/// Canary `fork-file-count-late-canary`: the file counts are taken as the
/// clone reaches each record, after the pool's share, and a refusal's `forget`
/// gives back counts that were never taken.
const LATE_FILE_COUNTS: bool = cfg!(feature = "fork-file-count-late-canary");

/// One page-cache count for every private file mapping of `child` (a fork's
/// copy of the parent's records).
fn count_files(child: SpaceRef, buf: &mut [Mapping; FORK_BATCH]) {
    let mut at = 0;
    loop {
        let n = mappings_from(child, at, buf);
        if n == 0 {
            return;
        }
        for m in &buf[..n] {
            if let Backing::File { obj, .. } = m.backing {
                memobj::memobj_paged_region_add_ref(obj);
            }
        }
        at += n;
    }
}

/// A refusal the host suites inject into the clone.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Inject {
    /// The pool refuses to share the parent's entries.
    PoolShare = 1,
    /// The first batch of an anonymous mapping's slots is refused.
    Slots = 2,
}

#[cfg(not(target_os = "none"))]
static INJECT: AtomicU32 = AtomicU32::new(0);

/// Host suites only: refuse the clone at `at` (none: never).
#[cfg(not(target_os = "none"))]
pub fn shim_inject(at: Option<Inject>) {
    INJECT.store(at.map_or(0, |a| a as u32), Ordering::SeqCst);
}

#[cfg(not(target_os = "none"))]
fn injected(at: Inject) -> bool {
    INJECT.load(Ordering::SeqCst) == at as u32
}

#[cfg(target_os = "none")]
#[inline(always)]
fn injected(_: Inject) -> bool {
    false
}

/// What [`clone_objects`] gave the child.
struct Cloned {
    /// Pages the child holds in a frame (shared with the parent).
    frames: usize,
    /// Pages the child holds behind a pool marker.
    marked: usize,
    /// A writable leaf of the parent became read-only: it needs a shootdown.
    downgraded: bool,
}

/// Every charged mapping of `parent` into the child's twin objects (the
/// records are copied already, and each parent object names its twin). An
/// anonymous object is cloned slot by slot ([`clone_slots`]); a private file
/// mapping's pages are leaves the fork's walk shared, counted from the child's
/// table.
fn clone_objects(parent: SpaceRef, child: SpaceRef, buf: &mut [Mapping; FORK_BATCH], c: &mut Cloned) -> Result<(), MapError> {
    let mut at = 0;
    loop {
        let n = mappings_from(parent, at, buf);
        if n == 0 {
            return Ok(());
        }
        for m in buf[..n].iter().filter(|m| m.charged()) {
            match m.backing {
                Backing::Anon { obj } => {
                    // SAFETY: the parent's mappings cannot change (the caller
                    // holds the group's `mm_lock`), so the object lives; its
                    // twin is the child's, which has not run.
                    let (po, co) = unsafe { (anon_obj::get(obj), anon_obj::get(anon_obj::get(obj).twin())) };
                    clone_slots(parent, child, m, po, co, c)?;
                }
                Backing::File { obj, .. } => {
                    vmm::for_each_leaf_in(child.root(), m.start, m.end, |_, _| c.frames += 1);
                    if LATE_FILE_COUNTS {
                        memobj::memobj_paged_region_add_ref(obj);
                    }
                }
                // Shared mappings are not charged and not copied (the filter).
                Backing::Obj { .. } | Backing::Phys { .. } => {}
            }
        }
        at += n;
    }
}

/// Canary `cow-shared-write-canary`: a frame the clone shares keeps its write
/// permission in the parent and is mapped writable in the child, so a store by
/// either reaches the other.
const SHARE_READ_ONLY: bool = !cfg!(feature = "cow-shared-write-canary");

/// Slots [`clone_slots`] reads under the parent's lock at a time.
const CLONE_BATCH: usize = 64;

/// The fork of one anonymous mapping `m`: the child's object `co` gets the
/// parent's (`po`) slot words, and every page the parent holds in a frame is
/// shared with it copy-on-write: one more reference on the frame (taken before
/// either side's leaf names it as shared), the parent's leaf read-only and the
/// child's the same word. A compressed or swapped page is the marker word, its
/// pool entry the child's share ([`zpool_dup`]); nothing is restored.
///
/// The parent's slots are read, and their frames' references taken, under its
/// lock, a batch at a time: a sibling thread's copy-on-write break swaps the
/// slot under that lock and drops its reference on the old frame only after,
/// so a frame read here is never one the break has freed. The rest runs without
/// the lock. The child gets the frame its slot word named at the read, and the
/// parent's leaf is made read-only only while it still names that frame: a
/// sibling's break since then gave the parent a private frame of its own, and a
/// reuse that raced the reference takes it back (`cow::handle_cow_fault`). The
/// fork's hold ([`ForkHold`]) keeps the reclaimer and restores off the parent,
/// so no marker changes, and none is in transit. On a refusal the references
/// given to the child's leaves are its teardown's to give back; the others go
/// back here.
///
/// A batch lies in one leaf table, so in one chunk of slots: both objects'
/// words are read as runs ([`anon_obj::AnonObj::run`]) and both tables
/// indexed in place; only a batch across the inline slots' end takes the slots
/// one by one.
fn clone_slots(
    parent: SpaceRef,
    child: SpaceRef,
    m: &Mapping,
    po: &anon_obj::AnonObj,
    co: &anon_obj::AnonObj,
    c: &mut Cloned,
) -> Result<(), MapError> {
    let (proot, croot) = (parent.root(), child.root());
    let span = PAGE_SIZE * ARCH.entries_per_table();
    let mut words = [slot::EMPTY; CLONE_BATCH];
    let mut va = m.start;
    while va < m.end {
        let end = (va | (span - 1)).saturating_add(1).min(m.end);
        // The two leaf tables of this span, looked up at its first frame.
        let mut tables: Option<(Option<*mut u64>, *mut u64)> = None;
        let mut at = va;
        while at < end {
            let n = ((end - at) / PAGE_SIZE).min(CLONE_BATCH);
            let first = m.page_index(at);
            if !read_batch(parent, po, first, &mut words[..n])? {
                at += n * PAGE_SIZE;
                continue;
            }
            let r = if injected(Inject::Slots) {
                Err((0, MapError::Full))
            } else {
                clone_batch(proot, croot, m, co, at, first, &words[..n], &mut tables, c)
            };
            if r.is_ok() && zpool::ENABLED && ZSTORED.load(Ordering::Relaxed) != 0 {
                drop_stale_shares(child.key(), at, &words[..n]);
            }
            if let Err((k, e)) = r {
                // The references of the batch's pages not given to the child.
                for &w in &words[k..n] {
                    if let Some(f) = slot::frame_of(w) {
                        let _ = crate::cow::page_decref(f);
                    }
                }
                return Err(e);
            }
            at += n * PAGE_SIZE;
        }
        va = end;
    }
    Ok(())
}

/// The child's share of a pool entry for a page the clone gave it as a frame
/// (`words`, the batch at `at`): a sibling's restore installed the page before
/// the fork's hold and dropped the parent's entry only after the pool was
/// shared, so no slot of the child names the entry; it goes now, not at the
/// child's end.
fn drop_stale_shares(ckey: usize, at: usize, words: &[u64]) {
    if !words.iter().any(|&w| matches!(slot::decode(w), Some(slot::Slot::Marker(..)))) {
        zpool_discard(ckey, at, at + words.len() * PAGE_SIZE);
        return;
    }
    for (k, &w) in words.iter().enumerate() {
        if slot::frame_of(w).is_some() {
            let va = at + k * PAGE_SIZE;
            zpool_discard(ckey, va, va + PAGE_SIZE);
        }
    }
}

/// The parent's slot words of pages `first..` of `po` into `out`, each frame's
/// reference taken, under the parent's lock. `false`: every one is empty.
#[inline(never)]
fn read_batch(parent: SpaceRef, po: &anon_obj::AnonObj, first: usize, out: &mut [u64]) -> Result<bool, MapError> {
    let Some(_sp) = parent.lock().filter(|sp| sp.recorded) else { return Err(MapError::Invalid) };
    let run = po.run(first, out.len());
    let mut any = slot::EMPTY;
    for k in 0..out.len() {
        let w = match run {
            Some(r) => r[k].load(Ordering::Relaxed),
            None => po.slot(first + k).map_or(slot::EMPTY, |s| s.load(Ordering::Relaxed)),
        };
        if let Some(f) = slot::frame_of(w) {
            if crate::cow::page_addref(f).is_err() {
                for &t in &out[..k] {
                    if let Some(g) = slot::frame_of(t) {
                        let _ = crate::cow::page_decref(g);
                    }
                }
                return Err(MapError::Invalid);
            }
        }
        out[k] = w;
        any |= w;
    }
    Ok(any != slot::EMPTY)
}

/// The batch of `words` (the parent's slot words of pages `first..`, at `at`,
/// each frame's reference taken) into the child: its slot words, and for a
/// frame both leaves. `tables` caches the span's leaf tables. `Err((k, _))`:
/// pages `k..` were not given to the child, and their references are the
/// caller's to give back.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn clone_batch(
    proot: usize,
    croot: usize,
    m: &Mapping,
    co: &anon_obj::AnonObj,
    at: usize,
    first: usize,
    words: &[u64],
    tables: &mut Option<(Option<*mut u64>, *mut u64)>,
    c: &mut Cloned,
) -> Result<(), (usize, MapError)> {
    let n = words.len();
    let base = leaf_index(at);
    // The child's slots of the batch, their chunk taken now if it has none.
    let run = match co.run(first, n) {
        Some(r) => Some(r),
        None => {
            let k = words.iter().position(|&w| w != slot::EMPTY).unwrap_or(0);
            child_slot(croot, co, first + k).map_err(|e| (k, e))?;
            co.run(first, n)
        }
    };
    for (k, &word) in words.iter().enumerate() {
        let f = match slot::decode(word) {
            Some(slot::Slot::Empty) => continue,
            Some(slot::Slot::Frame(f)) => f,
            // Canary `fork-marker-canary`: the child's slot stays empty.
            Some(slot::Slot::Marker(PageMarker::Compressed | PageMarker::Swapped, _)) if cfg!(feature = "fork-marker-canary") => continue,
            Some(slot::Slot::Marker(PageMarker::Compressed | PageMarker::Swapped, _)) => {
                let cs = match run {
                    Some(r) => &r[k],
                    None => child_slot(croot, co, first + k).map_err(|e| (k, e))?,
                };
                cs.store(word, Ordering::Release);
                c.marked += 1;
                continue;
            }
            // In transit: the hold waited every store out, and starts none.
            _ => return Err((k, MapError::Invalid)),
        };
        let (pl, cl) = match *tables {
            Some(t) => t,
            None => *tables.insert(leaf_tables(proot, croot, at).map_err(|e| (k, e))?),
        };
        let cs = match run {
            Some(r) => &r[k],
            None => child_slot(croot, co, first + k).map_err(|e| (k, e))?,
        };
        let idx = base.wrapping_add(k);
        // SAFETY: entry `idx` of the parent's leaf table for this span.
        let leaf = share_leaf(pl.map(|p| unsafe { &*(p.add(idx) as *const AtomicU64) }), f, m.write, c).map_err(|e| (k, e))?;
        // SAFETY: entry `idx` of the child's leaf table for this span, a table
        // of a root no CPU runs on yet.
        let cw = unsafe { &*(cl.add(idx) as *const AtomicU64) };
        // From the empty word only (`crate::pte_install`): the child's
        // root is in the merged roster, and a word there is nobody's to replace.
        if crate::pte_install::install(cw, ARCH.pte_empty(), leaf).is_err() {
            return Err((k, MapError::Invalid));
        }
        cs.store(slot::frame(f), Ordering::Release);
        c.frames += 1;
    }
    Ok(())
}

/// Page `i`'s slot in the child's object, its storage taken now if it has none.
fn child_slot<'o>(croot: usize, co: &'o anon_obj::AnonObj, i: usize) -> Result<&'o AtomicU64, MapError> {
    if let Some(s) = co.slot(i) {
        return Ok(s);
    }
    let mut spare = Spare::take(croot, co.missing(i)).map_err(|_| MapError::Full)?;
    co.slot_fill(i, &mut spare).ok_or(MapError::Full)
}

/// The entry of `va` in its leaf table (a page's index in the table that maps it).
#[inline(always)]
fn leaf_index(va: usize) -> usize {
    (va / PAGE_SIZE) % ARCH.entries_per_table()
}

/// The leaf tables (their first entry) that map `va` in the parent's table
/// (none when it has none there) and in the child's (built now). A block leaf
/// in the parent is refused: the fork split every block first and none is
/// promoted while it runs.
fn leaf_tables(proot: usize, croot: usize, va: usize) -> Result<(Option<*mut u64>, *mut u64), MapError> {
    let k = leaf_index(va);
    let pl = match vmm::walk_level(proot, va, false, false) {
        // SAFETY: entry `k` of a leaf table; its first entry is in the same page.
        Ok((p, 0)) => Some(unsafe { p.sub(k) }),
        Ok(_) => return Err(MapError::Invalid),
        Err(_) => None,
    };
    match vmm::walk_level(croot, va, true, false) {
        // SAFETY: as above.
        Ok((p, 0)) => Ok((pl, unsafe { p.sub(k) })),
        _ => Err(MapError::Full),
    }
}

/// The parent's leaf `leaf` of a page whose frame `f` the child now shares,
/// made read-only (copy-on-write in a writable mapping); the word the child's
/// leaf gets.
///
/// Under the fork's hold the leaf of a `Frame(f)` slot names `f`: a sibling's
/// break waits for the fork ([`cow_swap`]), a reuse keeps the frame, and the
/// reclaimer is held off. A leaf that names another frame or none is refused
/// (`Invalid`): left as it is, the parent's next fault would install `f`
/// writable from its slot under a child that maps it.
fn share_leaf(leaf: Option<&AtomicU64>, f: usize, write: bool, c: &mut Cloned) -> Result<u64, MapError> {
    if let Some(a) = leaf {
        let mut cur = a.load(Ordering::Acquire);
        while ARCH.pte_is_valid(cur) && ARCH.pte_is_leaf(cur, 0) && ARCH.pte_phys(cur) == f {
            if !SHARE_READ_ONLY {
                return Ok(cur);
            }
            if !ARCH.pte_perms(cur).write {
                return Ok(if write { ARCH.pte_share_cow(cur) } else { cur });
            }
            let shared = ARCH.pte_share_cow(cur);
            // The hardware's Accessed or Dirty bit, or a sibling, may change
            // the word meanwhile: taken again as it now is.
            match crate::pt::pt_cas(a, cur, shared) {
                Ok(_) => {
                    c.downgraded = true;
                    return Ok(shared);
                }
                Err(now) => cur = now,
            }
        }
    }
    // Canary `fork-leafless-frame-canary`: the child's word is made from the
    // mapping, and the parent keeps a slot it may install writable.
    if cfg!(feature = "fork-leafless-frame-canary") {
        let perms = PagePerms { user: true, read: true, write, exec: false, accessed: true, dirty: write, ..PagePerms::USER_RW };
        let w = ARCH.pte_make_leaf(f, perms, 0).map_err(|_| MapError::Invalid)?;
        return Ok(if write { ARCH.pte_share_cow(w) } else { w });
    }
    Err(MapError::Invalid)
}

/// Host suites only: run once just before a fault's install takes the
/// space's lock (`pte_truth.rs` starts a fork there).
#[cfg(not(target_os = "none"))]
static INSTALL_HOOK: SpinLock<Option<fn()>> = SpinLock::new(None);

/// Host suites only: install or remove [`INSTALL_HOOK`].
#[cfg(not(target_os = "none"))]
pub fn shim_set_install_hook(hook: Option<fn()>) {
    *INSTALL_HOOK.lock() = hook;
}

/// The ranges of the mappings of `r` whose pages a fork's walk leaves alone,
/// in address order, into `out`; how many (none for a space without records).
/// An anonymous mapping's pages and an inherited physical range's are
/// [`fork_clone`]'s (`true`: the walk builds the child's leaf table for them); a
/// shared mapping's frames are another owner's, and the child does not inherit
/// them with the walk.
pub(crate) fn passed_ranges(r: SpaceRef) -> Result<alloc::vec::Vec<crate::cow::PassedRange>, MapError> {
    let mut out = alloc::vec::Vec::new();
    // The caller holds the group's layout lock: the set is the same twice.
    // Canary `fork-passes-nothing-canary`: the walk passes no mapping.
    let Some(n) = r.lock().filter(|sp| sp.recorded && !cfg!(feature = "fork-passes-nothing-canary")).map(|sp| sp.set.len()) else {
        return Ok(out);
    };
    out.try_reserve_exact(n).map_err(|_| MapError::Full)?;
    if let Some(sp) = r.lock().filter(|sp| sp.recorded) {
        out.extend(
            sp.set.as_slice().iter().filter(|m| m.anon_obj().is_some() || m.maps_shared_frames()).map(|m| (m.start, m.end, m.inherited(), m.maps_shared_frames())),
        );
    }
    Ok(out)
}

/// Records [`fork_clone`] copies at a time.
const FORK_BATCH: usize = 8;

/// Copy the mappings of `r` from index `at` on into `out`; how many (0 when
/// there are no more, or no records).
fn mappings_from(r: SpaceRef, at: usize, out: &mut [Mapping]) -> usize {
    let Some(sp) = r.lock().filter(|sp| sp.recorded) else { return 0 };
    let rs = &sp.set.as_slice()[at.min(sp.set.len())..];
    let n = rs.len().min(out.len());
    out[..n].copy_from_slice(&rs[..n]);
    n
}

/// Forget every mapping of the space `r` and the anonymous objects they name
/// (its page table is being destroyed, or a fork that copied the mappings in
/// is refused).
pub fn forget(r: SpaceRef) {
    close_records(r, true);
}

/// [`forget`] of a fork's child whose file mappings took no page-cache count yet.
fn drop_records(r: SpaceRef) {
    close_records(r, false);
}

fn close_records(r: SpaceRef, files_counted: bool) {
    // One record at a time, the last first, so the stack holds none of them.
    loop {
        let (m, last_of_object) = {
            let Some(mut sp) = r.lock() else { break };
            if !sp.recorded {
                break;
            }
            let Some(m) = sp.set.pop_last() else {
                sp.close();
                break;
            };
            let last = m.anon_obj().is_some_and(|o| sp.set.naming(o) == 0);
            (m, last)
        };
        match m.backing {
            Backing::Anon { obj } if last_of_object => {
                // SAFETY: no record names it any more.
                unsafe { anon_obj::destroy(obj, r.root()) };
            }
            Backing::Anon { .. } => {}
            // The shared mappings' leaves go before the table's sweep can free
            // the frames they name; the cache's users with them.
            Backing::File { obj, shared } => {
                if shared {
                    unmap_shared(r.root(), m.start, m.end);
                }
                if files_counted {
                    memobj::memobj_paged_region_drop_ref(obj);
                }
            }
            Backing::Obj { .. } | Backing::Phys { .. } => unmap_shared(r.root(), m.start, m.end),
        }
    }
    break_root(r.root());
    zpool_forget(r.key());
}

/// `(reserved, committed)` mapped pages of the space `r`, for tests and reports.
pub fn space_pages(r: SpaceRef) -> (usize, usize) {
    r.lock().filter(|sp| sp.recorded).map_or((0, 0), |sp| (sp.set.reserved_pages(), sp.committed))
}

/// Host suites: the mapping records of `r`.
#[cfg(not(target_os = "none"))]
pub fn shim_mappings(r: SpaceRef) -> usize {
    r.lock().filter(|sp| sp.recorded).map_or(0, |sp| sp.set.len())
}
