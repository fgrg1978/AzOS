// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Memory named by a `Cap<Shm>`: charged, moved, or shared.
//! [`MemKind::Paged`] is that file's page cache. [`ATTR_SWAPPABLE`] leaves under the Domain storm and a fault brings it back. A dirty paged object ends only in [`memobj_paged_close_ref`].

use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use azos_sync::{SpinLock, SpinLockGuard};

use azos_abi::cap::{CapError, CapPerms};
use azos_common::caller_mem::{hand_out, take_in, Move};
use azos_common::slot_ref::{self, Layout};
use crate::aspace::SpaceRef;
use crate::pager::{PageBacking, PageIoError, PageKey, NO_LEASE};
#[path = "memobj/holder.rs"]
mod holder;
pub use holder::{memobj_paged_frame_mapped_ref, memobj_publish_leaf_ref, memobj_publish_shared_leaf_ref};
use holder::{mark_ended_locked, note_mapping_locked, take_ended_locked, take_mapping_locked, take_mapping_root_locked, take_mapping_written_locked};
#[path = "memobj/containment.rs"]
mod containment;
#[path = "memobj/lost.rs"]
mod lost;
pub use lost::{memobj_holding_frame, LOST_MAX};
pub use containment::memobj_contain_writable_shared;
#[path = "memobj/dirty.rs"]
mod dirty;
pub use dirty::{set_dirty_hook, DirtyHook};
#[path = "memobj/table.rs"]
mod table;
use table::{disown, grow, more_free_than, owned_in, set_owner, taken, Objects};
#[path = "memobj/page_map.rs"]
mod page_map;
use page_map::{heap_bytes, runs, Mark, PageMap, Spare, Tail, RUN};
#[path = "memobj/ahead.rs"]
mod ahead;
pub use ahead::{memobj_paged_ahead_run, set_readahead};
#[path = "memobj/cache_share.rs"]
mod cache_share;
pub use cache_share::{cache_limit, cache_pages_of, set_cache_limits};
#[path = "memobj/map.rs"]
mod map;
pub use map::*;
#[path = "memobj/word.rs"]
mod word;
pub use word::*;
#[path = "memobj/release.rs"]
mod release;
pub use release::*;
#[cfg(any(test, feature = "ktest"))]
#[path = "memobj/exit_holds.rs"]
mod exit_holds;
#[cfg(any(test, feature = "ktest"))]
pub use exit_holds::memobj_exit_holds;
#[path = "memobj/share.rs"]
mod share;
pub use share::*;
#[path = "memobj/payer.rs"]
mod payer;
pub use payer::memobj_loan_pages;
#[path = "memobj/transfer.rs"]
mod transfer;
pub use transfer::*;

#[path = "memobj/write_notice.rs"]
mod write_notice;
pub use write_notice::*;
#[path = "memobj/pipe.rs"]
mod pipe;
pub use pipe::*;
#[path = "memobj/paged.rs"]
mod paged;
pub use paged::*;
#[path = "memobj/reclaim.rs"]
mod reclaim;
pub use reclaim::*;

/// How a `Cap<Shm>` packs `(index, generation)`: 12 + 20 bits (`objref::SHM`).
const LAYOUT: Layout = slot_ref::SHM;

/// A task has one fault in flight, so a page has at most `MAX_TASKS` installs.
///
/// Canary `swap-install-count-narrow-canary`: a byte, which 256 installs on
/// one page pass.
#[cfg(not(feature = "swap-install-count-narrow-canary"))]
type InstallCount = u16;
#[cfg(feature = "swap-install-count-narrow-canary")]
type InstallCount = u8;
const _: () = assert!(
    cfg!(feature = "swap-install-count-narrow-canary") || azos_limits::MAX_TASKS as usize <= InstallCount::MAX as usize
);

/// Most MemObjs system-wide (Kconfig `MAX_MEMOBJS`). The headers are made as they are needed.
pub const MAX_MEMOBJS: usize = azos_limits::MAX_MEMOBJS as usize;

/// Places of the table only a Domain that owns no object may take, and the kernel for itself (Kconfig `MEMOBJ_RESERVED_SLOTS`).
pub const MEMOBJ_RESERVED: usize = azos_limits::MEMOBJ_RESERVED_SLOTS as usize;

/// Most pages of one object (Kconfig `MM_MEMOBJ_MAX_PAGES`).
pub const MAX_MEMOBJ_PAGES: usize = azos_limits::MM_MEMOBJ_MAX_PAGES as usize;
/// Pages a caller handles at a time: what one word of page bits covers, and an array of page addresses on a stack.
pub const MEMOBJ_RUN_PAGES: usize = 64;

/// Holders of one object, and its reverse map: one recorded mapping each.
/// A mapper past this is refused at acquire. A fixed array: no allocator on the IPC path.
pub const MAX_MEMOBJ_HOLDERS: usize = azos_limits::MAX_MEMOBJ_HOLDERS as usize;

/// A `Cap<Shm>` stores a packed `(index, generation)` with `LAYOUT.idx_bits()`
/// of index, so every region index must fit them.
const _: () = assert!(MAX_MEMOBJS <= 1 << LAYOUT.idx_bits());

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MemPerms {
    ReadOnly,
    ReadWrite,
}

/// What a MemObj's frames are.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum MemKind {
    /// Zero-filled frames, one per page.
    Anon = 0,
    /// A physically contiguous, zeroed run of frames.
    Contig = 2,
    /// File pages filled on first use. Ring 3 cannot create one.
    Paged = 3,
}

impl MemKind {
    /// The kind a syscall argument names, `None` for an unknown value.
    pub const fn from_raw(v: u8) -> Option<MemKind> {
        match v {
            0 => Some(MemKind::Anon),
            2 => Some(MemKind::Contig),
            3 => Some(MemKind::Paged),
            _ => None,
        }
    }
}

/// The Domain storm may compress and swap these frames; any mapper's fault restores them.
/// The kernel does not address them. Anon only, never with [`ATTR_VOLATILE`].
pub const ATTR_SWAPPABLE: u8 = 1 << 0;
/// The kernel never reads the object through the direct map.
pub const ATTR_NO_KERNEL_MAP: u8 = 1 << 1;
/// The owner may mark the object volatile; reclaim may then drop the frames unwritten.
/// Anon only.
pub const ATTR_VOLATILE: u8 = 1 << 2;
const ATTRS_KNOWN: u8 = ATTR_SWAPPABLE | ATTR_NO_KERNEL_MAP | ATTR_VOLATILE;
/// The attributes of an object whose frames the kernel does not address: its
/// pages are not in the direct map's reach (confidential memory), or may be out
/// of memory at any moment (swappable memory).
const KERNEL_BLIND: u8 = ATTR_NO_KERNEL_MAP | ATTR_SWAPPABLE;

/// Kind, access and attributes of an object to create.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MemSpec {
    pub kind: MemKind,
    pub perms: MemPerms,
    pub attrs: u8,
    /// Contig only: a device may be given this memory. Recorded for the IOMMU seam.
    pub device_visible: bool,
}

impl MemSpec {
    /// An Anon object of the given access mode, no attributes.
    pub const fn anon(perms: MemPerms) -> MemSpec {
        MemSpec { kind: MemKind::Anon, perms, attrs: 0, device_visible: false }
    }
    /// A Contig object of the given access mode.
    pub const fn contig(perms: MemPerms, device_visible: bool) -> MemSpec {
        MemSpec { kind: MemKind::Contig, perms, attrs: 0, device_visible }
    }
    pub const fn with_attrs(mut self, attrs: u8) -> MemSpec {
        self.attrs = attrs;
        self
    }
}

/// How an object counts in a Domain's account of borrowed memory ([`payer`]).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Loan {
    None,
    Held,
    /// Held for the references the Domain keeps or took again. It gave others away, and the loan follows them with its last one.
    Given,
}

/// Who holds references to one region. A release can return only what this
/// holder took: a bare count let any caller free frames under live PTEs.
#[derive(Clone, Copy)]
pub struct MemHolder {
    /// The Domain holding the references ([`holder_key`]); the table's own
    /// owner for the kernel's references. Meaningful only when `refs > 0`.
    pub key: u32,
    /// References this holder has. `0` is a free slot. One `Cap<Shm>` names them
    /// all, so the typed release returns every one; only [`pinned`](Self::pinned) waits for exit.
    pub refs: u32,
    /// User VA of this holder's mapping, or 0. Recorded so release unmaps before
    /// the last reference can free the frames ([`memobj_take_mapping`]).
    pub map_va: usize,
    /// Pages mapped at `map_va` (0 when `map_va == 0`).
    pub map_pages: usize,
    /// The object's page that `map_va` is: a window of a file maps from the
    /// page its mapping starts at, a named object from page 0.
    pub map_off: usize,
    /// PTEs exist that `map_va` does not name (a map lost its references mid-install).
    /// The typed release keeps one reference until exit, when the space is gone.
    pub pinned: bool,
    /// Address space of `map_va`, live while the record is set: exec and exit clear
    /// it before the space ends. A take that dropped the lock checks the reference
    /// before shooting down ([`memobj_swap_take`]).
    pub map_space: Option<SpaceRef>,
    /// The mapping at `map_va` is writable now.
    pub map_write: bool,
    /// The most [`memobj_protect_mapping`] may restore: the access the capability
    /// allowed when the map was made.
    pub map_max_write: bool,
    /// The lease a file mapping was made under ([`memobj_lease_mapping_ref`]), or `NO_LEASE`.
    pub map_lease: u32,
    /// Pipe ends this holder has ([`PIPE_END_READ`], [`PIPE_END_WRITE`]). Kept on
    /// the holder, not the region, so a kill cannot split the record from the count.
    pub ends: u8,
    /// Leaves are being installed or removed with the table unlocked, so the
    /// record does not name them. Counts as a mapping for decisions that use the records.
    pub building: bool,
    /// The leaves in flight are writable.
    pub build_write: bool,
    pub loan: Loan,
    /// The reference came by a MOVE from the owner: the Domain owns the object once it takes it.
    pub gift: bool,
    /// References of the buffers this Domain registered with a ring ([`memobj_buffer_pin`]) and of the clones it is making. They stay
    /// when it unmaps, releases or moves the object, what it pays or borrows stays with them, and nothing is mapped by them.
    pub kept: u32,
}

impl MemHolder {
    pub const fn empty() -> Self {
        Self { key: 0, refs: 0, map_va: 0, map_pages: 0, map_off: 0, pinned: false, map_space: None, map_write: false, map_max_write: false, map_lease: NO_LEASE, ends: 0, building: false, build_write: false, loan: Loan::None, gift: false, kept: 0 }
    }

    /// Does this holder have more than `kept` allows: a reference without `READ`,
    /// a mapping without `MAP`, write access (a writable mapping, leaves in
    /// flight or a pipe's write end) without `WRITE`?
    ///
    /// Canary `memobj-sweep-rights-ignored-canary`: only a holder with nothing
    /// kept loses the object.
    fn outruns(&self, kept: CapPerms) -> bool {
        if cfg!(feature = "memobj-sweep-rights-ignored-canary") {
            return kept == CapPerms::NONE;
        }
        let maps = self.map_va != 0 || self.building;
        let writes = self.map_write || (self.building && self.build_write) || self.ends & PIPE_END_WRITE != 0;
        !kept.contains(CapPerms::READ) || (maps && !kept.contains(CapPerms::MAP)) || (writes && !kept.contains(CapPerms::WRITE))
    }

    /// Leaves in flight, which the record does not name.
    /// Canary `memobj-map-unrecorded-canary`: only the record counts.
    #[inline]
    fn leaves_in_flight(&self) -> bool {
        self.refs > 0 && self.building && !cfg!(feature = "memobj-map-unrecorded-canary")
    }

    #[inline]
    fn reaches_frames(&self) -> bool {
        self.is_mapped() || self.leaves_in_flight()
    }

    /// Frames reached with no record (a pinned map, or the kernel by address).
    /// They may be written, so a frame must not leave the object under them.
    #[inline]
    fn holds_frames_unrecorded(&self) -> bool {
        self.refs > 0 && (self.pinned || self.key == MEMOBJ_KERNEL_OWNER) && !cfg!(feature = "memobj-map-unrecorded-canary")
    }

    #[inline]
    fn fixes_frames(&self) -> bool {
        self.reaches_frames() || self.holds_frames_unrecorded()
    }

    /// Writable, as far as a clone can tell.
    #[inline]
    fn may_write_frames(&self) -> bool {
        (self.is_mapped() && self.map_write) || (self.leaves_in_flight() && self.build_write) || self.holds_frames_unrecorded()
    }

    /// References are going while leaves are in flight: pin one until those leaves are gone.
    #[inline]
    fn strand_leaves_in_flight(&mut self) {
        if self.leaves_in_flight() {
            self.building = false;
            self.pinned = true;
        }
    }

    /// A reference a thread of the Domain may map by, or give back.
    #[inline]
    fn has_own(&self) -> bool {
        self.refs > self.kept
    }

    /// References that go only with the Domain, or with the ring or the clone they are for.
    #[inline]
    fn stays(&self) -> u32 {
        u32::from(self.pinned) + self.kept
    }

    #[inline]
    fn root(&self) -> usize {
        self.map_space.map_or(0, SpaceRef::root)
    }

    #[inline]
    fn is_mapped(&self) -> bool {
        self.refs > 0 && self.map_va != 0
    }

    /// The pages of run `k` of an object of `pages` that the recorded mapping has: the first one and how many.
    fn in_run(&self, pages: usize, k: usize) -> Option<(usize, usize)> {
        let lo = self.map_off.max(k * RUN);
        let hi = (self.map_off + self.map_pages).min(pages).min((k + 1) * RUN);
        (self.is_mapped() && lo < hi).then(|| (lo, hi - lo))
    }

    /// Where the recorded mapping has page `idx`.
    #[inline]
    fn va_of(&self, idx: usize) -> usize {
        self.map_va + (idx - self.map_off) * PAGE_BYTES
    }

    #[inline]
    fn maps_page(&self, idx: usize) -> bool {
        self.is_mapped() && idx >= self.map_off && idx - self.map_off < self.map_pages
    }

    /// Is `at` where the recorded mapping has page `idx` (one it reaches)?
    #[inline]
    fn books_at(&self, idx: usize, at: usize) -> bool {
        self.va_of(idx) == at || cfg!(feature = "loan-lost-aliases-canary")
    }

    /// Is this `m`'s mapping at `va`?
    #[inline]
    fn is_at(&self, m: Mapper, va: usize) -> bool {
        m.maps(self) && self.map_va == va
    }

    /// Drop the recorded mapping. The references stay.
    #[inline]
    fn clear_mapping(&mut self) {
        self.map_va = 0;
        self.map_pages = 0;
        self.map_off = 0;
        self.map_space = None;
        self.map_write = false;
        self.map_max_write = false;
        self.map_lease = NO_LEASE;
    }
}

pub struct MemObj {
    /// Everything there is per page.
    pages: PageMap,
    pub page_count: usize,
    /// Creating task's Domain. Read by [`memobj_owner`]; written by [`set_owner`].
    owner_key: u32,
    pub perms: MemPerms,
    pub active: bool,
    /// Stamped at create, 0 while free. A `Cap<Shm>` resolves only while both
    /// halves match, so a freed slot never reaches the next region at that index.
    /// Cleared with the slot (last reference, or OOM rollback), not on a holder's decrement.
    pub generation: u32,
    pub holders: [MemHolder; MAX_MEMOBJ_HOLDERS],
    pub kind: MemKind,
    /// `ATTR_*` bits.
    pub attrs: u8,
    /// Contig: a device may be given this memory.
    pub device_visible: bool,
    /// Domain the frames are charged to, the one that made the object: 0 for a kernel-owned object (the kernel
    /// reserve), and once that Domain ended or a receiver took the object ([`payer`]). The last reference returns them here.
    pub charge_key: u32,
    /// Domain the metadata ([`meta_bytes`]) is charged to: `charge_key`, but for an object whose frames were purged.
    pub meta_key: u32,
    /// The last Domain that borrowed the object, which gave its reference away: the loan is its until somebody takes the
    /// object. 0: none.
    giver: u32,
    /// A kernel view: the object whose frames these are. The view owns none; it holds a
    /// kernel reference on that object, given back with the view's last one. `0`: owns its frames.
    view_of: u32,
    /// This object's own packed `(index, generation)` reference, which names it in
    /// the compressed pool and in the age table. `0` while the slot is free.
    ident: u32,
    /// Paged only: the file and the cache's state of its pages.
    paged: Option<PagedState>,
    /// [`ATTR_VOLATILE`] only: whether reclaim may take the frames. `Held` otherwise.
    purge: PurgeState,
    /// Clones that have counted some of the frames and not yet all ([`share::clone_begin`]).
    sharing: u32,
    /// A fault was told to wait for a booking ([`ObjLook::Wait`]); only then does
    /// the end of the booking wake ([`booking_ended`]).
    booking_waited: bool,
    /// It took one of the [`MEMOBJ_RESERVED`] places.
    reserved: bool,
}

/// Where a volatile object stands. Always `Held` without [`ATTR_VOLATILE`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PurgeState {
    /// In use: the frames stay.
    Held,
    /// The owner does not need the contents now: reclaim may drop the frames.
    Volatile,
    /// Reclaim dropped the frames. Final.
    Purged,
}

#[derive(Clone, Copy)]
struct PagedState {
    backing: &'static dyn PageBacking,
    /// The file, as its backend names it.
    key: PageKey,
    /// The file page (in units of the build's page) that page 0 of the object is.
    first: u64,
    /// The file's size in bytes: the cache's reads and write-backs stop here.
    size: u64,
    /// The page the next look for one to give back starts at.
    hand: usize,
    /// Halvings of the file's readahead windows, and pages used less pages wasted since the last change of it ([`ahead`]).
    wasted: u32,
    balance: i32,
    /// Changes of the file the cache was told of: bytes read before one are not cached after it.
    cuts: u32,
    /// Write-backs between their scan and their mark. Pages are [`Mark::Scanning`] while it is not 0.
    scans: u32,
    /// File regions over the object, plus callers about to make one. The cache
    /// closes an object nobody uses.
    users: u32,
    /// The file regions among the users: the first pins the file on its
    /// backing, the last lets it go ([`PageBacking::pin`]).
    maps: u32,
    /// The backing holds this object's pin; with `maps == 0` its unpin is due.
    pinned: bool,
}

impl MemObj {
    #[inline]
    pub fn frame(&self, i: usize) -> Option<usize> {
        self.pages.frame(i)
    }

    #[inline]
    fn set_frame(&mut self, i: usize, pa: usize) {
        self.pages.set_frame(i, pa);
    }

    #[cfg(test)]
    #[inline]
    fn clear_frame(&mut self, i: usize) {
        self.pages.take_frame(i);
    }

    /// An assignment of it is a copy into the place: [`MemObj::empty`] at run time is built on the stack first.
    pub(crate) const EMPTY: MemObj = MemObj::empty();

    pub const fn empty() -> Self {
        const EMPTY_HOLDER: MemHolder = MemHolder::empty();
        Self {
            pages: PageMap::new(0),
            page_count: 0,
            owner_key: 0,
            perms: MemPerms::ReadOnly,
            active: false,
            generation: 0,
            holders: [EMPTY_HOLDER; MAX_MEMOBJ_HOLDERS],
            kind: MemKind::Anon,
            attrs: 0,
            device_visible: false,
            charge_key: 0,
            meta_key: 0,
            giver: 0,
            view_of: 0,
            ident: 0,
            paged: None,
            purge: PurgeState::Held,
            sharing: 0,
            booking_waited: false,
            reserved: false,
        }
    }
}

/// Bytes of metadata an object of `pages` charges to its Domain: its header, and its page map's heap when every page has
/// a place, as one with all its frames has.
const fn meta_bytes(pages: usize) -> u64 {
    core::mem::size_of::<MemObj>() as u64 + heap_bytes(pages)
}


/// One lock, interrupts left on: nothing in interrupt context takes it (task
/// context, or a page-cache fault). An IRQ-context caller is what
/// `LOCKDEP_IRQ_INFERENCE` reports. On x86_64 a waiter also takes the TLB
/// shootdown IPI the holder's unmap sends with the lock held.
struct MemObjTable {
    regions: Objects,
    /// Generation the next create of index `i` stamps. Starts at 1; `0` is the
    /// mid-sweep marker. An ordinary release does not reset it.
    next_gen: [u32; MAX_MEMOBJS],
    /// Last answer of [`memobj_resolve_mapped`] per way: a hit and a gap, so a
    /// process alternating a shm word and a private word does not evict either.
    resolved: [[ResolveEntry; 2]; RESOLVE_WAYS],
    /// Bumped when a mapping is recorded, the only event that fills a gap.
    /// A "no mapping" entry is good only while this has not moved.
    map_epoch: u64,
    /// Containment is on: a shared file mapping books and faults read-only, and a writable one
    /// is being brought down ([`memobj_contain_writable_shared`]). Read in the section that books or publishes.
    contained: bool,
    /// File windows each share maps, counted beside the objects it owns.
    windows: [WindowShare; azos_limits::MAX_TASKS as usize],
}

/// A free row has `count` 0.
#[derive(Clone, Copy)]
struct WindowShare {
    share: u64,
    count: u16,
}

/// Ways of [`MemObjTable::resolved`]: `tid % RESOLVE_WAYS`.
const RESOLVE_WAYS: usize = azos_limits::MEMOBJ_RESOLVE_WAYS;

/// Hit slot and gap slot of one way. One shared slot lets each answer evict the other.
/// Canary `memobj-resolve-one-answer-canary`: both answers share entry [`HIT`].
const HIT: usize = 0;
const GAP: usize = if cfg!(feature = "memobj-resolve-one-answer-canary") { HIT } else { 1 };

/// One remembered answer of [`memobj_resolve_mapped`] for `[lo, hi)`.
/// `hit: Some((region, holder))` is rechecked against that holder on every use,
/// so a release, move or revoke stops answering without knowing about this cache.
/// `hit: None` is the gap, good only while [`MemObjTable::map_epoch`] equals `epoch`,
/// and cut at every mapping `tid` has recorded so it is never wider than a scan.
#[derive(Clone, Copy)]
struct ResolveEntry {
    /// The holder's Domain (0: an empty entry; no Domain has key 0).
    key: u32,
    /// The space the answer is for ([`Mapper`]).
    root: usize,
    epoch: u64,
    lo: usize,
    hi: usize,
    hit: Option<(u16, u8)>,
}

impl ResolveEntry {
    const EMPTY: ResolveEntry = ResolveEntry { key: 0, root: 0, epoch: 0, lo: 0, hi: 0, hit: None };
}

const _: () = assert!(MAX_MEMOBJS <= u16::MAX as usize && MAX_MEMOBJ_HOLDERS <= u8::MAX as usize);

impl core::ops::Deref for MemObjTable {
    type Target = Objects;
    fn deref(&self) -> &Self::Target {
        &self.regions
    }
}

impl core::ops::DerefMut for MemObjTable {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.regions
    }
}

struct MemObjCell(SpinLock<MemObjTable>);

impl MemObjCell {
    #[inline]
    #[track_caller]
    fn lock(&self) -> SpinLockGuard<'_, MemObjTable> {
        assert!(table::ready(), "memobj table: not provisioned");
        self.0.lock()
    }

    #[cfg(test)]
    #[inline]
    #[track_caller]
    fn lock_irqsave(&self) -> azos_sync::IrqSaveGuard<'_, MemObjTable> {
        assert!(table::ready(), "memobj table: not provisioned");
        self.0.lock_irqsave()
    }

    #[inline]
    #[track_caller]
    fn try_lock(&self) -> Option<SpinLockGuard<'_, MemObjTable>> {
        assert!(table::ready(), "memobj table: not provisioned");
        self.0.try_lock()
    }
}

static MEMOBJS: MemObjCell = MemObjCell(SpinLock::new(MemObjTable {
    regions: Objects::new(),
    next_gen: [1u32; MAX_MEMOBJS],
    resolved: [[ResolveEntry::EMPTY; 2]; RESOLVE_WAYS],
    map_epoch: 0,
    contained: false,
    windows: [WindowShare { share: 0, count: 0 }; azos_limits::MAX_TASKS as usize],
}));

/// Slots there are headers for now. One made later holds nothing the caller has to see.
fn slots() -> usize {
    MEMOBJS.lock().len()
}

/// Make the first headers now, all of them with `MM_PRELOAD_CACHES`. Boot stops when the memory is not there.
pub fn provision() -> bool {
    #[cfg(not(target_os = "none"))]
    let whole = false;
    #[cfg(target_os = "none")]
    let whole = crate::cache::PRELOAD;
    if !whole {
        return table::ready();
    }
    while !table::complete() {
        if !table::grow() {
            return false;
        }
    }
    true
}

/// The table grows no more.
pub fn table_complete() -> bool {
    table::complete()
}

/// What the table needs from above `mm`: Domains, charge, the futex wake, and
/// the sweep of a slot whose generation wrapped. Installed once at boot ([`set_host`]).
pub trait Host: Sync {
    /// The Domain `tid` charges, `None` for a TID that names no live task.
    fn domain_of(&self, tid: u32) -> Option<u32>;
    /// The number of the share of objects `key` counts in: one for a program and the copies its forks made.
    fn objects_of(&self, key: u32) -> u64;
    /// Does the Domain of `tid` have a member besides it? Its references go with
    /// the last one.
    fn domain_shared(&self, tid: u32) -> bool;
    /// Has the Domain `key` a member?
    fn domain_live(&self, key: u32) -> bool;
    /// Page-table root of `tid`'s address space, 0 for none.
    fn space_root(&self, tid: u32) -> usize;
    /// `tid`'s exit ends its address space (last thread of the process).
    fn exit_ends_space(&self, tid: u32) -> bool;
    /// Frames of the Domain `key`: all or nothing.
    fn charge(&self, key: u32, pages: u32) -> bool;
    fn discharge(&self, key: u32, pages: u32);
    /// The object's metadata in the Domain's kernel-memory ledger.
    fn meta_charge(&self, key: u32, bytes: u64) -> bool;
    fn meta_discharge(&self, key: u32, bytes: u64);
    /// Frames of the running task's own Domain (a private reservation).
    fn task_charge(&self, pages: u32) -> bool;
    fn task_discharge(&self, pages: u32);
    /// Wake the futex sleepers on the shared word `(obj, offset)`.
    fn wake_shared(&self, obj: u32, offset: u32);
    /// Revoke the capabilities that name table slot `slot`: its generation wrapped.
    fn sweep_slot(&self, slot: u32);
    /// Charge a restored page. Never refused: the page is already in memory.
    fn charge_restore(&self, key: u32);
    /// Count `pages` of other Domains' memory in the account of borrowed memory of Domain `key`: all or nothing.
    fn borrow(&self, key: u32, pages: u32) -> bool;
    fn borrow_end(&self, key: u32, pages: u32);
    /// A live task of Domain `key` that reclaim leaves alone (`mem = "locked"`, or
    /// real-time). Asked of the holder, so a pin outlives the thread that took it.
    fn pins_memory(&self, key: u32) -> Option<u32>;
    /// The running task's Domain, 0 for the kernel's own: whose share of the file cache a page it reads counts in.
    fn current_domain(&self) -> u32;
}

/// A thin pointer to the [`Host`], so the hook cell can hold it.
pub struct HostBox(pub &'static dyn Host);

azos_common::ro_hook! {
    static HOST: &'static HostBox;
}

/// Install the [`Host`]. Boot, once, before the first object.
pub fn set_host(h: &'static HostBox) {
    HOST.set(h);
}

fn host() -> &'static dyn Host {
    HOST.get().expect("memobj: no host installed").0
}

/// Unmap `pages` at `va` in the table at `root` and shoot them down. Frees no frame.
/// Called under the table lock, so it must not block or take a lock held across it.
/// The kernel passes the whole range as the skip range, so `page_decref` is never reached.
pub type UnmapHook = fn(root: usize, va: usize, pages: usize);

azos_common::ro_hook! {
    static UNMAP_HOOK: UnmapHook;
}

/// [`UnmapHook`] that also says which of the `pages` had a leaf that read written: bit `i` is the `i`-th part of the range, of [`written_part`] pages.
/// Same locking rules. The sites that end a writable mapping use it to mark only those pages.
pub type UnmapWrittenHook = fn(root: usize, va: usize, pages: usize) -> u64;

azos_common::ro_hook! {
    static UNMAP_WRITTEN_HOOK: UnmapWrittenHook;
}

/// Register the [`UnmapWrittenHook`]. Without it every page of a mapping that ends reads as written, as before.
pub fn set_unmap_written_hook(f: UnmapWrittenHook) {
    UNMAP_WRITTEN_HOOK.set(f);
}

/// Register the [`UnmapHook`]. Without it a revoke records the window and removes no PTE.
pub fn set_unmap_hook(f: UnmapHook) {
    UNMAP_HOOK.set(f);
}

/// Forget the page-table hooks. Host tests; they are process-wide.
#[cfg(not(target_os = "none"))]
pub fn __clear_hooks_for_tests() {
    UNMAP_HOOK.clear_for_tests();
    UNMAP_WRITTEN_HOOK.clear_for_tests();
    PROTECT_HOOK.clear_for_tests();
    LEAF_CLEAR_HOOK.clear_for_tests();
    SHOOTDOWN_HOOK.clear_for_tests();
    dirty::clear_hook_for_tests();
}

pub(crate) fn unmap_range(root: usize, va: usize, pages: usize) {
    if let Some(f) = UNMAP_HOOK.get() {
        f(root, va, pages);
    }
}

/// [`unmap_range`], and the pages whose leaf read written (all of them when no [`UnmapWrittenHook`] is set).
pub(crate) fn unmap_range_written(root: usize, va: usize, pages: usize) -> u64 {
    match UNMAP_WRITTEN_HOOK.get() {
        Some(f) => f(root, va, pages),
        None => {
            unmap_range(root, va, pages);
            u64::MAX
        }
    }
}

/// What clearing one leaf did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LeafClear {
    /// No leaf at the address: nothing to shoot down.
    Absent,
    /// The leaf went. Shoot `pages` from `va` after the table drops: a split run is named whole.
    /// `written`: bit `i` is the page at `va + i * PAGE_SIZE` when the leaf that went read written (or the CPU keeps no state): only the leaf cleared has a bit.
    Cleared { va: usize, pages: usize, written: u64 },
    /// A translation the clear may not touch. The frame must not leave.
    Refused,
}

/// Clear the user leaf at `va`. Frees nothing and shoots nothing down.
/// Runs under the table lock, under [`UnmapHook`]'s rules.
pub type LeafClearHook = fn(root: usize, va: usize) -> LeafClear;

/// Shoot `pages` at `va` down on every hart that may hold them, and wait out
/// open user-copy sections. No lock held.
pub type ShootdownHook = fn(root: usize, va: usize, pages: usize);

azos_common::ro_hook! {
    static LEAF_CLEAR_HOOK: LeafClearHook;
}

azos_common::ro_hook! {
    static SHOOTDOWN_HOOK: ShootdownHook;
}

/// Register the take's clear and shootdown. Without them a take removes no PTE.
pub fn set_take_hooks(clear: LeafClearHook, shoot: ShootdownHook) {
    LEAF_CLEAR_HOOK.set(clear);
    SHOOTDOWN_HOOK.set(shoot);
}

/// Set write permission and shoot down the range. On downgrade, count pages proven read-only.
/// Only a sparse mapping may count an empty slot. Same locking rules as [`UnmapHook`].
pub type ProtectHook = fn(root: usize, va: usize, pages: usize, write: bool, sparse: bool) -> usize;

azos_common::ro_hook! {
    static PROTECT_HOOK: ProtectHook;
}

pub fn set_protect_hook(f: ProtectHook) {
    PROTECT_HOOK.set(f);
}

/// Ends one page-cache window nobody uses, `true` if one went. May write it back and wait: no lock held.
pub type ReapHook = fn() -> bool;

azos_common::ro_hook! {
    static REAP_HOOK: ReapHook;
}

/// Register the [`ReapHook`]. Without it a full table refuses at once.
pub fn set_reap_hook(f: ReapHook) {
    REAP_HOOK.set(f);
}

/// Most objects one Domain may own and file windows it may map, together. Half the machine pool, so one Domain cannot take every slot.
pub const MAX_MEMOBJS_PER_DOMAIN: usize = MAX_MEMOBJS / 2;

/// Objects of the example guest's RAM: one per [`MAX_MEMOBJ_PAGES`], all the monitor's.
const EXAMPLE_GUEST_RAM_OBJS: usize =
    (azos_limits::HV_EXAMPLE_GUEST_MEM_MIB as usize * 1024 * 1024).div_ceil(MAX_MEMOBJ_PAGES * azos_arch::PAGE_SIZE);
// Below the monitor's quota: it also owns its trap page and NIC ring.
const _: () = assert!(
    !azos_limits::HV_EXAMPLE_GUEST || EXAMPLE_GUEST_RAM_OBJS < MAX_MEMOBJS_PER_DOMAIN,
    "HV_EXAMPLE_GUEST_MEM_MIB needs more MemObjs than VMMD.ELF may own: raise MAX_MEMOBJS"
);
/// Mapping records besides the RAM objects: trap, NIC, console, 8 of its own, vDSO, notify.
const VMMD_OTHER_RECORDS: usize = 3 + 8 + 2;
const _: () = assert!(
    !azos_limits::HV_EXAMPLE_GUEST || EXAMPLE_GUEST_RAM_OBJS + VMMD_OTHER_RECORDS <= azos_limits::MM_REGIONS_PER_SPACE as usize,
    "HV_EXAMPLE_GUEST_MEM_MIB needs more mapping records than VMMD.ELF's address space has: raise MM_REGIONS_PER_SPACE"
);

/// An Anon object; its index, or `None`.
pub fn memobj_create(owner_task: u32, page_count: usize, perms: MemPerms) -> Option<u32> {
    memobj_create_ref(owner_task, page_count, perms).map(|r| LAYOUT.idx(r))
}

/// [`memobj_create`], answering the packed reference a `Cap<Shm>` stores.
pub fn memobj_create_ref(owner_task: u32, page_count: usize, perms: MemPerms) -> Option<u32> {
    memobj_create_spec(owner_task, page_count, &MemSpec::anon(perms)).ok()
}

/// Create `spec` for `owner_task`'s Domain and charge the frames there. Anon and
/// Contig only. `BadArg` for Paged (see [`memobj_create_paged`]), an unknown attribute,
/// [`ATTR_VOLATILE`] on anything but Anon, or a page count of 0 or past [`MAX_MEMOBJ_PAGES`].
/// `Quota` for the Domain's share of objects, its page budget or its kernel memory, `Full` for the object table,
/// `NoMem` for the allocator: no free frame, or no run of that length.
pub fn memobj_create_spec(owner_task: u32, page_count: usize, spec: &MemSpec) -> Result<u32, MemObjError> {
    if !matches!(spec.kind, MemKind::Anon | MemKind::Contig) {
        return Err(MemObjError::BadArg);
    }
    create_core(owner_task, page_count, spec)
}

/// Key a task's references are booked under: its Domain. The kernel owner is its
/// own key. A TID with no live task has none — a dead TID can equal a live Domain's.
fn holder_key(tid: u32) -> Option<u32> {
    // Canary `memobj-holder-per-thread-canary`: a thread is its own holder.
    if tid == MEMOBJ_KERNEL_OWNER || cfg!(feature = "memobj-holder-per-thread-canary") {
        return Some(tid);
    }
    // Canary `memobj-holder-tid-fallback-canary`: a dead TID keys its own row.
    host().domain_of(tid).filter(|&k| k != 0).or(cfg!(feature = "memobj-holder-tid-fallback-canary").then_some(tid))
}

/// The Domain that holds the references, and the caller's address space.
/// One record per space, so one process never takes another's. `root` 0 matches
/// the Domain's record wherever it is.
#[derive(Clone, Copy)]
struct Mapper {
    key: u32,
    root: usize,
}

impl Mapper {
    fn of(tid: u32) -> Option<Self> {
        let key = holder_key(tid)?;
        // Canary `memobj-mapping-by-domain-canary`: the space is not asked.
        let root = if cfg!(feature = "memobj-mapping-by-domain-canary") { 0 } else { host().space_root(tid) };
        Some(Self { key, root })
    }

    #[inline]
    fn maps(self, h: &MemHolder) -> bool {
        h.refs > 0 && h.key == self.key && h.map_va != 0 && (self.root == 0 || h.root() == self.root)
    }
}

/// Domain `tid` charges. `0` for the kernel owner or a TID with no live task.
fn charge_key_of(tid: u32) -> u32 {
    if tid == MEMOBJ_KERNEL_OWNER {
        return 0;
    }
    host().domain_of(tid).unwrap_or(0)
}

/// The answer of a create or a MOVE refused for `e`. Canary `memobj-refusals-alike-canary`: every reason reads as the allocator's.
const fn refused(e: MemObjError) -> MemObjError {
    if cfg!(feature = "memobj-refusals-alike-canary") { MemObjError::NoMem } else { e }
}

/// Charge `pages` frames and the metadata, all or nothing, before the table lock
/// (a refusal writes a decision record). `key == 0` is charged nothing.
fn charge_region(key: u32, pages: usize) -> Result<(), MemObjError> {
    if key == 0 {
        return Ok(());
    }
    if !host().charge(key, pages as u32) {
        return Err(refused(MemObjError::Quota));
    }
    if !host().meta_charge(key, meta_bytes(pages)) {
        host().discharge(key, pages as u32);
        return Err(refused(MemObjError::Quota));
    }
    Ok(())
}

/// Return what [`charge_region`] took for a region that was never published.
fn uncharge_region(key: u32, pages: usize) {
    if key != 0 {
        host().discharge(key, pages as u32);
        host().meta_discharge(key, meta_bytes(pages));
    }
}

/// New packed reference. At `LAYOUT.gen_max()` the slot is marked mid-sweep
/// (`next_gen[i] = 0`), the lock drops, only that index's stale caps are revoked,
/// and the generation restarts at 1 (at most two passes). Do not hold a cap-table
/// lock. Frames are zeroed once, before the lock, so a new region cannot show a
/// previous owner's bytes. The claim repeats the room check and returns every page on refusal.
fn create_core(
    owner_task: u32,
    page_count: usize,
    spec: &MemSpec,
) -> Result<u32, MemObjError> {
    let owner_key = holder_key(owner_task).ok_or(MemObjError::BadArg)?;
    if page_count == 0 || page_count > MAX_MEMOBJ_PAGES {
        return Err(MemObjError::BadArg);
    }
    // Unknown attributes are refused. Only Anon is purgeable: a Contig run may be
    // handed to a device, which writes it behind the purger. Swapping and purging
    // are alternative answers, so a kind takes one or none.
    // Canary `swappable-volatile-canary`: both on one object are accepted.
    if spec.attrs & !ATTRS_KNOWN != 0
        || (spec.attrs & ATTR_SWAPPABLE != 0 && spec.attrs & ATTR_NO_KERNEL_MAP != 0 && !cfg!(feature = "swap-opaque-canary"))
        || (spec.attrs & ATTR_VOLATILE != 0 && spec.kind != MemKind::Anon)
        || (spec.attrs & ATTR_SWAPPABLE != 0
            && (spec.kind != MemKind::Anon || (spec.attrs & ATTR_VOLATILE != 0 && !cfg!(feature = "swappable-volatile-canary"))))
    {
        return Err(MemObjError::BadArg);
    }
    make_room(owner_key)?;

    let key = charge_key_of(owner_task);
    charge_region(key, page_count)?;
    let mut pages = fill(spec.kind, page_count).inspect_err(|_| uncharge_region(key, page_count))?;
    let claimed = claim_slot(owner_key, page_count, &mut pages, spec, key, None);
    if claimed.is_err() {
        // Claim refused after the pre-check: the pages were never published.
        free_frames(&pages);
        uncharge_region(key, page_count);
    }
    claimed
}

/// `n` zeroed frames of `kind`, each in its place. `NoMem`: nothing was taken. No lock held.
fn fill(kind: MemKind, n: usize) -> Result<PageMap, MemObjError> {
    let mut pages = PageMap::full(n).ok_or(MemObjError::NoMem)?;
    match kind {
        MemKind::Contig => {
            let base = crate::pmm::alloc_contiguous(n).map_err(|_| MemObjError::NoMem)?.as_usize();
            for i in 0..n {
                pages.set_frame(i, base + i * PAGE_BYTES);
            }
        }
        MemKind::Anon => {
            for i in 0..n {
                let Ok(frame) = crate::pmm::alloc_page() else {
                    free_frames(&pages);
                    return Err(MemObjError::NoMem);
                };
                pages.set_frame(i, frame.as_usize());
            }
        }
        // [`memobj_create_paged`] is the constructor.
        MemKind::Paged => return Err(MemObjError::BadArg),
    }
    Ok(pages)
}

/// Owner of a kernel-created region. No task has this TID, so no exit or quota touches it.
pub const MEMOBJ_KERNEL_OWNER: u32 = u32::MAX;

/// A kernel-owned Contig object, one contiguous run, written through the direct map.
/// Answers the packed reference and the physical address of the first byte.
/// Booked to [`MEMOBJ_KERNEL_OWNER`], never charged, never released: the kernel's
/// reference keeps the frames. Freed one `free_page` each, which is how `alloc_contiguous` frames return.
pub fn memobj_create_kernel(page_count: usize, spec: &MemSpec) -> Option<(u32, usize)> {
    if spec.kind != MemKind::Contig {
        return None;
    }
    let r = create_core(MEMOBJ_KERNEL_OWNER, page_count, spec).ok()?;
    // Only the kernel's reference exists, so page 0 is the base.
    let base = MEMOBJS.lock()[LAYOUT.idx(r) as usize].frame(0)?;
    Some((r, base))
}

/// A second kernel object over pages `first..first + count` of kernel object `r`:
/// the same frames, so a direct-map write shows in both. `None` unless `r` is a
/// live kernel-owned Contig object holding the range. The view takes no frame and
/// charges nobody; it holds a kernel reference on `r`, so `r` outlives it and the
/// view's last reference frees nothing.
pub fn memobj_create_kernel_view(r: u32, first: usize, count: usize, perms: MemPerms) -> Option<u32> {
    if count > MAX_MEMOBJ_PAGES {
        return None;
    }
    let mut pages = PageMap::full(count)?;
    {
        let mut regions = MEMOBJS.lock();
        let i = live_index(&regions, r).ok()?;
        let o = &mut regions[i];
        let kernels = o.owner_key == MEMOBJ_KERNEL_OWNER || cfg!(feature = "memobj-kernel-view-any-owner-canary");
        if !kernels || o.kind != MemKind::Contig || count == 0 || first.checked_add(count)? > o.page_count {
            return None;
        }
        for k in 0..count {
            pages.set_frame(k, o.frame(first + k)?);
        }
        acquire_locked(o, MEMOBJ_KERNEL_OWNER)?;
    }
    let view = claim_slot(MEMOBJ_KERNEL_OWNER, count, &mut pages, &MemSpec::contig(perms, false), charge_key_of(MEMOBJ_KERNEL_OWNER), None).ok();
    match view {
        Some(v) => MEMOBJS.lock()[LAYOUT.idx(v) as usize].view_of = r,
        None => memobj_frames_unpin(r),
    }
    view
}

/// May Domain `owner_key` have one more object: `Quota` when it has its share, `Full` when only the [`MEMOBJ_RESERVED`] places are
/// left and it has something already. A page-cache window (`cached`) gets none of those, or the cache would fill them.
///
/// Mutants `memobj-reserve-for-all`, `memobj-reserve-for-the-cache`.
fn admitted(regions: &MemObjTable, owner_key: u32, cached: bool) -> Result<(), MemObjError> {
    if !has_owner_capacity(regions, owner_key, 0) {
        return Err(MemObjError::Quota);
    }
    let kernels = owner_key == MEMOBJ_KERNEL_OWNER;
    let first = || if kernels { !cached } else { owns_nothing(regions, owner_key) };
    if more_free_than(&regions.next_gen, MEMOBJ_RESERVED) || first() { Ok(()) } else { Err(MemObjError::Full) }
}

/// Domain `key` owns no object and maps no file window, nor does a copy its forks made. What it owned before an exec counts too.
///
/// Mutant `memobj-reserve-per-exec`.
fn owns_nothing(regions: &MemObjTable, key: u32) -> bool {
    let share = share_of(key);
    owned_in(share) + windows_in(regions, share) == 0 && !table::owns_any(key)
}

/// A free slot that is not mid-sweep, for a Domain that is [`admitted`]; else `Full` when there is none. Counted under the lock
/// that claims: a check before the lock would let two threads both pass.
fn room(regions: &MemObjTable, owner_key: u32, cached: bool) -> Result<usize, MemObjError> {
    admitted(regions, owner_key, cached).map_err(refused)?;
    free_slot(regions).ok_or(refused(MemObjError::Full))
}

/// The first free slot with headers that is not mid-sweep.
fn free_slot(regions: &MemObjTable) -> Option<usize> {
    (0..regions.len()).find(|&i| !taken(i) && regions.next_gen[i] != 0)
}

/// [`room`], making headers while the table can grow, then ending idle page-cache windows while there is no place for the Domain.
/// One past its share gets neither, and a kernel owner may be where it cannot wait. No lock held.
fn make_room(owner_key: u32) -> Result<(), MemObjError> {
    for _ in 0..2 * MAX_MEMOBJS {
        let may = {
            let regions = MEMOBJS.lock();
            let may = admitted(&regions, owner_key, false);
            if may.is_ok() && free_slot(&regions).is_some() {
                return Ok(());
            }
            may
        };
        match may {
            Ok(()) if grow() => continue,
            Err(MemObjError::Quota) => return Err(refused(MemObjError::Quota)),
            _ => {}
        }
        // Canary `memobj-create-no-reap-canary`: the idle windows stay and the create is refused.
        if owner_key == MEMOBJ_KERNEL_OWNER
            || cfg!(feature = "memobj-create-no-reap-canary")
            || !REAP_HOOK.get().is_some_and(|reap| reap())
        {
            return Err(refused(MemObjError::Full));
        }
    }
    Err(refused(MemObjError::Full))
}

/// Under [`MAX_MEMOBJS_PER_DOMAIN`] with `more` objects besides, windows included. A Domain and the copies its forks made count
/// as one, or a program would get a share per fork. The kernel owner has no quota.
fn has_owner_capacity(regions: &MemObjTable, owner_key: u32, more: usize) -> bool {
    if owner_key == MEMOBJ_KERNEL_OWNER {
        return true;
    }
    share_has_room(regions, share_of(owner_key), more)
}

fn share_has_room(regions: &MemObjTable, share: u64, more: usize) -> bool {
    // Canary `memobj-share-split-canary`: windows and objects each get a whole share.
    let windows = if cfg!(feature = "memobj-share-split-canary") { 0 } else { windows_in(regions, share) };
    owned_in(share) + windows + more < MAX_MEMOBJS_PER_DOMAIN
}

/// The share an object of `key` counts in from the day it is its: kept with the object, which may outlive the Domain.
fn share_of(key: u32) -> u64 {
    if key == MEMOBJ_KERNEL_OWNER { u64::MAX } else { host().objects_of(key) }
}

/// The share the file windows of Domain `key` count in from now on ([`memobj_window_charge`]).
pub fn memobj_share_of(key: u32) -> u64 {
    share_of(key)
}

/// Domain `key` counts in another share: what it owns and nobody else holds goes with it. The rest stays in the share of who may
/// keep it, or a copy that makes an object, forks and execs would take it out of there.
pub fn memobj_share_moved(key: u32) {
    let regions = MEMOBJS.lock();
    let share = share_of(key);
    let alone = |o: &&MemObj| o.holders.iter().all(|h| h.refs == 0 || h.key == key);
    regions.iter().filter(|o| o.active && o.owner_key == key).filter(alone).for_each(|o| table::tag(o.ident, share));
}

fn windows_in(regions: &MemObjTable, share: u64) -> usize {
    regions.windows.iter().find(|w| w.count != 0 && w.share == share).map_or(0, |w| usize::from(w.count))
}

/// `share` maps one more file window. `false`: it ([`MAX_MEMOBJS_PER_DOMAIN`]) is spent.
pub fn memobj_window_charge(share: u64) -> bool {
    let mut regions = MEMOBJS.lock();
    if !share_has_room(&regions, share, 0) {
        return false;
    }
    let windows = &mut regions.windows;
    let row = windows.iter().position(|w| w.count != 0 && w.share == share).or_else(|| windows.iter().position(|w| w.count == 0));
    let Some(i) = row else { return false };
    windows[i] = WindowShare { share, count: windows[i].count + 1 };
    true
}

/// Give back one [`memobj_window_charge`].
pub fn memobj_window_uncharge(share: u64) {
    if let Some(w) = MEMOBJS.lock().windows.iter_mut().find(|w| w.count != 0 && w.share == share) {
        w.count -= 1;
    }
}

/// Return frames allocated but never published.
fn free_frames(pages: &PageMap) {
    pages.each_frame(&mut |g| crate::pmm::free_page(crate::addr::PhysAddr::new(g.pa)));
}

/// Publish an object of `count` pages over the frames in `pages`, already zeroed. A refusal ([`room`]'s) leaves them the caller's.
fn claim_slot(
    owner_key: u32,
    count: usize,
    pages: &mut PageMap,
    spec: &MemSpec,
    charge_key: u32,
    paged: Option<PagedState>,
) -> Result<u32, MemObjError> {
    let cached = paged.is_some();
    // A pass more after this call's own wrap sweep, and after the table grew.
    for _ in 0..3 {
        let mut regions = MEMOBJS.lock();

        // `active` is set before the lock drops, so two creates cannot claim one slot.
        // A slot this call marked mid-sweep is not one of them.
        let slot = match room(&regions, owner_key, cached) {
            Ok(slot) => slot,
            Err(e) => {
                let grows = admitted(&regions, owner_key, cached).is_ok();
                drop(regions);
                if grows && grow() {
                    continue;
                }
                return Err(e);
            }
        };
        // Taken only once a free slot is known, so a refusal consumes no generation.
        let gen = match slot_ref::take_slot_gen(regions.next_gen[slot], LAYOUT) {
            slot_ref::SlotGen::Gen(g) => g,
            slot_ref::SlotGen::Wrap => {
                regions.next_gen[slot] = 0;
                drop(regions);
                host().sweep_slot(slot as u32);
                regions = MEMOBJS.lock();
                regions.next_gen[slot] = 1;
                continue;
            }
        };
        regions.next_gen[slot] = gen + 1;
        regions[slot].reserved = !more_free_than(&regions.next_gen, MEMOBJ_RESERVED);
        regions[slot].active = true;
        regions[slot].generation = gen;

        let region = &mut regions[slot];
        region.pages = core::mem::replace(pages, PageMap::new(0));
        region.page_count = count;
        region.ident = LAYOUT.pack(slot as u32, gen);
        set_owner(region, owner_key);
        region.perms = spec.perms;
        region.kind = spec.kind;
        region.attrs = spec.attrs;
        region.device_visible = spec.device_visible;
        region.charge_key = charge_key;
        region.meta_key = charge_key;
        region.paged = paged;
        // The creator's reference is booked to it, so only its own release returns it.
        region.holders[0] = MemHolder { key: owner_key, refs: 1, ..MemHolder::empty() };

        return Ok(LAYOUT.pack(slot as u32, gen));
    }
    Err(refused(MemObjError::Full))
}

/// Domain that created `shm_id`, or `None` if the slot is not active.
/// The index is a small integer a caller picks, so this is what stops a scan of the table.
pub fn memobj_owner(shm_id: u32) -> Option<u32> {
    let regions = MEMOBJS.lock();
    regions.get(shm_id as usize).filter(|o| o.active).map(|o| o.owner_key)
}

/// Packed reference of live region `shm_id`, or `None`. The value a `Cap<Shm>` stores.
pub fn memobj_ref(shm_id: u32) -> Option<u32> {
    let regions = MEMOBJS.lock();
    regions.get(shm_id as usize).filter(|o| o.active).map(|o| LAYOUT.pack(shm_id, o.generation))
}

/// Slot of a packed reference. Caller holds the table lock.
/// `Stale` for a free slot, a reused slot, or a bare index (generation 0).
fn live_index(regions: &Objects, r: u32) -> Result<usize, MemObjError> {
    let i = LAYOUT.idx(r) as usize;
    let g = LAYOUT.gen(r);
    match regions.get(i) {
        Some(o) if g != 0 && o.active && o.generation == g => Ok(i),
        _ => Err(MemObjError::Cap(CapError::Stale)),
    }
}

/// Holder slot for `key`, or the first free one: `(index, is_existing)`. Caller holds the lock.
fn holder_slot(region: &MemObj, key: u32) -> Option<(usize, bool)> {
    let mut free: Option<usize> = None;
    for i in 0..MAX_MEMOBJ_HOLDERS {
        let h = &region.holders[i];
        if h.refs > 0 && h.key == key {
            return Some((i, true));
        }
        if h.refs == 0 && free.is_none() {
            free = Some(i);
        }
    }
    free.map(|i| (i, false))
}

/// Take a reference for `tid`, which chooses to use the object. Returns `(page_count, perms)`.
/// `Stale` if `r` does not name the live region; `Closed` if the holder table is full; `Quota` if another Domain made the
/// object and the account of borrowed memory has no room for it ([`payer`]).
pub fn memobj_acquire_ref(tid: u32, r: u32) -> Result<(usize, MemPerms), MemObjError> {
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let key = holder_key(tid).ok_or(MemObjError::Closed)?;
    let got = acquire_locked(&mut regions[i], key).ok_or(MemObjError::Closed)?;
    match payer::take_locked(&mut regions, i, key) {
        Ok(stored) => {
            drop(regions);
            if stored {
                payer::settle_stored(r);
            }
            Ok(got)
        }
        Err(e) => {
            let freed = holder_index(&regions[i], key).map(|hi| drop_refs_locked(&mut regions[i], hi, 1));
            drop(regions);
            if let Some(f) = freed {
                f.free();
            }
            Err(e)
        }
    }
}

/// Acquire body. Caller holds the table lock; `region` is active. A file object has a row per mapping: one Domain maps
/// several ranges of a file.
fn acquire_locked(region: &mut MemObj, key: u32) -> Option<(usize, MemPerms)> {
    let (idx, existing) = if region.paged.is_some() && key != MEMOBJ_KERNEL_OWNER {
        (region.holders.iter().position(|h| h.refs == 0)?, false)
    } else {
        holder_slot(region, key)?
    };
    // `checked_add`: an unprivileged loop must not abort the board at `u32::MAX`.
    let next = region.holders[idx].refs.checked_add(1)?;
    if existing {
        region.holders[idx].refs = next;
    } else {
        region.holders[idx] = MemHolder { key, refs: 1, ..MemHolder::empty() };
    }
    Some((region.page_count, region.perms))
}

/// Sum of the holders' `refs`, the only record of them. A `u32` mirror wrapped
/// and freed frames under live PTEs; this sum cannot, and cannot drift.
#[inline]
fn total_refs(region: &MemObj) -> u64 {
    let sum: u64 = region.holders.iter().map(|h| u64::from(h.refs)).sum();
    // Canary `memobj-refcount-wrap-canary`: the sum is a `u32` that wraps.
    if cfg!(feature = "memobj-refcount-wrap-canary") {
        u64::from(sum as u32)
    } else {
        sum
    }
}

const PAGE_BYTES: usize = azos_arch::PAGE_SIZE;

/// Swap two pages' frames of the object `r`, so a host test has an object whose
/// frames are not in order.
pub fn __memobj_swap_pages_for_tests(r: u32, a: usize, b: usize) {
    let mut regions = MEMOBJS.lock();
    if let Ok(i) = live_index(&regions, r) {
        let o = &mut regions[i];
        if let (Some(fa), Some(fb)) = (o.frame(a), o.frame(b)) {
            o.set_frame(a, fb);
            o.set_frame(b, fa);
        }
    }
}

/// Run `f` with the region table locked, for the host tests that prove a copy
/// runs outside it.
pub fn __memobj_with_table_locked_for_tests<R>(f: impl FnOnce() -> R) -> R {
    let _regions = MEMOBJS.lock();
    f()
}

/// Is the region table's lock free right now? For the F5 test of
/// [`memobj_with_word_ref`] only: called from inside its closure, `false` proves
/// the table was locked across the load.
pub fn __memobj_table_unlocked_for_tests() -> bool {
    MEMOBJS.try_lock().is_some()
}

/// Resident frames charged to Domain `key`. Out and in-transit pages have
/// already left the count. What an exec keeps: the references outlive the image.
pub fn memobj_charged_pages(key: u32) -> u32 {
    let mut n = 0;
    memobj_with_charged_pages(key, &mut |p| n = p);
    n
}

/// [`memobj_charged_pages`], handed to `f` with the object table still locked:
/// every charge a MOVE-in or a restore makes, and every discharge a release or a
/// purge makes, is made under that lock, so what `f` does with the count (the
/// exec's budget store) cannot lose one of them between the count and the store.
/// `f` takes no lock of the table's order and does not call back into it.
pub fn memobj_with_charged_pages(key: u32, f: &mut dyn FnMut(u32)) {
    let regions = MEMOBJS.lock();
    let n = if key == 0 {
        0
    } else {
        regions
            .regions
            .iter()
            .filter(|r| r.active && r.charge_key == key)
            .map(|r| {
                // Canary `exec-count-transit-canary`: a page in transit is counted as resident.
                let away = if cfg!(feature = "exec-count-transit-canary") { r.pages.count(Mark::Out) } else { out_or_moving(r) };
                (r.page_count as u32).saturating_sub(away)
            })
            .fold(0u32, u32::saturating_add)
    };
    f(n);
}

/// Get info about a shared memory region: (page_count, references saturated at `u32::MAX`, perms).
pub fn memobj_info(shm_id: u32) -> Option<(usize, u32, MemPerms)> {
    let regions = MEMOBJS.lock();
    let region = regions.get(shm_id as usize).filter(|o| o.active)?;
    Some((
        region.page_count,
        u32::try_from(total_refs(region)).unwrap_or(u32::MAX),
        region.perms,
    ))
}

/// A copy of an object's description, for the layers that map it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MemDesc {
    pub kind: MemKind,
    pub perms: MemPerms,
    pub attrs: u8,
    pub device_visible: bool,
    pub page_count: usize,
    pub owner_key: u32,
    /// The Domain the frames are charged to; 0 for none.
    pub charge_key: u32,
    /// Pages whose frame a clone shares.
    pub cow_shared: u32,
    /// Where a volatile object stands ([`PurgeState`]).
    pub purge: PurgeState,
    /// Pages of a swappable object in the pool or on swap.
    pub out: u32,
}

/// [`MemDesc`] of the object a packed reference names, or `Stale`.
pub fn memobj_describe_ref(r: u32) -> Result<MemDesc, MemObjError> {
    let regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let o = &regions[i];
    Ok(MemDesc {
        kind: o.kind,
        perms: o.perms,
        attrs: o.attrs,
        device_visible: o.device_visible,
        page_count: o.page_count,
        owner_key: o.owner_key,
        charge_key: o.charge_key,
        cow_shared: o.pages.count(Mark::Cow),
        purge: o.purge,
        out: o.pages.count(Mark::Out),
    })
}

/// Pages a bit stands for in the written state of a range of `pages`, so that 64 bits cover it.
pub const fn written_part(pages: usize) -> usize {
    if pages <= 64 { 1 } else { pages.div_ceil(64) }
}

/// Bits of the first `n` pages of a run.
const fn all_pages(n: usize) -> u64 {
    match u64::MAX.checked_shr(64u32.saturating_sub(n as u32)) {
        Some(bits) => bits,
        None => 0,
    }
}

fn holder_index(region: &MemObj, key: u32) -> Option<usize> {
    (0..MAX_MEMOBJ_HOLDERS).find(|&k| region.holders[k].refs > 0 && region.holders[k].key == key)
}

// `memobj_create_cap` mints the cap with the region and frees the region if the grant fails.

/// Errors returned by the typed `shm_*_cap` functions.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MemObjError {
    /// Capability dereference failed (stale / wrong kind / missing perms).
    Cap(CapError),
    /// The allocator has no free frame, or no contiguous run of that length.
    NoMem,
    /// The Domain has its share of objects, or its page budget or its kernel memory has no room for this one.
    Quota,
    /// Caller asked for 0 pages or > [`MAX_MEMOBJ_PAGES`].
    BadArg,
    /// Region doesn't exist or has been released.
    Closed,
    /// A table is full: the machine's objects, or the capability table (the region was rolled back). Also an object's
    /// count of pipe ends.
    Full,
    /// The operation needs the object unmapped (a COW break under a live
    /// mapping, a write mapping of a clone another task already maps).
    Busy,
    /// A volatile object whose frames reclaim took ([`PurgeState::Purged`]):
    /// there is nothing to map or copy. The holder creates a new object.
    Purged,
}

impl From<CapError> for MemObjError {
    fn from(e: CapError) -> Self {
        Self::Cap(e)
    }
}

/// Wipe the region table without returning pages, and restart every slot's
/// generation source. Host-test hygiene only: the suite shares one static
/// table, and the page allocator shim is reset separately. Never built into
/// the kernel.
#[cfg(test)]
pub fn __memobj_reset_for_tests() {
    crate::memobj_cap::install_host();
    let mut regions = MEMOBJS.lock();
    regions.iter_mut().for_each(|o| *o = MemObj::empty());
    regions.next_gen = [1; MAX_MEMOBJS];
    table::disown_all_for_tests();
    cache_share::reset_for_tests();
    ahead::reset_for_tests();
    regions.resolved = [[ResolveEntry::EMPTY; 2]; RESOLVE_WAYS];
    regions.map_epoch = 0;
    regions.contained = false;
    drop(regions);
    // Every record of a mapping of the emptied table is stale.
    note_stale();
}

/// Fast-forward slot `i`'s own generation source, so a host test reaches its
/// wrap without `LAYOUT.gen_max()` create/release cycles at that index.
#[cfg(test)]
pub fn __memobj_set_next_gen_for_tests(i: usize, next_gen: u32) {
    MEMOBJS.lock().next_gen[i] = next_gen;
}

/// Set the references `tid` holds on slot `shm_id` to `refs`, taking a free
/// holder slot if it holds none: a host test starts a holder near `u32::MAX`
/// without four billion acquires.
#[cfg(test)]
pub fn __memobj_set_refs_for_tests(shm_id: u32, tid: u32, refs: u32) {
    let mut regions = MEMOBJS.lock();
    let region = &mut regions[shm_id as usize];
    let key = holder_key(tid).expect("a live tid");
    let (idx, _) = holder_slot(region, key).expect("a holder slot");
    region.holders[idx] = MemHolder { key, refs, ..MemHolder::empty() };
}

/// A space over `root` for a host test's mapping record.
#[cfg(test)]
fn sp(root: usize) -> SpaceRef {
    crate::aspace::create(root).expect("a space")
}

/// The generation stamped in slot `shm_id` (host tests).
#[cfg(test)]
pub fn __memobj_generation_for_tests(shm_id: u32) -> u32 {
    MEMOBJS.lock()[shm_id as usize].generation
}

#[cfg(test)]
#[path = "memobj/tests.rs"]
mod tests;
