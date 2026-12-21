// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Memory named by a `Cap<Shm>`: charged, moved, or shared.
//! [`MemKind::Paged`] is that file's page cache. [`ATTR_SWAPPABLE`] leaves under the Domain storm and a fault brings it back. A dirty paged object ends only in [`memobj_paged_close_ref`].

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use azos_sync::once_obj::{ArrPtr, OnceObj};
use azos_sync::{SpinLock, SpinLockGuard};

use azos_abi::cap::CapError;
use azos_common::slot_ref::{self, Layout};
use crate::aspace::SpaceRef;
use crate::pager::{PageBacking, PageIoError, PageKey};
#[path = "memobj/holder.rs"]
mod holder;
pub use holder::{memobj_paged_frame_mapped_ref, memobj_publish_leaf_ref};
use holder::{end_write_mapping_locked, note_mapping_locked, take_mapping_locked, take_mapping_root_locked};
#[path = "memobj/containment.rs"]
mod containment;
pub use containment::memobj_contain_writable_shared;

/// How a `Cap<Shm>` packs `(index, generation)`: 8 + 24 bits (`objref::SHM`).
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

/// Maximum number of MemObjs system-wide (Kconfig `MAX_MEMOBJS`).
pub const MAX_MEMOBJS: usize = azos_limits::MAX_MEMOBJS as usize;

/// Maximum pages per shared memory region (64 pages = 256 KiB).
pub const MAX_MEMOBJ_PAGES: usize = 64;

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
    /// Pipe ends this holder has ([`PIPE_END_READ`], [`PIPE_END_WRITE`]). Kept on
    /// the holder, not the region, so a kill cannot split the record from the count.
    pub ends: u8,
    /// Leaves are being installed or removed with the table unlocked, so the
    /// record does not name them. Counts as a mapping for decisions that use the records.
    pub building: bool,
    /// The leaves in flight are writable.
    pub build_write: bool,
}

impl MemHolder {
    pub const fn empty() -> Self {
        Self { key: 0, refs: 0, map_va: 0, map_pages: 0, map_off: 0, pinned: false, map_space: None, map_write: false, map_max_write: false, ends: 0, building: false, build_write: false }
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

    #[inline]
    fn root(&self) -> usize {
        self.map_space.map_or(0, SpaceRef::root)
    }

    #[inline]
    fn is_mapped(&self) -> bool {
        self.refs > 0 && self.map_va != 0
    }

    #[inline]
    fn maps_page(&self, idx: usize) -> bool {
        self.is_mapped() && idx >= self.map_off && idx - self.map_off < self.map_pages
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
    }
}

pub struct MemObj {
    /// One slot word per page ([`crate::slot`]): a frame while resident, empty otherwise.
    slots: [u64; MAX_MEMOBJ_PAGES],
    pub page_count: usize,
    /// Creating task's Domain. Read by [`memobj_owner`].
    pub owner_key: u32,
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
    /// Domain the frames are charged to, 0 for a kernel-owned object (the kernel
    /// reserve). The last reference returns them here; a MOVE of the owner changes it.
    pub charge_key: u32,
    /// Domain the metadata ([`MEMOBJ_KMEM_BYTES`]) is charged to, for the object's
    /// whole life. A MOVE changes `charge_key` and not this, so the charge moves
    /// outside the table lock (a refusal writes a decision record).
    pub meta_key: u32,
    /// Pages whose frame another object shares (a COW clone): bit `i` is page
    /// `i`. Cleared per page by [`memobj_cow_break`]; a mapping for write
    /// breaks every set bit first.
    pub cow_shared: u64,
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
    /// Bit `i`: page `i` is in the pool or on swap, with no frame. Always 0 without [`ATTR_SWAPPABLE`].
    out: u64,
    /// Bit `i`: the reclaimer is storing page `i` (its frame is the
    /// reclaimer's, the slot is empty and `out` is clear) or a fault is
    /// restoring it (`out` is set). One mover at a time.
    transit: u64,
    /// Fault installs in flight, per page. A frame about to be installed is not taken,
    /// and one page's install does not hold off another. At most `MAX_TASKS` ([`InstallCount`]).
    installing: [InstallCount; MAX_MEMOBJ_PAGES],
    /// A fault was told to wait for a booking ([`ObjLook::Wait`]); only then does
    /// the end of the booking wake ([`booking_ended`]).
    booking_waited: bool,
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
    /// The file page (in units of the build's page) that page 0 of the object
    /// is: the window's place in the file.
    first: u64,
    /// The file's size in bytes: the cache's reads and write-backs stop here.
    size: u64,
    /// Bit `i`: page `i` was written since its last write-back.
    dirty: u64,
    /// Bit `i`: page `i` is being written back. Not dropped or rewritten until that ends.
    flushing: u64,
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
        crate::slot::frame_of(self.slots[i])
    }

    #[inline]
    fn set_frame(&mut self, i: usize, pa: usize) {
        self.slots[i] = crate::slot::frame(pa);
    }

    #[inline]
    fn clear_frame(&mut self, i: usize) {
        self.slots[i] = crate::slot::EMPTY;
    }

    /// Whether the first `n` pages are all resident. `None` when `n` is past the table.
    fn all_resident(&self, n: usize) -> Option<bool> {
        Some(self.slots.get(..n)?.iter().all(|&w| crate::slot::frame_of(w).is_some()))
    }

    pub const fn empty() -> Self {
        const EMPTY_HOLDER: MemHolder = MemHolder::empty();
        Self {
            slots: [crate::slot::EMPTY; MAX_MEMOBJ_PAGES],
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
            cow_shared: 0,
            view_of: 0,
            ident: 0,
            paged: None,
            purge: PurgeState::Held,
            out: 0,
            transit: 0,
            installing: [0; MAX_MEMOBJ_PAGES],
            booking_waited: false,
        }
    }
}

/// Bytes of metadata one region charges to its Domain.
const MEMOBJ_KMEM_BYTES: u64 = core::mem::size_of::<MemObj>() as u64;

const _: () = assert!(MAX_MEMOBJ_PAGES <= 64, "MemObj::cow_shared is one bit per page");

/// One lock, interrupts left on: nothing in interrupt context takes it (task
/// context, or a page-cache fault). An IRQ-context caller is what
/// `LOCKDEP_IRQ_INFERENCE` reports. On x86_64 a waiter also takes the TLB
/// shootdown IPI the holder's unmap sends with the lock held.
const EMPTY_MEMOBJ: MemObj = MemObj::empty();

struct MemObjTable {
    regions: ArrPtr<MemObjArray>,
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
    type Target = MemObjArray;
    fn deref(&self) -> &Self::Target {
        &self.regions
    }
}

impl core::ops::DerefMut for MemObjTable {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.regions
    }
}

type MemObjArray = [MemObj; MAX_MEMOBJS];

/// Headers, made once outside the lock from a cache whose pages are never returned
/// (a stale pointer can only meet another header). Built at boot ([`provision`]).
static MEMOBJ_ARRAY: OnceObj<MemObjArray> = OnceObj::new();

#[cfg(target_os = "none")]
static MEMOBJ_CACHE: crate::cache::Cache<MemObjArray> = crate::cache::Cache::retained();

#[cfg(target_os = "none")]
fn memobj_source() -> *mut MemObjArray { MEMOBJ_CACHE.alloc() }

#[cfg(not(target_os = "none"))]
fn memobj_source() -> *mut MemObjArray {
    struct Host(core::cell::UnsafeCell<core::mem::MaybeUninit<MemObjArray>>);
    // SAFETY: handed out once, by `OnceObj`.
    unsafe impl Sync for Host {}
    static HOST: Host = Host(core::cell::UnsafeCell::new(core::mem::MaybeUninit::uninit()));
    HOST.0.get().cast()
}

fn memobj_init(a: *mut MemObjArray) {
    for i in 0..MAX_MEMOBJS {
        // SAFETY: `a` is a whole, unused array; one element at a time keeps the stack small.
        unsafe { core::ptr::addr_of_mut!((*a)[i]).write(EMPTY_MEMOBJ) };
    }
}

struct MemObjCell(SpinLock<MemObjTable>);

impl MemObjCell {
    #[inline]
    #[track_caller]
    fn attach<G: core::ops::DerefMut<Target = MemObjTable>>(&self, mut g: G) -> G {
        if g.regions.is_null() {
            let p = MEMOBJ_ARRAY.peek();
            assert!(!p.is_null(), "memobj table: not provisioned");
            g.regions.set(p);
        }
        g
    }

    #[inline]
    #[track_caller]
    fn lock(&self) -> SpinLockGuard<'_, MemObjTable> {
        MEMOBJ_ARRAY.get_with(memobj_source, memobj_init);
        self.attach(self.0.lock())
    }

    #[cfg(test)]
    #[inline]
    #[track_caller]
    fn lock_irqsave(&self) -> azos_sync::IrqSaveGuard<'_, MemObjTable> {
        MEMOBJ_ARRAY.get_with(memobj_source, memobj_init);
        self.attach(self.0.lock_irqsave())
    }

    #[inline]
    #[track_caller]
    fn try_lock(&self) -> Option<SpinLockGuard<'_, MemObjTable>> {
        MEMOBJ_ARRAY.get_with(memobj_source, memobj_init);
        self.0.try_lock().map(|g| self.attach(g))
    }
}

static MEMOBJS: MemObjCell = MemObjCell(SpinLock::new(MemObjTable {
    regions: ArrPtr::null(),
    next_gen: [1u32; MAX_MEMOBJS],
    resolved: [[ResolveEntry::EMPTY; 2]; RESOLVE_WAYS],
    map_epoch: 0,
    contained: false,
}));

/// Make the headers now. Boot stops when the memory is not there.
/// With `MM_PRELOAD_CACHES` the cache is then sealed.
pub fn provision() -> bool {
    if MEMOBJ_ARRAY.get_with(memobj_source, memobj_init).is_null() { return false; }
    #[cfg(target_os = "none")]
    if crate::cache::PRELOAD { return MEMOBJ_CACHE.preload(1); }
    true
}

/// The headers' cache is filled and sealed.
#[cfg(target_os = "none")]
pub fn array_sealed() -> bool { MEMOBJ_CACHE.is_sealed() }

/// What the table needs from above `mm`: Domains, charge, the futex wake, and
/// the sweep of a slot whose generation wrapped. Installed once at boot ([`set_host`]).
pub trait Host: Sync {
    /// The Domain `tid` charges, `None` for a TID that names no live task.
    fn domain_of(&self, tid: u32) -> Option<u32>;
    /// Does the Domain of `tid` have a member besides it? Its references go with
    /// the last one.
    fn domain_shared(&self, tid: u32) -> bool;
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
    /// A live task of Domain `key` that reclaim leaves alone (`mem = "locked"`, or
    /// real-time). Asked of the holder, so a pin outlives the thread that took it.
    fn pins_memory(&self, key: u32) -> Option<u32>;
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

/// Register the [`UnmapHook`]. Without it a revoke records the window and removes no PTE.
pub fn set_unmap_hook(f: UnmapHook) {
    UNMAP_HOOK.set(f);
}

/// Forget the page-table hooks. Host tests; they are process-wide.
#[cfg(not(target_os = "none"))]
pub fn __clear_hooks_for_tests() {
    UNMAP_HOOK.clear_for_tests();
    PROTECT_HOOK.clear_for_tests();
    LEAF_CLEAR_HOOK.clear_for_tests();
    SHOOTDOWN_HOOK.clear_for_tests();
}

pub(crate) fn unmap_range(root: usize, va: usize, pages: usize) {
    if let Some(f) = UNMAP_HOOK.get() {
        f(root, va, pages);
    }
}

/// What clearing one leaf did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LeafClear {
    /// No leaf at the address: nothing to shoot down.
    Absent,
    /// The leaf went. Shoot `pages` from `va` after the table drops: a split run is named whole.
    Cleared { va: usize, pages: usize },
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

/// Set (`write == false`) or restore (`write == true`) write permission, then
/// shoot the range down. Returns how many leaves changed. Same rules as [`UnmapHook`].
pub type ProtectHook = fn(root: usize, va: usize, pages: usize, write: bool) -> usize;

azos_common::ro_hook! {
    static PROTECT_HOOK: ProtectHook;
}

/// Register the [`ProtectHook`]. Without it a protect records the change and changes no PTE.
pub fn set_protect_hook(f: ProtectHook) {
    PROTECT_HOOK.set(f);
}

pub(crate) fn protect_range(root: usize, va: usize, pages: usize, write: bool) -> usize {
    match PROTECT_HOOK.get() {
        Some(f) => f(root, va, pages, write),
        // No hook: report the whole range so the record still moves.
        None => pages,
    }
}

/// Most objects one Domain may own. Half the machine pool, so one task cannot take every slot.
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
/// `NoMem` for a full table, a quota, a budget or the allocator.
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

/// Charge `pages` frames and the metadata, all or nothing, before the table lock
/// (a refusal writes a decision record). `key == 0` is charged nothing.
fn charge_region(key: u32, pages: usize) -> bool {
    if key == 0 {
        return true;
    }
    if !host().charge(key, pages as u32) {
        return false;
    }
    if !host().meta_charge(key, MEMOBJ_KMEM_BYTES) {
        host().discharge(key, pages as u32);
        return false;
    }
    true
}

/// Return what [`charge_region`] took for a region that was never published.
fn uncharge_region(key: u32, pages: usize) {
    if key != 0 {
        host().discharge(key, pages as u32);
        host().meta_discharge(key, MEMOBJ_KMEM_BYTES);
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
        || (spec.attrs & ATTR_VOLATILE != 0 && spec.kind != MemKind::Anon)
        || (spec.attrs & ATTR_SWAPPABLE != 0
            && (spec.kind != MemKind::Anon || (spec.attrs & ATTR_VOLATILE != 0 && !cfg!(feature = "swappable-volatile-canary"))))
    {
        return Err(MemObjError::BadArg);
    }
    if !has_room(&MEMOBJS.lock(), owner_key) {
        return Err(MemObjError::NoMem);
    }

    let page = PAGE_BYTES;
    let mut pages = [0usize; MAX_MEMOBJ_PAGES];
    let key = charge_key_of(owner_task);
    if !charge_region(key, page_count) {
        return Err(MemObjError::NoMem);
    }
    let uncharge = || uncharge_region(key, page_count);

    match spec.kind {
        MemKind::Contig => match crate::pmm::alloc_contiguous(page_count) {
            Ok(base) => {
                for (i, p) in pages.iter_mut().enumerate().take(page_count) {
                    *p = base.as_usize() + i * page;
                }
            }
            Err(_) => {
                uncharge();
                return Err(MemObjError::NoMem);
            }
        },
        MemKind::Anon => {
            for i in 0..page_count {
                match crate::pmm::alloc_page() {
                    Ok(frame) => pages[i] = frame.as_usize(),
                    Err(_) => {
                        free_frames(&pages[..i]);
                        uncharge();
                        return Err(MemObjError::NoMem);
                    }
                }
            }
        }
        // [`memobj_create_paged`] is the constructor.
        MemKind::Paged => {
            uncharge();
            return Err(MemObjError::BadArg);
        }
    }

    let r = claim_slot(owner_key, &pages[..page_count], spec, key);
    if r.is_none() {
        // Claim refused after the pre-check: the pages were never published.
        free_frames(&pages[..page_count]);
        uncharge();
    }
    r.ok_or(MemObjError::NoMem)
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
    let mut pages = [0usize; MAX_MEMOBJ_PAGES];
    {
        let mut regions = MEMOBJS.lock();
        let i = live_index(&regions, r).ok()?;
        let o = &mut regions[i];
        let kernels = o.owner_key == MEMOBJ_KERNEL_OWNER || cfg!(feature = "memobj-kernel-view-any-owner-canary");
        if !kernels || o.kind != MemKind::Contig || count == 0 || first.checked_add(count)? > o.page_count {
            return None;
        }
        for (k, p) in pages.iter_mut().enumerate().take(count) {
            *p = o.frame(first + k)?;
        }
        acquire_locked(o, MEMOBJ_KERNEL_OWNER)?;
    }
    let view = claim_slot(MEMOBJ_KERNEL_OWNER, &pages[..count], &MemSpec::contig(perms, false), charge_key_of(MEMOBJ_KERNEL_OWNER));
    match view {
        Some(v) => MEMOBJS.lock()[LAYOUT.idx(v) as usize].view_of = r,
        None => memobj_frames_unpin(r),
    }
    view
}

/// Under quota, and a free slot that is not mid-sweep. Counted under the lock
/// that claims: a check before the lock would let two threads both pass.
fn has_room(regions: &MemObjTable, owner_key: u32) -> bool {
    owns_fewer_than_quota(regions, owner_key)
        && (0..MAX_MEMOBJS).any(|i| !regions[i].active && regions.next_gen[i] != 0)
}

/// Under [`MAX_MEMOBJS_PER_DOMAIN`]. The kernel owner has no quota.
fn owns_fewer_than_quota(regions: &MemObjTable, owner_key: u32) -> bool {
    owner_key == MEMOBJ_KERNEL_OWNER
        || regions.iter().filter(|r| r.active && r.owner_key == owner_key).count() < MAX_MEMOBJS_PER_DOMAIN
}

/// Return frames allocated but never published.
fn free_frames(pages: &[usize]) {
    for &p in pages {
        crate::pmm::free_page(crate::addr::PhysAddr::new(p));
    }
}

/// Publish already-zeroed `pages`. `None` leaves them owned by the caller.
fn claim_slot(owner_key: u32, pages: &[usize], spec: &MemSpec, charge_key: u32) -> Option<u32> {
    claim_slot_cow(owner_key, pages, spec, charge_key, 0, None)
}

/// [`claim_slot`] where bit `i` of `cow_shared` means page `i`'s frame is shared.
fn claim_slot_cow(
    owner_key: u32,
    pages: &[usize],
    spec: &MemSpec,
    charge_key: u32,
    cow_shared: u64,
    paged: Option<PagedState>,
) -> Option<u32> {
    // The second pass runs only after this call's own wrap sweep.
    for _ in 0..2 {
        let mut regions = MEMOBJS.lock();

        // `active` is set before the lock drops, so two creates cannot claim one slot.
        if !has_room(&regions, owner_key) {
            return None;
        }
        // `next_gen[i] != 0` skips a slot this call marked mid-sweep.
        let slot = (0..MAX_MEMOBJS).find(|&i| !regions[i].active && regions.next_gen[i] != 0)?;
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
        regions[slot].active = true;
        regions[slot].generation = gen;

        let region = &mut regions[slot];
        for (i, &pa) in pages.iter().enumerate() {
            if pa != 0 {
                region.set_frame(i, pa);
            }
        }
        region.page_count = pages.len();
        region.owner_key = owner_key;
        region.perms = spec.perms;
        region.kind = spec.kind;
        region.attrs = spec.attrs;
        region.device_visible = spec.device_visible;
        region.charge_key = charge_key;
        region.meta_key = charge_key;
        region.cow_shared = cow_shared;
        region.paged = paged;
        region.ident = LAYOUT.pack(slot as u32, gen);
        // The creator's reference is booked to it, so only its own release returns it.
        region.holders[0] = MemHolder { key: owner_key, refs: 1, ..MemHolder::empty() };

        return Some(LAYOUT.pack(slot as u32, gen));
    }
    None
}

/// Domain that created `shm_id`, or `None` if the slot is not active.
/// The index is a small integer a caller picks, so this is what stops a scan of the table.
pub fn memobj_owner(shm_id: u32) -> Option<u32> {
    if shm_id as usize >= MAX_MEMOBJS {
        return None;
    }
    let regions = MEMOBJS.lock();
    let region = &regions[shm_id as usize];
    if region.active { Some(region.owner_key) } else { None }
}

/// Packed reference of live region `shm_id`, or `None`. The value a `Cap<Shm>` stores.
pub fn memobj_ref(shm_id: u32) -> Option<u32> {
    if shm_id as usize >= MAX_MEMOBJS {
        return None;
    }
    let regions = MEMOBJS.lock();
    let region = &regions[shm_id as usize];
    if region.active { Some(LAYOUT.pack(shm_id, region.generation)) } else { None }
}

/// Slot of a packed reference. Caller holds the table lock.
/// `Stale` for a free slot, a reused slot, or a bare index (generation 0).
fn live_index(regions: &[MemObj; MAX_MEMOBJS], r: u32) -> Result<usize, MemObjError> {
    let i = LAYOUT.idx(r) as usize;
    let g = LAYOUT.gen(r);
    if g == 0 || i >= MAX_MEMOBJS || !regions[i].active || regions[i].generation != g {
        return Err(MemObjError::Cap(CapError::Stale));
    }
    Ok(i)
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

/// Take a reference for `tid`. Returns `(page_count, perms)`.
/// `Stale` if `r` does not name the live region; `Closed` if the holder table is full.
pub fn memobj_acquire_ref(tid: u32, r: u32) -> Result<(usize, MemPerms), MemObjError> {
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let key = holder_key(tid).ok_or(MemObjError::Closed)?;
    acquire_locked(&mut regions[i], key).ok_or(MemObjError::Closed)
}

/// Acquire body. Caller holds the table lock; `region` is active.
fn acquire_locked(region: &mut MemObj, key: u32) -> Option<(usize, MemPerms)> {
    let (idx, existing) = holder_slot(region, key)?;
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

/// Does `tid` already map `shm_id`? One VA per holder, so release can find it.
/// A second map would be an alias the refcount could free under.
pub fn memobj_has_mapping(tid: u32, shm_id: u32) -> bool {
    let Some(m) = Mapper::of(tid) else { return false };
    if shm_id as usize >= MAX_MEMOBJS {
        return false;
    }
    let regions = MEMOBJS.lock();
    let region = &regions[shm_id as usize];
    if !region.active {
        return false;
    }
    region.holders.iter().any(|h| m.maps(h))
}

/// [`memobj_has_mapping`] for a packed reference.
pub fn memobj_has_mapping_ref(tid: u32, r: u32) -> Result<bool, MemObjError> {
    let m = Mapper::of(tid).ok_or(MemObjError::Closed)?;
    let regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    Ok(regions[i].holders.iter().any(|h| m.maps(h)))
}

/// `tid`'s recorded mapping as `(va, pages)`, without clearing it. A fork asks this.
pub fn memobj_mapping_of_ref(tid: u32, r: u32) -> Result<Option<(usize, usize)>, MemObjError> {
    let m = Mapper::of(tid).ok_or(MemObjError::Closed)?;
    let regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    Ok(regions[i].holders.iter()
        .find(|h| m.maps(h))
        .map(|h| (h.map_va, h.map_pages)))
}

/// Record that `tid` mapped `r` at `va` for `pages` pages.
/// `Ok(false)` means the caller must undo the mapping: an unrecorded one lets
/// release free pages under a live PTE.
pub fn memobj_note_mapping_ref(
    tid: u32,
    r: u32,
    space: SpaceRef,
    va: usize,
    pages: usize,
    access: MapAccess,
) -> Result<bool, MemObjError> {
    memobj_note_mapping_at_ref(tid, r, space, va, 0, pages, access)
}

/// [`memobj_note_mapping_ref`] for pages `off..off + pages`: a file window starts inside the cache.
pub fn memobj_note_mapping_at_ref(
    tid: u32,
    r: u32,
    space: SpaceRef,
    va: usize,
    off: usize,
    pages: usize,
    access: MapAccess,
) -> Result<bool, MemObjError> {
    let key = holder_key(tid).ok_or(MemObjError::Closed)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    if va == 0 || pages == 0 {
        return Ok(false);
    }
    let access = MapAccess { write: access.write && !(regions.contained && regions[i].paged.is_some() && !cfg!(feature = "contain-booked-as-given-canary")), ..access };
    let noted = note_mapping_locked(&mut regions[i], key, space, va, off, pages, access);
    // A new mapping can fill a cached gap.
    // Canary `memobj-resolve-stale-canary`: it does not move the epoch.
    regions.map_epoch += u64::from(noted && !cfg!(feature = "memobj-resolve-stale-canary"));
    Ok(noted)
}

/// Begin a map: one hold refuses a write of shared frames and a second map (`Busy`),
/// copies frames into `pages`, and marks the holder building so a clone copies, a
/// break waits and a purge leaves the object. Install leaves unlocked; end with
/// [`memobj_map_commit_ref`] or [`memobj_map_abandon_ref`]. `Closed` if there is no reference or no frame.
pub fn memobj_map_begin_ref(tid: u32, r: u32, write: bool, pages: &mut [usize]) -> Result<(), MemObjError> {
    let key = holder_key(tid).ok_or(MemObjError::Closed)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let o = &mut regions[i];
    if o.purge == PurgeState::Purged {
        return Err(MemObjError::Purged);
    }
    if write && o.cow_shared != 0 {
        return Err(MemObjError::Busy);
    }
    let resident = o.all_resident(pages.len()).filter(|_| pages.len() <= o.page_count).ok_or(MemObjError::Closed)?;
    // A page that is out has no leaf: the first access restores it.
    if !resident && (o.attrs & ATTR_SWAPPABLE == 0 || cfg!(feature = "swap-map-needs-frames-canary")) {
        return Err(MemObjError::Closed);
    }
    for (k, slot) in pages.iter_mut().enumerate() {
        *slot = o.frame(k).unwrap_or(0);
    }
    let h = o.holders.iter_mut().find(|h| h.refs > 0 && h.key == key).ok_or(MemObjError::Closed)?;
    if h.map_va != 0 || h.building {
        return Err(MemObjError::Busy);
    }
    h.building = true;
    h.build_write = write;
    Ok(())
}

/// Book the leaves of [`memobj_map_begin_ref`]. `Ok(false)`: the holder lost its
/// references (revoke, MOVE); the caller removes the leaves and the pin waits for exit.
pub fn memobj_map_commit_ref(tid: u32, r: u32, space: SpaceRef, va: usize, pages: usize, access: MapAccess) -> Result<bool, MemObjError> {
    let key = holder_key(tid).ok_or(MemObjError::Closed)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    if !regions[i].holders.iter().any(|h| h.refs > 0 && h.key == key && h.building) {
        return Ok(false);
    }
    let noted = note_mapping_locked(&mut regions[i], key, space, va, 0, pages, access);
    regions.map_epoch += u64::from(noted && !cfg!(feature = "memobj-resolve-stale-canary"));
    drop(regions);
    booking_ended(r);
    Ok(noted)
}

/// The holder's leaves are no longer in flight. A fault that saw [`ObjLook::Wait`]
/// looks again; the wake runs only if one waited. Table unlocked.
///
/// Canary `booking-wake-skipped-canary`: nobody is woken.
fn booking_ended(r: u32) {
    let waited = {
        let mut regions = MEMOBJS.lock();
        live_index(&regions, r).is_ok_and(|i| core::mem::take(&mut regions[i].booking_waited))
    };
    if waited && !cfg!(feature = "booking-wake-skipped-canary") {
        crate::pager::store_ended();
    }
}

/// The map of [`memobj_map_begin_ref`] will not be booked and may have left
/// leaves it cannot name: the holder's reference stays pinned until its exit.
pub fn memobj_map_abandon_ref(tid: u32, r: u32) {
    let Some(key) = holder_key(tid) else { return };
    let mut regions = MEMOBJS.lock();
    if let Ok(i) = live_index(&regions, r) {
        if let Some(h) = regions[i].holders.iter_mut().find(|h| h.refs > 0 && h.key == key) {
            h.pinned = true;
            h.building = false;
        }
    }
    drop(regions);
    booking_ended(r);
}

/// [`memobj_take_mapping_ref`] for a caller that removes the leaves after this
/// hold: they stay counted until [`memobj_unmap_end_ref`].
pub fn memobj_unmap_begin_ref(tid: u32, r: u32) -> Result<Option<(usize, usize)>, MemObjError> {
    let m = Mapper::of(tid).ok_or(MemObjError::Closed)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let region = &mut regions[i];
    let write = region.holders.iter().any(|h| m.maps(h) && h.map_write);
    let taken = take_mapping_locked(region, m);
    if taken.is_some() {
        if let Some(h) = region.holders.iter_mut().find(|h| h.refs > 0 && h.key == m.key) {
            h.building = true;
            h.build_write = write;
        }
    }
    Ok(taken)
}

/// A fork child's page table, as [`memobj_inherit_ref`] uses it: the parent's
/// leaves for the mapping are copied in, read back and given their access
/// there. `leaf` and `set_write` run under the object table's lock, as a
/// protect's leaf rewrite does.
pub trait ChildLeaves {
    /// Copy the parent's leaves; `false` (none left behind) when they could not be.
    fn copy(&mut self) -> bool;
    /// The frame the leaf at `va` names and whether it is writable.
    fn leaf(&self, va: usize) -> Option<(usize, bool)>;
    /// Give every leaf of the mapping the write permission `write`, or take it away.
    fn set_write(&mut self, write: bool);
    /// Remove every leaf of the mapping.
    fn remove(&mut self);
}

/// Give `child` `parent`'s mapping of `r` at `va` for `pages` in `root`.
/// The child is building, with writable leaves, until booked, so a clone copies,
/// a break waits and a release is refused. Booking copies the parent's access
/// and checks every leaf names the object's frame. `Closed`: no mapping, no
/// child reference, or a foreign leaf. `Busy`: the child already maps or builds,
/// or the access is writable over frames a clone shares. `NoMem`: the copy failed.
/// On error nothing is booked and no leaf is left.
pub fn memobj_inherit_ref(
    parent: u32,
    child: u32,
    r: u32,
    space: SpaceRef,
    va: usize,
    pages: usize,
    leaves: &mut impl ChildLeaves,
) -> Result<MapAccess, MemObjError> {
    let (Some(parent), Some(child)) = (Mapper::of(parent), holder_key(child)) else {
        return Err(MemObjError::Closed);
    };
    inherit_begin(parent, child, r, va, pages)?;
    if !leaves.copy() {
        unmap_end_key(child, r);
        return Err(MemObjError::NoMem);
    }
    inherit_commit(parent, child, r, space, va, pages, leaves).inspect(|_| booking_ended(r)).inspect_err(|_| {
        leaves.remove();
        unmap_end_key(child, r);
    })
}

fn inherit_begin(parent: Mapper, child: u32, r: u32, va: usize, pages: usize) -> Result<(), MemObjError> {
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let o = &mut regions[i];
    if !o.holders.iter().any(|h| parent.maps(h) && h.map_va == va && h.map_pages == pages) {
        return Err(MemObjError::Closed);
    }
    let h = o.holders.iter_mut().find(|h| h.refs > 0 && h.key == child).ok_or(MemObjError::Closed)?;
    if h.map_va != 0 || h.building {
        return Err(MemObjError::Busy);
    }
    h.building = true;
    // Canary `memobj-inherit-unmarked-canary`: the copied leaves count as read-only.
    h.build_write = !cfg!(feature = "memobj-inherit-unmarked-canary");
    Ok(())
}

fn inherit_commit(
    parent: Mapper,
    child: u32,
    r: u32,
    space: SpaceRef,
    va: usize,
    pages: usize,
    leaves: &mut impl ChildLeaves,
) -> Result<MapAccess, MemObjError> {
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let o = &mut regions[i];
    if !o.holders.iter().any(|h| h.refs > 0 && h.key == child && h.building && h.map_va == 0) {
        return Err(MemObjError::Closed);
    }
    let (mut access, off) = o
        .holders
        .iter()
        .find(|h| parent.maps(h) && h.map_va == va && h.map_pages == pages)
        .map(|h| (MapAccess { write: h.map_write, max_write: h.map_max_write }, h.map_off))
        .ok_or(MemObjError::Closed)?;
    if access.write && o.cow_shared != 0 {
        return Err(MemObjError::Busy);
    }
    let page = PAGE_BYTES;
    if off.checked_add(pages).is_none_or(|end| end > o.page_count) || pages > MAX_MEMOBJ_PAGES {
        return Err(MemObjError::Closed);
    }
    // A swappable object may have pages with no leaf (out, or restored by
    // another mapper): the child faults them in. A leaf that is there names the
    // object's frame.
    let sparse = o.attrs & ATTR_SWAPPABLE != 0 && !cfg!(feature = "swap-inherit-dense-canary");
    if (0..pages).any(|k| match leaves.leaf(va + k * page) {
        Some((f, _)) => Some(f) != o.frame(off + k),
        None => !sparse,
    }) {
        return Err(MemObjError::Closed);
    }
    leaves.set_write(access.write);
    // A frame that refuses write (code, a frame the kernel shares) leaves the
    // child read-only, as its record then says.
    if access.write && !leaves_agree(leaves, va, pages, true, sparse) {
        access.write = false;
        leaves.set_write(false);
    }
    if !leaves_agree(leaves, va, pages, access.write, sparse) || !note_mapping_locked(o, child, space, va, off, pages, access) {
        return Err(MemObjError::Closed);
    }
    regions.map_epoch += u64::from(!cfg!(feature = "memobj-resolve-stale-canary"));
    Ok(access)
}

/// Is every leaf of the mapping at `va` with write permission `write`, and
/// (unless `sparse`) present?
fn leaves_agree(leaves: &impl ChildLeaves, va: usize, pages: usize, write: bool, sparse: bool) -> bool {
    (0..pages).all(|k| leaves.leaf(va + k * azos_arch::PAGE_SIZE).map_or(sparse, |(_, w)| w == write))
}

/// The leaves of [`memobj_unmap_begin_ref`] are gone, on every hart.
pub fn memobj_unmap_end_ref(tid: u32, r: u32) {
    if let Some(key) = holder_key(tid) {
        unmap_end_key(key, r)
    }
}

fn unmap_end_key(key: u32, r: u32) {
    let mut regions = MEMOBJS.lock();
    if let Ok(i) = live_index(&regions, r) {
        if let Some(h) = regions[i].holders.iter_mut().find(|h| h.refs > 0 && h.key == key) {
            h.building = false;
        }
    }
    drop(regions);
    booking_ended(r);
}

/// The access a recorded mapping has and the most it may be given back
/// ([`MemHolder::map_write`], [`MemHolder::map_max_write`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MapAccess {
    pub write: bool,
    pub max_write: bool,
}

impl MapAccess {
    /// Writable now, and may stay so.
    pub const RW: MapAccess = MapAccess { write: true, max_write: true };
    /// Read-only, and may not be made writable.
    pub const RO: MapAccess = MapAccess { write: false, max_write: false };
}

/// Clear and return `tid`'s recorded mapping of `shm_id` as `(va, pages)`.
/// Call this before `memobj_release` and unmap the range: a reference dropped
/// while the dropper still has PTEs would return pages to the PMM under a live mapping.
pub fn memobj_take_mapping(tid: u32, shm_id: u32) -> Option<(usize, usize)> {
    let m = Mapper::of(tid)?;
    if shm_id as usize >= MAX_MEMOBJS {
        return None;
    }
    let mut regions = MEMOBJS.lock();
    let region = &mut regions[shm_id as usize];
    if !region.active {
        return None;
    }
    // A map or unmap the exiting task left in flight has no address space to
    // finish in: nothing remains that the marker protects.
    if let Some(h) = region.holders.iter_mut().find(|h| h.refs > 0 && h.key == m.key) {
        h.building = false;
    }
    take_mapping_locked(region, m)
}

/// [`memobj_take_mapping`] through a packed reference.
pub fn memobj_take_mapping_ref(tid: u32, r: u32) -> Result<Option<(usize, usize)>, MemObjError> {
    let m = Mapper::of(tid).ok_or(MemObjError::Closed)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    Ok(take_mapping_locked(&mut regions[i], m))
}

const PAGE_BYTES: usize = azos_arch::PAGE_SIZE;

/// The region `tid` maps at `va`: `(packed reference, byte offset)`, or `None`
/// when nothing covers it or the kernel may not read the page (Paged and not
/// cached, or [`ATTR_NO_KERNEL_MAP`]). The futex key is (region, offset). No
/// address comes out: the lock drops on return. A repeated ask hits
/// [`MemObjTable::resolved`].
pub fn memobj_resolve_mapped(tid: u32, va: usize) -> Option<(u32, usize)> {
    let m = Mapper::of(tid)?;
    let mut regions = MEMOBJS.lock();
    hold_canary();
    let w = resolve_mapped_locked(&mut regions, m, va)?;
    Some((LAYOUT.pack(w.idx as u32, regions[w.idx].generation), w.off))
}

/// Run `f` on the aligned word `tid` maps at `va`, table locked across `f`.
/// `None` if `va` is misaligned, names no word, or `write` meets a read-only
/// mapping, a read-only object, or a frame a clone shares (that write skips COW).
/// `f` is one atomic and must not take this lock or run under the futex table.
/// Frames return only under this lock. `Err(WordBusy::PageOut)`: the page is out.
pub fn memobj_with_mapped_word<R>(
    tid: u32, va: usize, write: bool, f: impl FnOnce(u32, usize, &AtomicU32) -> R,
) -> Result<Option<R>, WordBusy> {
    let Some(m) = Mapper::of(tid) else { return Ok(None) };
    if va % 4 != 0 {
        return Ok(None);
    }
    with_mapped_word_locked(MEMOBJS.lock(), m, va, write, f)
}

/// Why a shm word cannot be read now. Drop what you hold, settle, and look again.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WordBusy {
    /// The region table is held by someone else ([`memobj_try_with_mapped_word`]).
    Table,
    /// The word's page is out: it belongs to a swappable object whose page the
    /// storm took.
    PageOut,
}

/// [`memobj_with_mapped_word`] that never spins: the caller holds the futex table.
/// `Err`: drop it, settle as [`WordBusy`] says, start over.
///
/// Canary `memobj-word-spin-canary`: spins, deadlocking an interrupt that wakes a futex.
pub fn memobj_try_with_mapped_word<R>(
    tid: u32, va: usize, write: bool, f: impl FnOnce(u32, usize, &AtomicU32) -> R,
) -> Result<Option<R>, WordBusy> {
    let Some(m) = Mapper::of(tid) else { return Ok(None) };
    if va % 4 != 0 {
        return Ok(None);
    }
    let regions = if cfg!(feature = "memobj-word-spin-canary") {
        MEMOBJS.lock()
    } else {
        MEMOBJS.try_lock().ok_or(WordBusy::Table)?
    };
    with_mapped_word_locked(regions, m, va, write, f)
}

/// Until the holder that made a [`memobj_try_with_mapped_word`] answer
/// [`WordBusy::Table`] has let go. No lock held.
pub fn memobj_wait_unlocked() {
    drop(MEMOBJS.lock());
}

fn with_mapped_word_locked<R>(
    mut regions: SpinLockGuard<'_, MemObjTable>, m: Mapper, va: usize, write: bool,
    f: impl FnOnce(u32, usize, &AtomicU32) -> R,
) -> Result<Option<R>, WordBusy> {
    hold_canary();
    let Some(w) = resolve_mapped_locked(&mut regions, m, va) else { return Ok(None) };
    let region = &regions[w.idx];
    // A page that is out has no word to read.
    let Some(phys) = w.phys else { return Err(WordBusy::PageOut) };
    if write
        && (!region.holders[w.holder].map_write
            || region.perms != MemPerms::ReadWrite
            || region.cow_shared & (1u64 << w.page) != 0)
    {
        return Ok(None);
    }
    let packed = LAYOUT.pack(w.idx as u32, region.generation);
    // SAFETY: a 4-aligned word of a frame of a live region, which cannot be
    // freed while the guard is held (see the doc); the direct map of a RAM
    // frame is valid for an atomic 32-bit access.
    let word = unsafe { &*(crate::addr::phys_to_virt(phys) as *const AtomicU32) };
    // Canary `memobj-word-unlocked-canary`: the word is used with the table
    // unlocked, as the futex paths did with the frame they had resolved.
    let held = if cfg!(feature = "memobj-word-unlocked-canary") {
        drop(regions);
        None
    } else {
        Some(regions)
    };
    #[cfg(not(target_os = "none"))]
    {
        let h = *WORD_HOOK.lock();
        if let Some(h) = h {
            h(phys);
        }
    }
    let out = f(packed, w.off, word);
    drop(held);
    Ok(Some(out))
}

/// Canary `memobj-hold-canary` (the `scale` vsbench lanes): the futex
/// lookups hold the table a few thousand spins longer, so futex calls on
/// several harts queue on it. Nothing without the feature.
#[inline(always)]
fn hold_canary() {
    if cfg!(feature = "memobj-hold-canary") {
        for i in 0..4000u32 {
            core::hint::black_box(i);
        }
    }
}

/// Host suites only: called with the frame address between the lookup of a
/// word in [`memobj_with_mapped_word`] and `f` (`futex_shm_race.rs` parks a
/// futex there).
#[cfg(not(target_os = "none"))]
static WORD_HOOK: SpinLock<Option<fn(usize)>> = SpinLock::new(None);

/// Host suites only: install or remove [`WORD_HOOK`].
#[cfg(not(target_os = "none"))]
pub fn shim_set_word_hook(hook: Option<fn(usize)>) {
    *WORD_HOOK.lock() = hook;
}

/// A word [`resolve_mapped_locked`] found: region index, holder index, byte
/// offset into the region, page index (masked) and the word's physical
/// address. Valid only while the table lock that found it is held.
struct MappedWord {
    idx: usize,
    holder: usize,
    off: usize,
    page: usize,
    /// The word's physical address; `None` while its page is out.
    phys: Option<usize>,
}

/// [`memobj_resolve_mapped`] under the lock: from one of `tid`'s two cache
/// entries when it answers for `va`, else by a scan that refills the entry of
/// the answer's kind.
fn resolve_mapped_locked(t: &mut MemObjTable, m: Mapper, va: usize) -> Option<MappedWord> {
    let key = m.key;
    let slot = key as usize % RESOLVE_WAYS;
    for e in &t.resolved[slot] {
        if e.key != key || e.root != m.root || va < e.lo || va >= e.hi {
            continue;
        }
        match e.hit {
            None if e.epoch == t.map_epoch => return None,
            None => {}
            Some((i, h)) => {
                if let Ok(w) = mapped_word_locked(&t.regions[i as usize], i as usize, h as usize, m, va) {
                    return w;
                }
            }
        }
    }
    let page = azos_arch::PAGE_SIZE;
    // The gap around `va`, cut at every range `tid` has recorded.
    let (mut lo, mut hi) = (0usize, usize::MAX);
    let mut found = None;
    let mut ineligible = false;
    for (i, region) in t.regions.iter().enumerate() {
        for (h, hd) in region.holders.iter().enumerate() {
            if hd.key != key || hd.map_va == 0 || (m.root != 0 && hd.root() != m.root) {
                continue;
            }
            let end = hd.map_va.saturating_add(hd.map_pages.saturating_mul(page));
            if va < hd.map_va {
                hi = hi.min(hd.map_va);
            } else if va >= end {
                lo = lo.max(end);
            } else if region.active && hd.refs > 0 && region.attrs & ATTR_NO_KERNEL_MAP == 0 {
                found = Some((i, h, end));
            } else {
                // The word is the kernel's to leave alone: no entry.
                ineligible = true;
            }
        }
    }
    let epoch = t.map_epoch;
    match found {
        Some((i, h, end)) => {
            let lo = t.regions[i].holders[h].map_va;
            t.resolved[slot][HIT] = ResolveEntry { key, root: m.root, epoch, lo, hi: end, hit: Some((i as u16, h as u8)) };
            mapped_word_locked(&t.regions[i], i, h, m, va).ok().flatten()
        }
        None => {
            if !ineligible {
                t.resolved[slot][GAP] = ResolveEntry { key, root: m.root, epoch, lo, hi, hit: None };
            }
            None
        }
    }
}

/// The word at `va` through holder `h` of region `region` (index `i`):
/// `Err` when that holder no longer records a live mapping of `tid` that
/// covers `va` (the caller scans), `Ok(None)` when it does but names no word
/// (past a shrunk object's last page, or a Paged page out of the cache).
fn mapped_word_locked(region: &MemObj, i: usize, h: usize, m: Mapper, va: usize) -> Result<Option<MappedWord>, ()> {
    let page = azos_arch::PAGE_SIZE;
    let hd = &region.holders[h];
    // The word is read and written by the kernel through the direct map.
    if !region.active || region.attrs & ATTR_NO_KERNEL_MAP != 0 || !m.maps(hd) {
        return Err(());
    }
    let span = (hd.map_off + hd.map_pages).min(region.page_count) * page;
    if va < hd.map_va || va - hd.map_va >= hd.map_pages * page {
        return Err(());
    }
    let off = hd.map_off * page + (va - hd.map_va);
    if off >= span {
        return Ok(None);
    }
    // `va` is the caller's (a futex or notify a0): the page index is masked
    // after the check (Spectre v1, `azos_limits::nospec`).
    let pg = azos_limits::nospec::array_index_nospec(off / page, span / page);
    // A Paged page that is not in the cache names no word. A swappable page
    // that is out names its (object, offset) all the same, with no frame to
    // read it through.
    let Some(frame) = region.frame(pg) else {
        // Canary `swap-word-away-canary`: it names no word, as a Paged page's.
        let away = region.attrs & ATTR_SWAPPABLE != 0
            && (region.out | region.transit) & (1u64 << pg) != 0
            && !cfg!(feature = "swap-word-away-canary");
        return Ok(away.then_some(MappedWord { idx: i, holder: h, off, page: pg, phys: None }));
    };
    Ok(Some(MappedWord { idx: i, holder: h, off, page: pg, phys: Some(frame + off % page) }))
}

/// The physical address of page `page_idx` of the region a packed reference
/// names: `Ok(None)` past the region's last page, and for a page of a Paged
/// object that is not in the cache (it has no frame: a map must not install
/// address 0; [`memobj_paged_frame_mapped_ref`] brings it in).
pub fn memobj_page_phys_ref(r: u32, page_idx: usize) -> Result<Option<usize>, MemObjError> {
    let regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let region = &regions[i];
    Ok(if page_idx < region.page_count { region.frame(page_idx) } else { None })
}

/// [`memobj_page_phys_ref`] for the KERNEL's own access to the page through
/// the direct map (a robust-list sweep, a doorbell word): `Ok(None)` past the
/// object and for an object with [`ATTR_NO_KERNEL_MAP`], whose frames only a
/// user mapping may reach.
pub fn memobj_kernel_page_phys_ref(r: u32, page_idx: usize) -> Result<Option<usize>, MemObjError> {
    let regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let region = &regions[i];
    Ok(if page_idx < region.page_count && region.attrs & KERNEL_BLIND == 0 {
        region.frame(page_idx)
    } else {
        None
    })
}

/// Run `f` on the 32-bit word at byte `offset`, table locked across `f`.
/// `Ok(None)` past the last page or for a word the kernel may not read.
/// The lock pins the page (`drop_refs_locked`). `f` must be short and must not
/// take this lock. The offset splits on `azos_arch::PAGE_SIZE`: a fixed 4096
/// reads a later frame on a 16/64 KiB build. The caller checks 4-alignment.
pub fn memobj_with_word_ref<R>(
    r: u32,
    offset: usize,
    f: impl FnOnce(&AtomicU32) -> R,
) -> Result<Option<R>, MemObjError> {
    let page_size = azos_arch::PAGE_SIZE;
    let regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let region = &regions[i];
    let page = offset / page_size;
    // `None` for an object the kernel does not map, as for an offset past it:
    // there is no word the kernel may read.
    // Canary `memobj-no-kernel-map-canary`: the attribute is not consulted.
    let hidden = region.attrs & KERNEL_BLIND != 0 && !cfg!(feature = "memobj-no-kernel-map-canary");
    if page >= region.page_count || offset % 4 != 0 || hidden {
        return Ok(None);
    }
    // `offset` is the caller's (`OP_NOTIFY_WAIT`'s SQE): the page index is
    // masked after the check (Spectre v1, `azos_limits::nospec`), as in
    // `memobj_resolve_mapped`.
    let page = azos_limits::nospec::array_index_nospec(page, region.page_count);
    // A Paged page that is not in the cache has no word to read.
    let Some(frame) = region.frame(page) else {
        return Ok(None);
    };
    let va = crate::addr::phys_to_virt(frame) + offset % page_size;
    // SAFETY: a 4-aligned word inside a live page of the region, which cannot
    // be freed while this guard is held (see the doc).
    let word = unsafe { &*(va as *const AtomicU32) };
    let out = f(word);
    drop(regions);
    Ok(Some(out))
}

/// Run `f` on the kernel address of the first `bytes`, table locked across `f`.
/// `Ok(None)` when the span is not one direct-map piece (too long,
/// `ATTR_NO_KERNEL_MAP`, read-only, `cow_shared`, or frames not contiguous).
/// `Err` when stale. No address outlives the call. `f` must be short and must
/// not take this lock.
pub fn memobj_with_span_ref<R>(r: u32, bytes: usize, f: impl FnOnce(usize) -> R) -> Result<Option<R>, MemObjError> {
    let page = azos_arch::PAGE_SIZE;
    let regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let region = &regions[i];
    let pages = bytes.div_ceil(page);
    let hidden = region.attrs & KERNEL_BLIND != 0 && !cfg!(feature = "memobj-no-kernel-map-canary");
    let shared_mask = all_pages(pages);
    if bytes == 0
        || pages > region.page_count
        || hidden
        || region.perms != MemPerms::ReadWrite
        || region.cow_shared & shared_mask != 0
    {
        return Ok(None);
    }
    // No first frame: a purged object has none.
    let Some(first) = region.frame(0) else { return Ok(None) };
    if (0..pages).any(|k| region.frame(k) != Some(first + k * page)) {
        return Ok(None);
    }
    let out = f(crate::addr::phys_to_virt(first));
    drop(regions);
    Ok(Some(out))
}

/// Kernel hold on the first `bytes`, so a copy can run outside the table lock.
/// Each page's direct-map address goes to `out`; the kernel reference keeps the
/// frames ([`memobj_frames_unpin`] gives it back) and blocks a purge. `Ok(None)`
/// when the kernel must not write: too long, hidden, read-only, `cow_shared`,
/// `Paged`, or a page with no frame.
pub fn memobj_write_pin(r: u32, bytes: usize, out: &mut [usize]) -> Result<Option<usize>, MemObjError> {
    let page = azos_arch::PAGE_SIZE;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let region = &mut regions[i];
    let pages = bytes.div_ceil(page);
    let hidden = region.attrs & ATTR_NO_KERNEL_MAP != 0 && !cfg!(feature = "memobj-no-kernel-map-canary");
    let shared_mask = all_pages(pages);
    if bytes == 0
        || pages > region.page_count
        || pages > out.len()
        || hidden
        || region.kind == MemKind::Paged
        || region.perms != MemPerms::ReadWrite
        || region.cow_shared & shared_mask != 0
        || region.all_resident(pages) != Some(true)
    {
        return Ok(None);
    }
    acquire_locked(region, MEMOBJ_KERNEL_OWNER).ok_or(MemObjError::Closed)?;
    for (k, slot) in out[..pages].iter_mut().enumerate() {
        #[cfg(not(feature = "memobj-write-first-frame-canary"))]
        let pa = region.frame(k).unwrap_or(0);
        #[cfg(feature = "memobj-write-first-frame-canary")]
        let pa = region.frame(0).unwrap_or(0) + k * page;
        *slot = crate::addr::phys_to_virt(pa);
    }
    Ok(Some(pages))
}

/// Swap two pages' frames of the object `r`, so a host test has an object whose
/// frames are not in order.
pub fn __memobj_swap_pages_for_tests(r: u32, a: usize, b: usize) {
    let mut regions = MEMOBJS.lock();
    if let Ok(i) = live_index(&regions, r) {
        regions[i].slots.swap(a, b);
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

/// Pin `tid`'s references on the region a packed reference names
/// ([`MemHolder::pinned`]): for `SYS_MO_MAP` when a map fails after its
/// reference was taken, which may leave PTEs no record names. From then on the
/// typed release keeps one of `tid`'s references; the exit gives it back.
/// `Ok(false)` if `tid` holds no reference; `Stale` as the other forms.
pub fn memobj_pin_ref(tid: u32, r: u32) -> Result<bool, MemObjError> {
    let key = holder_key(tid).ok_or(MemObjError::Closed)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    match regions[i].holders.iter_mut().find(|h| h.refs > 0 && h.key == key) {
        Some(h) => {
            h.pinned = true;
            Ok(true)
        }
        None => Ok(false),
    }
}

/// Drop one reference `tid` holds. `true` if one was dropped.
/// A caller that holds none is refused, and so is one that still has a mapping:
/// either would free frames under live PTEs. Unmap first ([`memobj_take_mapping`]).
/// Frames go back only with the last reference.
pub fn memobj_release(tid: u32, shm_id: u32) -> bool {
    let Some(key) = holder_key(tid) else { return false };
    if shm_id as usize >= MAX_MEMOBJS {
        return false;
    }
    let mut regions = MEMOBJS.lock();
    let region = &mut regions[shm_id as usize];
    if !region.active {
        return false;
    }
    let freed = release_locked(region, key);
    drop(regions);
    freed.map(Reclaim::free).is_some()
}

/// [`memobj_release`] for a packed reference. `Stale` if it does not name the region;
/// `Closed` if no reference was dropped.
pub fn memobj_release_ref(tid: u32, r: u32) -> Result<(), MemObjError> {
    let key = holder_key(tid).ok_or(MemObjError::Closed)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let freed = release_locked(&mut regions[i], key);
    drop(regions);
    freed.map(Reclaim::free).ok_or(MemObjError::Closed)
}

/// Release body. Caller holds the lock. `None` if nothing was dropped, else frames
/// to free after the lock ([`Reclaim`]).
fn release_locked(region: &mut MemObj, key: u32) -> Option<Reclaim> {
    let mut found: Option<usize> = None;
    for i in 0..MAX_MEMOBJ_HOLDERS {
        let h = &region.holders[i];
        if h.refs > 0 && h.key == key {
            // Refuse while this holder still has PTEs into the region.
            if h.reaches_frames() {
                return None;
            }
            found = Some(i);
            break;
        }
    }
    Some(drop_refs_locked(region, found?, 1))
}

/// Return every reference `tid` holds, except one a failed map pinned.
/// `Stale` if `r` does not name the region; `Closed` if nothing was returned
/// (no reference, a mapping still recorded, or only the pin).
/// One `Cap<Shm>` names every reference on the holder, and the typed release
/// revokes it, so leaving any would pin the slot until exit. Other holders stay.
pub fn memobj_release_holder_ref(tid: u32, r: u32) -> Result<(), MemObjError> {
    let key = holder_key(tid).ok_or(MemObjError::Closed)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let freed = release_holder_locked(&mut regions[i], key);
    drop(regions);
    freed.map(Reclaim::free).ok_or(MemObjError::Closed)
}

/// [`memobj_release_holder_ref`] body. Caller holds the lock. `None` if nothing returned.
fn release_holder_locked(region: &mut MemObj, key: u32) -> Option<Reclaim> {
    let idx = (0..MAX_MEMOBJ_HOLDERS).find(|&i| region.holders[i].refs > 0 && region.holders[i].key == key)?;
    let holder = region.holders[idx];
    // Still has PTEs: same refusal as `release_locked`.
    if holder.reaches_frames() {
        return None;
    }

    let n = if holder.pinned { holder.refs - 1 } else { holder.refs };
    if n == 0 {
        return None;
    }
    Some(drop_refs_locked(region, idx, n))
}

/// Take `n` references off holder `idx` (`n` ≤ its `refs`). When none remain,
/// the slot is cleared and the frames are returned for the caller to free after the lock.
fn drop_refs_locked(region: &mut MemObj, idx: usize, n: u32) -> Reclaim {
    let mut freed = Reclaim::new();
    // `saturating_sub`: an underflow here would abort the board.
    region.holders[idx].refs = region.holders[idx].refs.saturating_sub(n);
    if region.holders[idx].refs == 0 {
        // The generation stays: the region is still live for its other
        // holders, and their capabilities must keep resolving.
        region.holders[idx] = MemHolder::empty();
    }

    if total_refs(region) == 0 {
        // Last reference — and, by the callers' refusal of a holder with a
        // recorded mapping, no holder can still have one, so freeing the
        // frames is safe. `empty()` clears the generation, so every capability
        // naming this region is stale from here on, whichever table holds it.
        // A frame a clone still shares (`cow_shared`) goes back only when the
        // last sharer lets go of it.
        if region.view_of == 0 {
            for i in 0..region.page_count {
                freed.take(region, i);
            }
        }
        freed.unpin = region.view_of;
        // Given back to the Domain that holds the charge, from whichever task
        // drops the last reference (the budget is atomic).
        // A page that is out gave its charge back when it left. Canary
        // `swap-discharge-all-canary`: it is given back twice.
        if region.charge_key != 0 {
            let resident = if cfg!(feature = "swap-discharge-all-canary") { 0 } else { region.out.count_ones() };
            host().discharge(region.charge_key, region.page_count as u32 - resident);
        }
        if region.meta_key != 0 {
            host().meta_discharge(region.meta_key, MEMOBJ_KMEM_BYTES);
        }
        if region.out | region.transit != 0 {
            freed.forget = region.ident;
        }
        *region = MemObj::empty();
    }
    freed
}

/// Frames taken out of objects, freed by [`Reclaim::free`] after the table lock.
/// The free is most of a release, so it stays out of the locked section. A frame
/// here is named by no object and no PTE. At most [`MAX_MEMOBJ_PAGES`] per value;
/// a larger free (page-cache reclaim) goes in rounds.
#[must_use = "the frames go back to the allocator only through Reclaim::free, after the table lock"]
struct Reclaim {
    frames: [usize; MAX_MEMOBJ_PAGES],
    /// Bit `k`: `frames[k]` is shared with a clone (`cow_shared`); the last
    /// sharer frees it.
    shared: u64,
    n: usize,
    /// The object whose pages are in the compressed pool, which ended: their
    /// entries go with it. 0: none.
    forget: u32,
    /// A view's parent, whose kernel reference goes back after the lock. 0: none.
    unpin: u32,
}

impl Reclaim {
    const fn new() -> Self {
        Self { frames: [0; MAX_MEMOBJ_PAGES], shared: 0, n: 0, forget: 0, unpin: 0 }
    }

    fn is_full(&self) -> bool {
        self.n == MAX_MEMOBJ_PAGES
    }

    /// Take page `i`'s frame out of `region` (table lock held): the page slot
    /// is cleared, the frame is this value's. A page with no frame is skipped.
    fn take(&mut self, region: &mut MemObj, i: usize) {
        let Some(p) = region.frame(i) else {
            return;
        };
        assert!(!self.is_full(), "memobj: reclaim batch overrun");
        if region.cow_shared & (1u64 << i) != 0 {
            self.shared |= 1u64 << self.n;
        }
        self.frames[self.n] = p;
        self.n += 1;
        region.clear_frame(i);
        region.cow_shared &= !(1u64 << i);
    }

    /// Give every frame back to the allocator, unless a clone still shares
    /// it. With the table lock dropped.
    fn free(self) {
        if self.forget != 0 && !cfg!(feature = "swap-forget-skipped-canary") {
            crate::pager::forget_object(pool_container(self.forget));
        }
        for (k, &p) in self.frames[..self.n].iter().enumerate() {
            if self.shared & (1u64 << k) == 0 || crate::cow::page_decref(p) {
                crate::pmm::free_page(crate::addr::PhysAddr::new(p));
            }
        }
        if self.unpin != 0 {
            memobj_frames_unpin(self.unpin);
        }
    }
}

/// Exit of `tid`, while its address space is still whole.
/// If this exit ends the space, every mapping record in it is forgotten with no
/// unmap: a record naming the freed root would be walked by a later revoke.
/// References go with the Domain's last member; a record they still carry names
/// another member's live space and is unmapped first.
pub fn memobj_release_all(tid: u32) {
    let Some(key) = holder_key(tid) else { return };
    let root = host().space_root(tid);
    // Canary `memobj-space-kept-at-exit-canary`: a shared Domain's member
    // leaves its records naming the space it is about to free.
    if root != 0 && host().exit_ends_space(tid) && !cfg!(feature = "memobj-space-kept-at-exit-canary") {
        forget_space(key, root);
    }
    // A Domain's references go with its last member, never with a thread's
    // exit. Canary `memobj-release-at-thread-exit-canary`: every exit gives
    // them back.
    if host().domain_shared(tid) && !cfg!(feature = "memobj-release-at-thread-exit-canary") {
        return;
    }
    // Pipe ends go first: peers must see EOF the moment the Domain is gone.
    pipe_drop_all(key, tid);
    // One look for the regions that exist. One created after it is not this task's.
    let mut live = [false; MAX_MEMOBJS];
    {
        let regions = MEMOBJS.lock();
        for (l, r) in live.iter_mut().zip(regions.iter()) {
            *l = r.active;
        }
    }
    for id in 0..MAX_MEMOBJS {
        if !live[id] {
            continue;
        }
        loop {
            // The record goes first, or release refuses a holder that still maps.
            drop_last_mapping(id, key, root);
            if !memobj_release(tid, id as u32) {
                break;
            }
        }
    }
}

/// Forget `key`'s mapping records in the space at `root`. No unmap: teardown takes the leaves.
fn forget_space(key: u32, root: usize) {
    let mut regions = MEMOBJS.lock();
    for region in regions.regions.iter_mut().filter(|r| r.active) {
        let any_space = cfg!(feature = "memobj-mapping-by-domain-canary");
        for hi in 0..MAX_MEMOBJ_HOLDERS {
            let h = &region.holders[hi];
            if h.refs > 0 && h.key == key && h.map_va != 0 && (any_space || h.root() == root) {
                if !cfg!(feature = "file-forget-space-no-dirty-canary") {
                    end_write_mapping_locked(region, hi);
                }
                region.holders[hi].clear_mapping();
            }
        }
    }
}

/// Last member's release of object `id`: unmap a record that names a space other
/// than `own` (another member's, still live), then drop it. `own` 0 forgets the record.
///
/// Canary `memobj-last-release-no-unmap-canary`: every record is forgotten
/// without an unmap, and another member's leaves outlive the frames.
fn drop_last_mapping(id: usize, key: u32, own: usize) {
    let mut regions = MEMOBJS.lock();
    let region = &mut regions[id];
    if !region.active {
        return;
    }
    let Some(hi) = region.holders.iter().position(|h| h.refs > 0 && h.key == key) else { return };
    region.holders[hi].building = false;
    if region.holders[hi].map_va == 0 {
        return;
    }
    end_write_mapping_locked(region, hi);
    let h = &mut region.holders[hi];
    let (root, va, pages) = (h.root(), h.map_va, h.map_pages);
    h.clear_mapping();
    if own != 0 && root != own && !cfg!(feature = "memobj-last-release-no-unmap-canary") {
        unmap_range(root, va, pages);
    }
}

/// `tid` exec'd: forget every mapping record its Domain has in the space rooted
/// at `old_root` (no unmap; the task is leaving that root). References stay.
/// A record in another space is not this exec's. Must run before the old root is freed.
///
/// Canary `swap-exec-stale-canary`: the records stay, naming a root that is gone.
pub fn memobj_exec(tid: u32, old_root: usize) {
    if cfg!(feature = "swap-exec-stale-canary") || old_root == 0 {
        return;
    }
    let Some(key) = holder_key(tid) else { return };
    forget_space(key, old_root);
}

/// Does the Domain `from` hold a reference to an object the Domain `to` holds
/// too? A live-update swap asks before its successor (`from`) joins the old
/// server's Domain (`to`): such a pair of holder rows cannot become one (each
/// may record a mapping, each may count pipe ends), so the swap is refused.
#[cfg(feature = "driver-swap")]
pub fn memobj_domains_share(from: u32, to: u32) -> bool {
    let regions = MEMOBJS.lock();
    regions.regions.iter().filter(|r| r.active).any(|r| {
        let holds = |k: u32| r.holders.iter().any(|h| h.refs > 0 && h.key == k);
        holds(from) && holds(to)
    })
}

/// The Domain `from` was left for `to`: holdings, ownership and charge become
/// `to`'s, mapping records included. A row of an object `to` already holds is
/// left ([`memobj_domains_share`]). Metadata follows its record to `to`: a
/// refused charge cannot undo the swap, and the ledger's discharge stops at what it holds.
///
/// Canary `memobj-rekey-skipped-canary`: nothing is moved.
#[cfg(feature = "driver-swap")]
pub fn memobj_rekey(from: u32, to: u32) {
    if from == to || from == 0 || to == 0 || cfg!(feature = "memobj-rekey-skipped-canary") {
        return;
    }
    let mut metas = 0u32;
    {
        let mut regions = MEMOBJS.lock();
        for r in regions.regions.iter_mut().filter(|r| r.active) {
            if r.owner_key == from {
                r.owner_key = to;
            }
            if r.charge_key == from {
                r.charge_key = to;
            }
            if r.meta_key == from {
                r.meta_key = to;
                metas += 1;
            }
            if r.holders.iter().any(|h| h.refs > 0 && h.key == to) {
                continue;
            }
            for h in r.holders.iter_mut().filter(|h| h.refs > 0 && h.key == from) {
                h.key = to;
            }
        }
        // Cached answers name the old key.
        regions.map_epoch += 1;
    }
    for _ in 0..metas {
        let _ = host().meta_charge(to, MEMOBJ_KMEM_BYTES);
    }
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
                let away = if cfg!(feature = "exec-count-transit-canary") { r.out } else { r.out | r.transit };
                (r.page_count as u32).saturating_sub(away.count_ones())
            })
            .fold(0u32, u32::saturating_add)
    };
    f(n);
}

/// Get info about a shared memory region: (page_count, references saturated at `u32::MAX`, perms).
pub fn memobj_info(shm_id: u32) -> Option<(usize, u32, MemPerms)> {
    if shm_id as usize >= MAX_MEMOBJS {
        return None;
    }
    let regions = MEMOBJS.lock();
    let region = &regions[shm_id as usize];
    if !region.active {
        return None;
    }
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
    /// Pages whose frame a clone shares ([`MemObj::cow_shared`]).
    pub cow_shared: u64,
    /// Where a volatile object stands ([`PurgeState`]).
    pub purge: PurgeState,
    /// Bit `i`: page `i` of a swappable object is in the pool or on swap.
    pub out: u64,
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
        cow_shared: o.cow_shared,
        purge: o.purge,
        out: o.out,
    })
}

/// What a map through a capability may be.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MapGrant {
    pub r: u32,
    pub desc: MemDesc,
    /// Writable only when the object is read-write and the capability holds `WRITE`.
    /// An attenuated SHARE maps the same object read-only.
    pub writable: bool,
}


/// Change `tid`'s recorded mapping of `r` to `write`. The record and the page
/// table move together ([`ProtectHook`]). `MissingPerms` past [`MapAccess::max_write`];
/// `Busy` while a clone shares frames (the write would hit the other object);
/// `Closed` when `tid` has no mapping.
pub fn memobj_protect_ref(tid: u32, r: u32, write: bool) -> Result<(), MemObjError> {
    let m = Mapper::of(tid).ok_or(MemObjError::Closed)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let region = &mut regions[i];
    reclaim_sole_frames(region);
    let shared = region.cow_shared != 0;
    // A file's mapping is written or not by its record alone: containment owns the difference between `map_write` and `map_max_write`.
    if region.paged.is_some() && !cfg!(feature = "file-protect-reaches-canary") {
        return Err(MemObjError::BadArg);
    }
    let h = region
        .holders
        .iter_mut()
        .find(|h| m.maps(h))
        .ok_or(MemObjError::Closed)?;
    // Canary `memobj-protect-max-canary`: any mapping may be made writable.
    if write && !h.map_max_write && !cfg!(feature = "memobj-protect-max-canary") {
        return Err(MemObjError::Cap(CapError::MissingPerms));
    }
    if write && shared {
        return Err(MemObjError::Busy);
    }
    // The leaves change under the table lock, as a MOVE's unmap does: the
    // record's root is a live address space (`map_space`).
    let (root, va, pages) = (h.root(), h.map_va, h.map_pages);
    h.map_write = write;
    let _ = protect_range(root, va, pages, write);
    Ok(())
}

/// Pages marked shared whose other sharer has gone: the frame is this object's
/// alone again (count back to "one holder"), so the mark goes. The
/// compare-and-swap tells a sole owner from one a fresh clone just joined.
fn reclaim_sole_frames(region: &mut MemObj) {
    if region.cow_shared == 0 {
        return;
    }
    for page in 0..region.page_count {
        let bit = 1u64 << page;
        if region.cow_shared & bit != 0 {
            let p = region.frame(page).unwrap_or(0);
            if crate::cow::page_is_sole(p) && crate::cow::page_forget_if_sole(p) {
                region.cow_shared &= !bit;
            }
        }
    }
}

/// Break page `page` of the object `r` names out of a COW share: it gets a
/// frame of its own holding the same bytes, and the frame it shared loses one
/// holder. `Ok(())` for a page that is not shared. `Busy` while any holder has
/// the object mapped: the PTEs of a mapping name the old frame and a break
/// would leave them reading it. Alloc and copy happen outside the table lock.
pub fn memobj_cow_break(r: u32, page: usize) -> Result<(), MemObjError> {
    let (old, key) = {
        let regions = MEMOBJS.lock();
        let i = live_index(&regions, r)?;
        let o = &regions[i];
        if page >= o.page_count {
            return Err(MemObjError::BadArg);
        }
        if o.cow_shared & (1u64 << page) == 0 {
            return Ok(());
        }
        if o.holders.iter().any(MemHolder::fixes_frames) {
            return Err(MemObjError::Busy);
        }
        (o.frame(page).unwrap_or(0), o.generation)
    };
    // The last sharer keeps the frame: the other object let go of it (freed, or
    // broke its own copy first), so nothing is left to protect from. The share
    // count is dropped back to "one holder" with the compare-and-swap that tells
    // a clone taken in the meantime (it would be above one) from a sole owner.
    if crate::cow::page_is_sole(old) && crate::cow::page_forget_if_sole(old) {
        let mut regions = MEMOBJS.lock();
        if let Ok(i) = live_index(&regions, r) {
            if regions[i].generation == key && regions[i].frame(page) == Some(old) {
                regions[i].cow_shared &= !(1u64 << page);
            }
        }
        return Ok(());
    }
    // The copy, with no lock held. A second thread breaking the same page
    // races here: whoever finds the bit still set after the allocation swaps,
    // the other frees its copy.
    let fresh = crate::pmm::alloc_page().map_err(|_| MemObjError::NoMem)?;
    // SAFETY: `old` is a live frame of this object (the caller holds a
    // reference, or the break runs under the map that holds one), `fresh` is
    // ours; both are one granule.
    unsafe {
        core::ptr::copy_nonoverlapping(
            crate::addr::phys_to_virt(old) as *const u8,
            crate::addr::phys_to_virt(fresh.as_usize()) as *mut u8,
            azos_arch::PAGE_SIZE,
        );
    }
    let mut regions = MEMOBJS.lock();
    let still = live_index(&regions, r).ok().filter(|&i| {
        let o = &regions[i];
        o.generation == key
            && o.frame(page) == Some(old)
            && o.cow_shared & (1u64 << page) != 0
            && !o.holders.iter().any(MemHolder::fixes_frames)
    });
    let Some(i) = still else {
        drop(regions);
        crate::pmm::free_page(fresh);
        return Err(MemObjError::Busy);
    };
    let o = &mut regions[i];
    // Canary `memobj-cow-no-break-canary`: the bit goes and the frame stays, so
    // the two objects write the same bytes.
    if !cfg!(feature = "memobj-cow-no-break-canary") {
        o.set_frame(page, fresh.as_usize());
    }
    o.cow_shared &= !(1u64 << page);
    drop(regions);
    // Our share of `old` is given up; the last sharer frees it.
    if crate::cow::page_decref(old) {
        crate::pmm::free_page(crate::addr::PhysAddr::new(old));
    }
    Ok(())
}

/// Give every page of the object its own frame ([`memobj_cow_break`] for each
/// shared page): what a write mapping of a clone does first.
pub fn memobj_cow_break_all(r: u32) -> Result<(), MemObjError> {
    let shared = memobj_describe_ref(r)?.cow_shared;
    for page in 0..MAX_MEMOBJ_PAGES {
        if shared & (1u64 << page) != 0 {
            memobj_cow_break(r, page)?;
        }
    }
    Ok(())
}

/// Clone `src` into a new Anon object of `owner_task`'s Domain, charged there.
/// Copy-on-write unless a holder maps the source writable (then the clone copies
/// now); neither may map writable until [`memobj_cow_break_all`]. `tid` holds a
/// reference. `Busy` while a page is out or an install is in flight. Paged is `BadArg`.
pub fn memobj_clone(tid: u32, src: u32, owner_task: u32, perms: MemPerms) -> Result<u32, MemObjError> {
    let (Some(holder), Some(owner_key)) = (holder_key(tid), holder_key(owner_task)) else {
        return Err(MemObjError::BadArg);
    };
    let spec = MemSpec::anon(perms);
    let d = memobj_describe_ref(src)?;
    if !matches!(d.kind, MemKind::Anon | MemKind::Contig) {
        return Err(MemObjError::BadArg);
    }
    if d.purge == PurgeState::Purged {
        return Err(MemObjError::Purged);
    }
    if !has_room(&MEMOBJS.lock(), owner_key) {
        return Err(MemObjError::NoMem);
    }
    let n = d.page_count;
    let key = charge_key_of(owner_task);
    if !charge_region(key, n) {
        return Err(MemObjError::NoMem);
    }
    let uncharge = || uncharge_region(key, n);

    let mut pages = [0usize; MAX_MEMOBJ_PAGES];
    let lazy = match clone_begin(src, holder, &mut pages[..n]) {
        Ok(lazy) => lazy,
        Err(e) => {
            uncharge();
            return Err(e);
        }
    };

    let result = if lazy {
        claim_slot_cow(owner_key, &pages[..n], &spec, key, all_pages(n), None).ok_or(MemObjError::NoMem).inspect_err(|_| {
            for &p in &pages[..n] {
                let _ = crate::cow::page_decref(p);
            }
        })
    } else {
        copy_into_new(&pages[..n], owner_key, &spec, key)
    };
    clone_end(src, holder, !lazy, lazy && result.is_err());
    if result.is_err() {
        uncharge();
    }
    result
}

/// The bit of page `idx`; none past the 64th, which no object has.
fn page_bit(idx: usize) -> u64 {
    if idx < 64 { 1u64 << idx } else { 0 }
}

/// Bits of the first `n` pages.
fn all_pages(n: usize) -> u64 {
    u64::MAX.checked_shr(64u32.saturating_sub(n as u32)).unwrap_or(0)
}

/// Take `tid`'s temporary reference and snapshot the frames of `src` into
/// `pages`. `true`: they are shared copy-on-write. `false`: the caller copies, and
/// the kernel's reference keeps the frames in place until [`clone_end`].
fn clone_begin(src: u32, holder: u32, pages: &mut [usize]) -> Result<bool, MemObjError> {
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, src)?;
    if regions[i].purge == PurgeState::Purged {
        return Err(MemObjError::Purged);
    }
    // A page that is out has no frame to share or copy. A leaf an install
    // wrote and has not yet covered may still be writable after a protect,
    // which `may_write_frames` cannot see: no snapshot until it is.
    // Canary `clone-install-ignored-canary`: installs in flight are not asked.
    let installing = regions[i].installing.iter().any(|&n| n != 0) && !cfg!(feature = "clone-install-ignored-canary");
    if away_pages(&regions[i]) != 0 || installing {
        return Err(MemObjError::Busy);
    }
    let o = &mut regions[i];
    acquire_locked(o, holder).ok_or(MemObjError::Closed)?;
    let writable_somewhere = o.holders.iter().any(MemHolder::may_write_frames);
    for (k, slot) in pages.iter_mut().enumerate() {
        *slot = o.frame(k).unwrap_or(0);
    }
    let is_pipe = pipe_header(o).is_some();
    if !writable_somewhere && !is_pipe && o.kind == MemKind::Anon && share_frames(o, pages) {
        return Ok(true);
    }
    // Purge and swap leave an object the kernel holds.
    if acquire_locked(o, MEMOBJ_KERNEL_OWNER).is_none() {
        let freed = holder_index(o, holder).map(|idx| drop_refs_locked(o, idx, 1));
        drop(regions);
        if let Some(f) = freed {
            f.free();
        }
        return Err(MemObjError::Busy);
    }
    Ok(false)
}

/// One more sharer on each frame of `pages`, all or none; the object's pages are then copy-on-write.
fn share_frames(o: &mut MemObj, pages: &[usize]) -> bool {
    let shared = pages.iter().take_while(|&&p| crate::cow::page_addref(p).is_ok()).count();
    if shared == pages.len() {
        o.cow_shared |= all_pages(pages.len());
        return true;
    }
    for &p in &pages[..shared] {
        let _ = crate::cow::page_decref(p);
    }
    false
}

/// Give back what [`clone_begin`] took, whichever way the clone ended. `tid` may
/// have had no reference before (then its holder entry goes with it) or others.
/// `reclaim`: a failed share left the pages marked shared with nobody.
fn clone_end(src: u32, holder: u32, pinned: bool, reclaim: bool) {
    let mut regions = MEMOBJS.lock();
    let freed = live_index(&regions, src).ok().and_then(|i| {
        if reclaim {
            reclaim_sole_frames(&mut regions[i]);
        }
        let idx = holder_index(&regions[i], holder)?;
        Some(drop_refs_locked(&mut regions[i], idx, 1))
    });
    drop(regions);
    if let Some(f) = freed {
        f.free();
    }
    if pinned {
        memobj_frames_unpin(src);
    }
}

/// The eager half of [`memobj_clone`]: a fresh frame per page of `src_pages`
/// holding the same bytes, published as a new object.
fn copy_into_new(src_pages: &[usize], owner_key: u32, spec: &MemSpec, key: u32) -> Result<u32, MemObjError> {
    let mut fresh = [0usize; MAX_MEMOBJ_PAGES];
    for (k, &sp) in src_pages.iter().enumerate() {
        match crate::pmm::alloc_page() {
            Ok(f) => {
                // SAFETY: `sp` is held live by the caller's reference, `f` is
                // ours; one granule each.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        crate::addr::phys_to_virt(sp) as *const u8,
                        crate::addr::phys_to_virt(f.as_usize()) as *mut u8,
                        azos_arch::PAGE_SIZE,
                    );
                }
                fresh[k] = f.as_usize();
            }
            Err(_) => {
                free_frames(&fresh[..k]);
                return Err(MemObjError::NoMem);
            }
        }
    }
    claim_slot(owner_key, &fresh[..src_pages.len()], spec, key).ok_or_else(|| {
        free_frames(&fresh[..src_pages.len()]);
        MemObjError::NoMem
    })
}

// The holder table is the mapping list: a frame does not name its object, so a
// revoke or a page drop walks the records and never a page table.

/// A holder is pinned or has leaves in flight: PTEs the mapping list does not name.
fn any_pinned(region: &MemObj) -> bool {
    region.holders.iter().any(|h| (h.refs > 0 && h.pinned) || h.leaves_in_flight())
}

/// The holder lost its capability: unmap its mapping and return its references.
/// It has no handle left to unmap or release with, and those refuse while a mapping
/// is recorded. Pipe ends first, then the record and its PTEs, then the references.
/// A pinned holder keeps its pin until exit. `Closed` if it holds no reference.
/// Other holders are untouched.
fn memobj_revoke_holder_ref(key: u32, r: u32) -> Result<(), MemObjError> {
    pipe_drop_all_ref_key(key, r);
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let region = &mut regions[i];
    let hi = holder_index(region, key).ok_or(MemObjError::Closed)?;
    // PTEs go under the lock: the root is live, and no reference returns while they exist.
    if let Some((root, va, pages)) = take_mapping_root_locked(region, key) {
        unmap_range(root, va, pages);
        note_stale();
    }
    region.holders[hi].strand_leaves_in_flight();
    let h = region.holders[hi];
    let n = if h.pinned { h.refs - 1 } else { h.refs };
    if n > 0 {
        let freed = drop_refs_locked(region, hi, n);
        drop(regions);
        freed.free();
    }
    Ok(())
}

/// The object half of a swept warrant: a `Cap<Shm>` slot of Domain `owner` was
/// revoked with the warrant it derived from, so no task of that Domain keeps a
/// reference to `resource` or a mapping of it. The revoker's own capability is
/// granted again, not swept. Called after the table lock is released.
pub fn memobj_warrant_swept(resource: u32, owner: u32) {
    let mut keys = [0u32; MAX_MEMOBJ_HOLDERS];
    let mut n = 0;
    {
        let regions = MEMOBJS.lock();
        let Ok(i) = live_index(&regions, resource) else { return };
        for h in regions[i].holders.iter().filter(|h| h.refs > 0) {
            // Canary `memobj-sweep-every-domain-canary`: the owner is not
            // consulted, every Domain's holder loses the object.
            if h.key == owner || cfg!(feature = "memobj-sweep-every-domain-canary") {
                keys[n] = h.key;
                n += 1;
            }
        }
    }
    for &key in &keys[..n] {
        let _ = memobj_revoke_holder_ref(key, resource);
    }
}

/// Leaves the take cleared under the table and has yet to shoot down: the space
/// they were in, the first address and the pages.
type Shot = Option<(SpaceRef, usize, usize)>;

/// Clear page `idx`'s leaf in every recorded mapping that reaches it, no
/// shootdown; mappings whose leaf went go into `shots`. `false`: a translation
/// the clear may not touch, and the frame stays. Table lock held.
///
/// Canary `take-refused-leaf-ignored-canary`: a refused leaf counts as none.
fn clear_frame_in(region: &MemObj, idx: usize, shots: &mut [Shot; MAX_MEMOBJ_HOLDERS]) -> bool {
    let page = azos_arch::PAGE_SIZE;
    let Some(clear) = LEAF_CLEAR_HOOK.get() else { return true };
    let mut clean = true;
    for (h, shot) in region.holders.iter().zip(shots.iter_mut()) {
        let Some(space) = h.map_space.filter(|_| h.maps_page(idx)) else { continue };
        match clear(space.root(), h.map_va + (idx - h.map_off) * page) {
            LeafClear::Absent => {}
            LeafClear::Cleared { va, pages } => *shot = Some((space, va, pages)),
            LeafClear::Refused => clean = cfg!(feature = "take-refused-leaf-ignored-canary") && clean,
        }
    }
    clean
}

/// The shootdowns [`clear_frame_in`] left, with no lock held. Until this returns
/// the frame is read by nobody. An ended space is skipped: an ASID is never
/// issued twice in a generation and a reused root takes a fresh one
/// (`azos_sched::asid`); a generation rollover flushes every hart first
/// (`tlb_gen`); a root's tables are not freed while a hart still holds the root
/// (`vmm::destroy_user_pagetable`).
///
/// Canary `take-shootdown-under-table-canary`: the caller still holds the table.
/// Canary `take-dead-space-shot-canary`: an ended space is shot down as well.
fn shoot_down(shots: &[Shot]) {
    let Some(shoot) = SHOOTDOWN_HOOK.get() else { return };
    for &(space, va, pages) in shots.iter().flatten() {
        if space.live() || cfg!(feature = "take-dead-space-shot-canary") {
            shoot(space.root(), va, pages);
        }
    }
}

/// Remove page `idx` of `region`'s PTE from every recorded mapping that reaches
/// it; how many. Table lock held.
fn unmap_frame_in(region: &MemObj, idx: usize) -> usize {
    let page = azos_arch::PAGE_SIZE;
    let mut spaces = 0;
    for h in region.holders.iter().filter(|h| h.maps_page(idx)) {
        unmap_range(h.root(), h.map_va + (idx - h.map_off) * page, 1);
        spaces += 1;
    }
    spaces
}

/// Moves when a mapping was removed without its address space hearing of it.
/// A space checks the epoch before each `mmap` and `munmap` and rescans only
/// when it moved. One epoch for all spaces: a MOVE knows the root, not the space.
static STALE_EPOCH: AtomicU64 = AtomicU64::new(0);

fn note_stale() {
    STALE_EPOCH.fetch_add(1, Ordering::Release);
}

/// The stale-mapping epoch ([`STALE_EPOCH`]).
pub fn memobj_stale_epoch() -> u64 {
    STALE_EPOCH.load(Ordering::Acquire)
}

/// Does the object `r` names book a mapping at `va` of the address space
/// rooted at `root`? `false` for an object that is gone.
pub fn memobj_books_ref(r: u32, root: usize, va: usize) -> bool {
    let regions = MEMOBJS.lock();
    let Ok(i) = live_index(&regions, r) else { return false };
    regions[i].holders.iter().any(|h| h.is_mapped() && h.root() == root && h.map_va == va)
}

/// The object half of a capability MOVE for `Cap<Shm>`, registered at boot by
/// `azos_ipc::memobj::memobj_moved`. The tables key holders by Domain, so both
/// TIDs are resolved to theirs. A refusal ([`Moved::transferred`] false) leaves
/// the references where they were: nothing is lost, and the sender's mapping is
/// gone either way.
pub fn memobj_moved_shm(resource: u32, from_tid: u32, to_tid: u32) {
    // A receiver that exited before the hook ran has no Domain: the references
    // stay with the sender's, which its end releases.
    if let (Some(from), Some(to)) = (holder_key(from_tid), holder_key(to_tid)) {
        if from != to {
            let _ = memobj_move(from_tid, to_tid, resource);
        }
    }
}

/// What [`memobj_move`] did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Moved {
    /// The sender's recorded mapping `(va, pages)`: dropped from the record and
    /// removed from its page table. Its record is the sender's to drop
    /// ([`memobj_books_ref`]).
    pub mapping: Option<(usize, usize)>,
    /// The references (and, for the owning reference, the ownership and the
    /// charge) are now the receiver's. `false`: the receiver could not take
    /// them (no holder slot, over quota, over budget); the sender keeps them,
    /// and nothing was charged.
    pub transferred: bool,
}

/// MOVE the object `r` names from `from` to `to`: the sender's mapping is always
/// dropped, and its references go to the receiver. An owning reference moves the
/// ownership and the charge: the receiver's Domain is charged first, all or
/// nothing. The capability itself moves by the IPC MOVE entry; this is the object half.
/// `Closed` when `from` holds no reference. A pinned reference stays with the sender.
pub fn memobj_move(from_tid: u32, to_tid: u32, r: u32) -> Result<Moved, MemObjError> {
    let (Some(from), Some(to)) = (holder_key(from_tid), holder_key(to_tid)) else {
        return Err(MemObjError::BadArg);
    };
    if from == to || to == MEMOBJ_KERNEL_OWNER {
        return Err(MemObjError::BadArg);
    }
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    // The cache is the kernel's, charged to no Domain: there is no charge to move.
    if regions[i].kind == MemKind::Paged {
        return Err(MemObjError::BadArg);
    }
    // The Domain that stored a page restores it: the charge stays put while a
    // page is out or moving.
    if regions[i].owner_key == from && away_pages(&regions[i]) != 0 {
        return Err(MemObjError::Busy);
    }
    let fi = (0..MAX_MEMOBJ_HOLDERS)
        .find(|&k| regions[i].holders[k].refs > 0 && regions[i].holders[k].key == from)
        .ok_or(MemObjError::Closed)?;
    // The sender's mapping goes whether or not the references can follow.
    // Canary `memobj-move-keeps-map-canary`: the record stays, and with it the
    // sender's PTEs.
    let taken = if cfg!(feature = "memobj-move-keeps-map-canary") {
        None
    } else {
        take_mapping_root_locked(&mut regions[i], from)
    };
    // The PTEs go now, shot down on every hart, with the table locked: the
    // record's root is a live address space (`map_space`), so nothing can free
    // it under this call, and no reference moves while they exist.
    let mapping = taken.map(|(root, va, pages)| {
        unmap_range(root, va, pages);
        note_stale();
        (va, pages)
    });
    let not_moved = Moved { mapping, transferred: false };

    regions[i].holders[fi].strand_leaves_in_flight();
    let sender = regions[i].holders[fi];
    let movable = if sender.pinned { sender.refs - 1 } else { sender.refs };
    if movable == 0 {
        return Ok(not_moved);
    }
    let Some((ti, existing)) = holder_slot(&regions[i], to) else { return Ok(not_moved) };
    let base = if existing { regions[i].holders[ti].refs } else { 0 };
    let Some(total) = base.checked_add(movable) else { return Ok(not_moved) };

    let owning = regions[i].owner_key == from;
    if owning {
        if !owns_fewer_than_quota(&regions, to) {
            return Ok(not_moved);
        }
        if regions[i].charge_key != 0 {
            let to_key = charge_key_of(to_tid);
            let pages = regions[i].page_count as u32;
            if to_key == 0 || !host().charge(to_key, pages) {
                return Ok(not_moved);
            }
            // The receiver is charged; the sender's Domain gets its charge back.
            if !cfg!(feature = "memobj-charge-stays-canary") {
                host().discharge(regions[i].charge_key, pages);
            }
            regions[i].charge_key = to_key;
        }
        regions[i].owner_key = to;
    }
    if existing {
        regions[i].holders[ti].refs = total;
    } else {
        regions[i].holders[ti] = MemHolder { key: to, refs: total, ..MemHolder::empty() };
    }
    // A pipe's ends go with the references (counted once per holding task).
    ends_merge_locked(&mut regions[i], sender.ends, ti);
    regions[i].holders[fi].ends = 0;
    if sender.pinned {
        regions[i].holders[fi].refs = 1;
    } else {
        regions[i].holders[fi] = MemHolder::empty();
    }
    Ok(Moved { mapping, transferred: true })
}

// A pipe's end counts live on the holder, and the kernel is their only writer,
// so a kill cannot leave a count it had given up. The creator holds both; a
// hand-over counts the receiver in the same step; `MEMOBJ_END_DROP` and exit
// give the rest up and reopen a lock the task died owning. The first page is
// read through the direct map ([`ATTR_NO_KERNEL_MAP`] is never a pipe here).
// Wakes are collected under the lock and rung after it.

/// [`MemHolder::ends`]: the read end.
pub const PIPE_END_READ: u8 = 1;
/// [`MemHolder::ends`]: the write end.
pub const PIPE_END_WRITE: u8 = 2;

fn end_of_bit(bit: u8) -> azos_bytepipe::End {
    if bit == PIPE_END_WRITE { azos_bytepipe::End::Write } else { azos_bytepipe::End::Read }
}

/// Wakes owed by a pipe operation: `(region reference, offset of the word)`.
/// A task holds at most a handful of pipe regions, 4 words each; a wake that does
/// not fit is not lost for good, the sleeper's own timeout finds the change.
struct PipeWakes {
    at: [(u32, u32); 32],
    n: usize,
}

impl PipeWakes {
    const fn new() -> Self {
        Self { at: [(0, 0); 32], n: 0 }
    }
    fn push(&mut self, r: u32, off: usize) {
        if self.n < self.at.len() {
            self.at[self.n] = (r, off as u32);
            self.n += 1;
        }
    }
    /// Wake the sleepers on every word collected. Called with no lock held.
    fn ring(self) {
        for &(obj, offset) in &self.at[..self.n] {
            host().wake_shared(obj, offset);
        }
    }
}

/// The pipe header on the first page of `region`, if it is one the kernel may
/// read and its magic word says it is a pipe.
fn pipe_header(region: &MemObj) -> Option<azos_bytepipe::Header> {
    // A Paged object is a file's pages: never a pipe (a file may hold the magic
    // word, and the header's recovery writes), and its first page may not be in
    // the cache at all (no frame to read). A page a clone shares is never
    // written: the header's counts would change under the clone too.
    if region.page_count == 0
        || region.attrs & KERNEL_BLIND != 0
        || region.kind == MemKind::Paged
        || region.cow_shared & 1 != 0
    {
        return None;
    }
    let va = crate::addr::phys_to_virt(region.frame(0)?);
    // SAFETY: the first frame of a live region the table lock pins, page
    // aligned, at least HEADER_BYTES long, mapped in the direct map.
    unsafe { azos_bytepipe::Header::at(va) }
}

fn holder_index(region: &MemObj, key: u32) -> Option<usize> {
    (0..MAX_MEMOBJ_HOLDERS).find(|&k| region.holders[k].refs > 0 && region.holders[k].key == key)
}

/// Give up the `bits` of `holder` on `region` (`r` its reference), counted and
/// woken as a task's `MEMOBJ_END_DROP` or its death does. Table lock held.
fn drop_bits_locked(region: &mut MemObj, r: u32, hi: usize, bits: u8, wakes: &mut PipeWakes) {
    let held = region.holders[hi].ends & bits;
    region.holders[hi].ends &= !bits;
    if let Some(h) = pipe_header(region) {
        for bit in [PIPE_END_READ, PIPE_END_WRITE] {
            if held & bit != 0 {
                h.drop_end(end_of_bit(bit), |off| wakes.push(r, off));
            }
        }
    }
}

/// Count the `new` ends for holder `hi`, undoing the ones already counted if a
/// count has no room. `Full` then. Table lock held.
fn hold_bits_locked(region: &mut MemObj, hi: usize, bits: u8) -> Result<(), MemObjError> {
    let new = bits & !region.holders[hi].ends;
    if new == 0 {
        return Ok(());
    }
    if let Some(h) = pipe_header(region) {
        let mut counted = 0u8;
        for bit in [PIPE_END_READ, PIPE_END_WRITE] {
            if new & bit != 0 {
                if !h.add_end(end_of_bit(bit)) {
                    // Never zero here: this holder's earlier bits kept a count.
                    for undo in [PIPE_END_READ, PIPE_END_WRITE] {
                        if counted & undo != 0 {
                            h.drop_end(end_of_bit(undo), |_| {});
                        }
                    }
                    return Err(MemObjError::Full);
                }
                counted |= bit;
            }
        }
    }
    region.holders[hi].ends |= new;
    Ok(())
}

/// A moved reference carries its ends to the receiver `ti`; an end both held
/// was counted twice and is counted once now. Table lock held.
fn ends_merge_locked(region: &mut MemObj, from: u8, ti: usize) {
    let overlap = from & region.holders[ti].ends;
    if overlap != 0 {
        if let Some(h) = pipe_header(region) {
            for bit in [PIPE_END_READ, PIPE_END_WRITE] {
                if overlap & bit != 0 {
                    // The receiver still holds the end: not the last.
                    h.drop_end(end_of_bit(bit), |_| {});
                }
            }
        }
    }
    region.holders[ti].ends |= from;
}

/// The creator of the region `r` holds both ends of what may become a pipe.
/// Nothing is counted: `BytePipe::init` writes the creator's one reader and
/// one writer itself.
pub fn pipe_creator_ends(tid: u32, r: u32) {
    let Some(key) = holder_key(tid) else { return };
    let mut regions = MEMOBJS.lock();
    if let Ok(i) = live_index(&regions, r) {
        if let Some(hi) = holder_index(&regions[i], key) {
            regions[i].holders[hi].ends = PIPE_END_READ | PIPE_END_WRITE;
        }
    }
}

/// Hand `tid` the `ends` of the pipe region `r` it already holds a reference
/// on (a spawn's move list: fd 0 reads, any other fd writes): the ends it did
/// not hold are counted. `Closed` if `tid` holds no reference, `Full` if a
/// count has no room. A region that is no pipe is left alone.
pub fn memobj_pipe_hold(tid: u32, r: u32, ends: u8) -> Result<(), MemObjError> {
    let key = holder_key(tid).ok_or(MemObjError::Closed)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let hi = holder_index(&regions[i], key).ok_or(MemObjError::Closed)?;
    hold_bits_locked(&mut regions[i], hi, ends & (PIPE_END_READ | PIPE_END_WRITE))
}

/// [`memobj_pipe_hold`] for a fork: `child` holds the ends `parent` holds.
pub fn memobj_pipe_inherit(parent: u32, child: u32, r: u32) -> Result<(), MemObjError> {
    let (Some(parent), Some(child)) = (holder_key(parent), holder_key(child)) else {
        return Err(MemObjError::Closed);
    };
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let pi = holder_index(&regions[i], parent).ok_or(MemObjError::Closed)?;
    let ci = holder_index(&regions[i], child).ok_or(MemObjError::Closed)?;
    let ends = regions[i].holders[pi].ends;
    hold_bits_locked(&mut regions[i], ci, ends)
}

/// `MEMOBJ_END_DROP`: `tid` gives up the `ends` it holds on the pipe region
/// `r`. `BadArg` for no end, or an end `tid` does not hold; the last holder of
/// an end wakes its peers.
pub fn memobj_pipe_drop(tid: u32, r: u32, ends: u8) -> Result<(), MemObjError> {
    let key = holder_key(tid).ok_or(MemObjError::Closed)?;
    let mut wakes = PipeWakes::new();
    {
        let mut regions = MEMOBJS.lock();
        let i = live_index(&regions, r)?;
        let hi = holder_index(&regions[i], key).ok_or(MemObjError::Closed)?;
        let bits = ends & (PIPE_END_READ | PIPE_END_WRITE);
        if bits == 0 || bits != ends || bits & !regions[i].holders[hi].ends != 0 {
            return Err(MemObjError::BadArg);
        }
        drop_bits_locked(&mut regions[i], r, hi, bits, &mut wakes);
    }
    wakes.ring();
    Ok(())
}

/// `tid` lets go of the region `r` altogether (a typed release, a refused
/// hand-over undone): whatever ends it still holds are given up first.
pub fn memobj_pipe_drop_all_ref(tid: u32, r: u32) {
    if let Some(key) = holder_key(tid) {
        pipe_drop_all_ref_key(key, r)
    }
}

fn pipe_drop_all_ref_key(key: u32, r: u32) {
    let mut wakes = PipeWakes::new();
    {
        let mut regions = MEMOBJS.lock();
        let Ok(i) = live_index(&regions, r) else { return };
        let Some(hi) = holder_index(&regions[i], key) else { return };
        let held = regions[i].holders[hi].ends;
        if held != 0 {
            drop_bits_locked(&mut regions[i], r, hi, held, &mut wakes);
        }
    }
    wakes.ring();
}

/// The kernel's view of the region `r` for a pipe call it makes itself: each
/// page's direct-map address, written to `out`, and the page count. The region
/// must be Anon or Contig and read-write with every page resident; `ATTR_NO_KERNEL_MAP`
/// or longer than `out` is `BadArg`, and a page a clone shares is `Busy`: the
/// kernel writes through these addresses.
/// The kernel takes a reference booked to no task so the frames outlive a
/// holder that lets go; [`memobj_frames_unpin`] gives it back.
pub fn memobj_frames_pin(r: u32, out: &mut [usize]) -> Result<usize, MemObjError> {
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let region = &mut regions[i];
    if region.attrs & KERNEL_BLIND != 0
        || !matches!(region.kind, MemKind::Anon | MemKind::Contig)
        || region.perms != MemPerms::ReadWrite
        || region.page_count == 0
        || region.page_count > out.len()
    {
        return Err(MemObjError::BadArg);
    }
    if region.purge == PurgeState::Purged {
        return Err(MemObjError::Purged);
    }
    reclaim_sole_frames(region);
    if region.cow_shared & all_pages(region.page_count) != 0 {
        return Err(MemObjError::Busy);
    }
    for (k, slot) in out.iter_mut().enumerate().take(region.page_count) {
        *slot = crate::addr::phys_to_virt(region.frame(k).ok_or(MemObjError::BadArg)?);
    }
    acquire_locked(region, MEMOBJ_KERNEL_OWNER).ok_or(MemObjError::Closed)?;
    Ok(region.page_count)
}

/// Kernel reference on `r` for a device (`azos_dma::bind`): physical address of
/// the first byte and the length. Read-write Contig with `device_visible` only;
/// `BadArg` otherwise. The reference keeps the frames until [`memobj_frames_unpin`],
/// called once the device can no longer reach them.
pub fn memobj_dma_pin(r: u32) -> Result<(u64, usize), MemObjError> {
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let region = &mut regions[i];
    if region.kind != MemKind::Contig
        || !region.device_visible
        || region.perms != MemPerms::ReadWrite
        || region.page_count == 0
    {
        return Err(MemObjError::BadArg);
    }
    acquire_locked(region, MEMOBJ_KERNEL_OWNER).ok_or(MemObjError::Closed)?;
    Ok((region.frame(0).unwrap_or(0) as u64, region.page_count * azos_arch::PAGE_SIZE))
}

/// Give back the reference [`memobj_frames_pin`] or [`memobj_dma_pin`] took on `r`.
pub fn memobj_frames_unpin(r: u32) {
    let mut regions = MEMOBJS.lock();
    let freed = live_index(&regions, r).ok().and_then(|i| release_locked(&mut regions[i], MEMOBJ_KERNEL_OWNER));
    drop(regions);
    if let Some(f) = freed {
        f.free();
    }
}

/// The task `tid` is gone: every end it holds on every region is given up and
/// every lock word it died owning is opened, so its peers see end of file,
/// `BrokenPipe` or a free lock instead of waiting for a holder that will not come.
/// The ring publishes an index only after the bytes are copied, so a lock
/// opened under a holder killed mid-copy exposes no half-written data.
fn pipe_drop_all(key: u32, tid: u32) {
    // Regions in small batches: the wake table is bounded, the regions are not.
    let mut next = 0usize;
    while next < MAX_MEMOBJS {
        let mut wakes = PipeWakes::new();
        {
            let mut regions = MEMOBJS.lock();
            while next < MAX_MEMOBJS && wakes.n + 4 <= wakes.at.len() {
                let i = next;
                next += 1;
                if !regions[i].active {
                    continue;
                }
                let Some(hi) = holder_index(&regions[i], key) else { continue };
                let held = regions[i].holders[hi].ends;
                let r = LAYOUT.pack(i as u32, regions[i].generation);
                if held != 0 {
                    drop_bits_locked(&mut regions[i], r, hi, held, &mut wakes);
                }
                // A lock is opened whatever the task still held: it may have
                // given an end up while another thread of it was inside a
                // call on the ring.
                if let Some(h) = pipe_header(&regions[i]) {
                    h.recover_locks(tid, |off| wakes.push(r, off));
                }
            }
        }
        wakes.ring();
    }
}

// The backing runs with no lock held (it may wait on the medium). Look, do the
// I/O, then re-check the object before installing into an empty slot. A page
// being written back is pinned by `flushing`, which every free and rewrite honours.

/// Fills attempted when the page was dropped between the two lock holds.
/// More than this is a pressure storm: `Busy`.
const PAGED_TRIES: usize = 4;

/// Why a Paged operation failed: the object's refusal or the file's.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PagedError {
    Obj(MemObjError),
    Io(PageIoError),
}

impl From<MemObjError> for PagedError {
    fn from(e: MemObjError) -> Self {
        PagedError::Obj(e)
    }
}

/// What the cache holds of one Paged object ([`memobj_paged_info_ref`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PagedInfo {
    /// The file page (in the build's page units) that page 0 of the object is.
    pub first: u64,
    /// The file's size in bytes, as the cache clamps to it.
    pub size: u64,
    /// Bit `i`: page `i` has a frame (is in the cache).
    pub resident: u64,
    /// Bit `i`: page `i` has to be written back before it can be dropped
    /// (written, or under a writable mapping).
    pub dirty: u64,
    /// Bit `i`: page `i` is being written back now, by another caller. Its
    /// write is not complete until the bit is clear.
    pub flushing: u64,
}

/// The bytes of a cache frame, the whole page.
///
/// # Safety
/// `phys` is a frame this table holds for as long as the slice lives (resident
/// under the table lock, pinned by `flushing`, or just allocated and unpublished).
/// The direct map covers it.
unsafe fn frame_bytes<'a>(phys: usize) -> &'a mut [u8] {
    // SAFETY: the caller's contract above.
    unsafe { core::slice::from_raw_parts_mut(crate::addr::phys_to_virt(phys) as *mut u8, azos_arch::PAGE_SIZE) }
}

fn paged_slot(regions: &MemObjTable, r: u32) -> Result<usize, MemObjError> {
    let i = live_index(regions, r)?;
    if regions[i].kind == MemKind::Paged && regions[i].paged.is_some() {
        Ok(i)
    } else {
        Err(MemObjError::BadArg)
    }
}

fn paged_file_off(st: &PagedState, idx: usize) -> u64 {
    // `memobj_create_paged` checked that the whole window's byte offsets fit.
    (st.first + idx as u64) * azos_arch::PAGE_SIZE as u64
}

/// Is a writable mapping of the object reaching page `idx`? Its writes leave no
/// record yet (no PTE dirty bit is read), so such a page is taken to be dirty.
fn writable_mapped(region: &MemObj, idx: usize) -> bool {
    region.holders.iter().any(|h| h.map_write && h.maps_page(idx))
}

/// Must page `idx` be written back before its frame can go: written since the
/// last write-back, or under a writable mapping.
fn must_flush(region: &MemObj, idx: usize) -> bool {
    region.paged.is_some_and(|st| st.dirty & (1u64 << idx) != 0) || writable_mapped(region, idx)
}

/// Page cache of one file window: `pages` from file page `first_page`, of a
/// file `file_size` bytes long. Kernel-owned, no frame yet; [`memobj_paged_close_ref`]
/// ends the kernel's reference. `BadArg` for an empty, oversized, or overflowing
/// window; `NoMem` for a full table.
pub fn memobj_create_paged(
    backing: &'static dyn PageBacking,
    key: PageKey,
    first_page: u64,
    pages: usize,
    file_size: u64,
    perms: MemPerms,
) -> Result<u32, MemObjError> {
    if pages == 0 || pages > MAX_MEMOBJ_PAGES {
        return Err(MemObjError::BadArg);
    }
    let fits = first_page
        .checked_add(pages as u64)
        .and_then(|end| end.checked_mul(azos_arch::PAGE_SIZE as u64))
        .is_some();
    if !fits {
        return Err(MemObjError::BadArg);
    }
    let spec = MemSpec { kind: MemKind::Paged, perms, attrs: 0, device_visible: false };
    let st = PagedState { backing, key, first: first_page, size: file_size, dirty: 0, flushing: 0, users: 0, maps: 0, pinned: false };
    claim_slot_cow(MEMOBJ_KERNEL_OWNER, &[0usize; MAX_MEMOBJ_PAGES][..pages], &spec, 0, 0, Some(st))
        .ok_or(MemObjError::NoMem)
}

/// Bring page `idx` of Paged object `r` into the cache if it is not there.
/// The file is read outside every lock; a racing fill that won keeps its frame.
fn paged_page_in(r: u32, idx: usize) -> Result<(), PagedError> {
    let (backing, key, off, size) = {
        let regions = MEMOBJS.lock();
        let i = paged_slot(&regions, r)?;
        let o = &regions[i];
        if idx >= o.page_count {
            return Err(MemObjError::BadArg.into());
        }
        if o.frame(idx).is_some() {
            return Ok(());
        }
        let st = o.paged.as_ref().ok_or(MemObjError::BadArg)?;
        (st.backing, st.key, paged_file_off(st, idx), st.size)
    };
    let frame = crate::pmm::alloc_page().map_err(|_| MemObjError::NoMem)?;
    // SAFETY: allocated just above and published nowhere yet.
    let bytes = unsafe { frame_bytes(frame.as_usize()) };
    if let Err(e) = crate::pager::fill_page(backing, &key, off, size, bytes) {
        crate::pmm::free_page(frame);
        return Err(PagedError::Io(e));
    }
    let mut regions = MEMOBJS.lock();
    match paged_slot(&regions, r) {
        Ok(i) if regions[i].frame(idx).is_none() => {
            regions[i].set_frame(idx, frame.as_usize());
            Ok(())
        }
        other => {
            drop(regions);
            crate::pmm::free_page(frame);
            other.map(|_| ()).map_err(PagedError::from)
        }
    }
}

/// Frame of page `idx` of the Paged object `r`, filled from the file if uncached.
/// `write` dirties it. The frame belongs to the cache and a clean-page drop may
/// free it at once: only the tests, which drop nothing, hold it unpinned.
/// `Obj(Cap(MissingPerms))` for `write` on read-only, `Obj(BadArg)` past the
/// window or not Paged, `Obj(Busy)` if the page keeps being dropped, `Io` if the
/// file cannot be read, `Obj(NoMem)` without a frame.
#[cfg(test)]
fn memobj_paged_frame_ref(r: u32, idx: usize, write: bool) -> Result<usize, PagedError> {
    paged_frame(r, idx, write, false)
}

/// [`memobj_paged_frame_mapped_ref`] with no holder asked, for the tests.
#[cfg(test)]
fn memobj_paged_frame_pinned_ref(r: u32, idx: usize, write: bool) -> Result<usize, PagedError> {
    paged_frame(r, idx, write, true)
}

/// One more user of the file object `r` (a region over it, or a mapper about to make one).
pub fn memobj_paged_users_add_ref(r: u32) {
    let mut regions = MEMOBJS.lock();
    if let Ok(i) = paged_slot(&regions, r) {
        if let Some(st) = regions[i].paged.as_mut() {
            st.users = st.users.saturating_add(1);
        }
    }
}

/// [`memobj_paged_users_add_ref`] for a file region: the first one pins the
/// file on its backing, so a mapping keeps it alive as an open does.
pub fn memobj_paged_region_add_ref(r: u32) {
    let pin = {
        let mut regions = MEMOBJS.lock();
        paged_slot(&regions, r).ok().and_then(|i| regions[i].paged.as_mut()).and_then(|st| {
            st.users = st.users.saturating_add(1);
            st.maps = st.maps.saturating_add(1);
            (st.maps == 1 && !core::mem::replace(&mut st.pinned, true)).then_some((st.backing, st.key))
        })
    };
    if let Some((b, key)) = pin {
        b.pin(&key);
    }
}

/// [`memobj_paged_users_drop_ref`] for a file region: the last one lets the
/// file go.
pub fn memobj_paged_region_drop_ref(r: u32) {
    region_drop(r, false);
}

/// [`memobj_paged_region_drop_ref`] under a group's mm_lock: the last unpin,
/// which may sleep in the filesystem, waits for [`memobj_paged_unpins_due`].
pub fn memobj_paged_region_drop_later_ref(r: u32) {
    region_drop(r, true);
}

static UNPINS_DUE: AtomicBool = AtomicBool::new(false);

fn region_drop(r: u32, later: bool) {
    let last = {
        let mut regions = MEMOBJS.lock();
        paged_slot(&regions, r).ok().and_then(|i| regions[i].paged.as_mut()).and_then(|st| {
            st.users = st.users.saturating_sub(1);
            let had = st.maps > 0;
            st.maps = st.maps.saturating_sub(1);
            let last = had && st.maps == 0 && st.pinned;
            st.pinned &= !last || later;
            last.then_some((st.backing, st.key))
        })
    };
    match last {
        Some(_) if later => UNPINS_DUE.store(true, Ordering::Release),
        Some((b, key)) => b.unpin(&key),
        None => {}
    }
}

/// Runs the unpins [`memobj_paged_region_drop_later_ref`] left; called with no
/// group's mm_lock held.
pub fn memobj_paged_unpins_due() {
    if !UNPINS_DUE.load(Ordering::Acquire) || !UNPINS_DUE.swap(false, Ordering::AcqRel) {
        return;
    }
    let mut from = 0;
    loop {
        let next = {
            let mut regions = MEMOBJS.lock();
            (from..MAX_MEMOBJS).find_map(|i| {
                let active = regions[i].active;
                let st = regions[i].paged.as_mut().filter(|st| active && st.pinned && st.maps == 0)?;
                st.pinned = false;
                Some((i, st.backing, st.key))
            })
        };
        let Some((i, b, key)) = next else { return };
        from = i + 1;
        b.unpin(&key);
    }
}

/// One user less of the file object `r`.
pub fn memobj_paged_users_drop_ref(r: u32) {
    let mut regions = MEMOBJS.lock();
    if let Ok(i) = paged_slot(&regions, r) {
        if let Some(st) = regions[i].paged.as_mut() {
            st.users = st.users.saturating_sub(1);
        }
    }
}

/// Is the file the object `r` caches destroyed ([`PageBacking::gone`])?
pub fn memobj_paged_gone_ref(r: u32) -> bool {
    let (b, key) = {
        let regions = MEMOBJS.lock();
        let Some(st) = paged_slot(&regions, r).ok().and_then(|i| regions[i].paged.as_ref()) else { return false };
        (st.backing, st.key)
    };
    b.gone(&key)
}

/// Users of the file object `r`; 0 for an object that is gone.
pub fn memobj_paged_users_ref(r: u32) -> u32 {
    let regions = MEMOBJS.lock();
    paged_slot(&regions, r).ok().and_then(|i| regions[i].paged.as_ref().map(|st| st.users)).unwrap_or(0)
}


fn paged_frame(r: u32, idx: usize, write: bool, pin: bool) -> Result<usize, PagedError> {
    for _ in 0..PAGED_TRIES {
        if write {
            let regions = MEMOBJS.lock();
            let i = paged_slot(&regions, r)?;
            if regions[i].perms != MemPerms::ReadWrite {
                return Err(MemObjError::Cap(CapError::MissingPerms).into());
            }
        }
        paged_page_in(r, idx)?;
        let mut regions = MEMOBJS.lock();
        let i = paged_slot(&regions, r)?;
        let o = &mut regions[i];
        let Some(phys) = o.frame(idx) else {
            continue; // dropped between the fill and here: bring it in again
        };
        if let Some(st) = o.paged.as_mut() {
            if write {
                st.dirty |= 1u64 << idx;
            }
        }
        if pin {
            o.installing[idx] = o.installing[idx].saturating_add(1);
        }
        return Ok(phys);
    }
    Err(MemObjError::Busy.into())
}

/// The shared body of [`memobj_paged_read_ref`] and [`memobj_paged_write_ref`].
enum PagedIo<'a> {
    Read(&'a mut [u8]),
    Write(&'a [u8]),
}

fn paged_io(r: u32, off: usize, mut io: PagedIo<'_>) -> Result<(usize, usize), PagedError> {
    let page = azos_arch::PAGE_SIZE;
    let len = match &io {
        PagedIo::Read(b) => b.len(),
        PagedIo::Write(b) => b.len(),
    };
    if let PagedIo::Write(_) = io {
        let regions = MEMOBJS.lock();
        let i = paged_slot(&regions, r)?;
        if regions[i].perms != MemPerms::ReadWrite {
            return Err(MemObjError::Cap(CapError::MissingPerms).into());
        }
    }
    let mut done = 0usize;
    let mut newly = 0usize;
    let mut misses = 0usize;
    while done < len {
        let step: Result<Option<usize>, PagedError> = {
            let mut regions = MEMOBJS.lock();
            let i = paged_slot(&regions, r)?;
            let o = &mut regions[i];
            let Some(st) = o.paged else { return Err(MemObjError::BadArg.into()) };
            let Some(pos) = off.checked_add(done) else { break };
            let idx = pos / page;
            // The end of the window, or of the file: a short count, not an error.
            let file_pos = st.first.saturating_mul(page as u64).saturating_add(pos as u64);
            if idx >= o.page_count || file_pos >= st.size {
                break;
            }
            let n = (len - done).min(page - pos % page).min((st.size - file_pos).min(usize::MAX as u64) as usize);
            let phys = o.frame(idx).unwrap_or(0);
            if phys == 0 {
                Ok(None)
            } else if matches!(io, PagedIo::Write(_)) && st.flushing & (1u64 << idx) != 0 {
                // The write-back is reading this frame without the lock.
                drop(regions);
                return if done > 0 { Ok((done, newly)) } else { Err(MemObjError::Busy.into()) };
            } else {
                // SAFETY: a resident page of the object, with the table locked.
                let frame = unsafe { frame_bytes(phys) };
                let at = pos % page;
                match &mut io {
                    PagedIo::Read(b) => b[done..done + n].copy_from_slice(&frame[at..at + n]),
                    PagedIo::Write(b) => {
                        frame[at..at + n].copy_from_slice(&b[done..done + n]);
                        if let Some(st) = o.paged.as_mut() {
                            newly += usize::from(st.dirty & (1u64 << idx) == 0);
                            st.dirty |= 1u64 << idx;
                        }
                    }
                }
                Ok(Some(n))
            }
        };
        match step {
            Ok(Some(n)) => {
                done += n;
                misses = 0;
            }
            Ok(None) => {
                misses += 1;
                if misses > PAGED_TRIES {
                    return if done > 0 { Ok((done, newly)) } else { Err(MemObjError::Busy.into()) };
                }
                if let Err(e) = paged_page_in(r, (off + done) / page) {
                    return if done > 0 { Ok((done, newly)) } else { Err(e) };
                }
            }
            Err(e) => return if done > 0 { Ok((done, newly)) } else { Err(e) },
        }
    }
    Ok((done, newly))
}

/// Read up to `dst.len()` bytes of Paged object `r` from byte `off` of its
/// window. A missing page is read from the file first. A short read is the
/// window or the file ending. The copy holds the table lock, so no frame is
/// held after the call.
pub fn memobj_paged_read_ref(r: u32, off: usize, dst: &mut [u8]) -> Result<usize, PagedError> {
    paged_io(r, off, PagedIo::Read(dst)).map(|(n, _)| n)
}

/// Write `src` at byte `off` of the Paged window. Stops at the file's end (the
/// cache never lengthens it): bytes written, and how many of those pages were
/// clean (what the file layer charges). `Obj(Cap(MissingPerms))` if read-only,
/// `Obj(Busy)` while the page is being written back.
pub fn memobj_paged_write_ref(r: u32, off: usize, src: &[u8]) -> Result<(usize, usize), PagedError> {
    paged_io(r, off, PagedIo::Write(src))
}

/// Write back every dirty page of Paged object `r`, and every page under a
/// writable mapping. The dirty bit clears before the write, so a write during
/// it stays dirty; a failed write is dirty again and is the answer. The caller
/// holds a reference for the call: a freed object would take the frame with it.
pub fn memobj_paged_writeback_ref(r: u32) -> Result<usize, PagedError> {
    let pages = {
        let regions = MEMOBJS.lock();
        regions[paged_slot(&regions, r)?].page_count
    };
    let mut written = 0usize;
    for idx in 0..pages {
        let bit = 1u64 << idx;
        let (backing, key, off, size, phys) = {
            let mut regions = MEMOBJS.lock();
            let i = paged_slot(&regions, r)?;
            let o = &mut regions[i];
            let phys = o.frame(idx).filter(|_| must_flush(o, idx));
            let Some(st) = o.paged.as_mut() else { return Err(MemObjError::BadArg.into()) };
            let Some(phys) = phys.filter(|_| st.flushing & bit == 0) else {
                continue;
            };
            st.dirty &= !bit;
            st.flushing |= bit;
            (st.backing, st.key, paged_file_off(st, idx), st.size, phys)
        };
        // SAFETY: `flushing` is honoured by the clean drop, the forget, the close and the kernel's write; the caller's reference keeps the object, so no last release frees the frame.
        let src = unsafe { frame_bytes(phys) };
        let res = crate::pager::write_back_page(backing, &key, off, size, src);
        {
            let mut regions = MEMOBJS.lock();
            let i = paged_slot(&regions, r)?;
            if let Some(st) = regions[i].paged.as_mut() {
                st.flushing &= !bit;
                if res.is_err() {
                    st.dirty |= bit;
                }
            }
        }
        res.map_err(PagedError::Io)?;
        written += 1;
    }
    Ok(written)
}

/// Give back up to `max_pages` clean cached frames, across every Paged object.
/// A page goes only if cached, not dirty, not under a writable mapping, not
/// being written back, and its object has no pinned holder (the mapping list
/// could miss a PTE): it is unmapped first, then the frame returns. Dirty pages
/// stay ([`memobj_paged_writeback_ref`]).
pub fn memobj_paged_drop_clean(max_pages: usize) -> usize {
    let mut dropped = 0usize;
    // In rounds of at most one batch of frames ([`Reclaim`]), each given back
    // with the table unlocked; a round resumes at the object it stopped in.
    let mut from = 0usize;
    while dropped < max_pages && from < MAX_MEMOBJS {
        let mut freed = Reclaim::new();
        let mut regions = MEMOBJS.lock();
        'objects: for i in from..MAX_MEMOBJS {
            from = i;
            let o = &mut regions[i];
            if !o.active || o.kind != MemKind::Paged || any_pinned(o) {
                from = i + 1;
                continue;
            }
            for idx in 0..o.page_count {
                if dropped >= max_pages || freed.is_full() {
                    break 'objects;
                }
                if o.installing[idx] != 0 {
                    continue;
                }
                let flushing = o.paged.is_some_and(|st| st.flushing & (1u64 << idx) != 0);
                if o.frame(idx).is_none() || flushing || must_flush(o, idx) {
                    continue;
                }
                unmap_frame_in(o, idx);
                freed.take(o, idx);
                dropped += 1;
            }
            from = i + 1;
        }
        drop(regions);
        freed.free();
    }
    record_purge(0, PURGE_PAGE_CACHE, dropped);
    dropped
}

/// What one page-cache reclaim pass did ([`memobj_paged_reclaim`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct PagedReclaim {
    /// Pages written back to their files.
    pub written: usize,
    /// Clean pages whose frames went back to the allocator.
    pub dropped: usize,
    /// Objects whose write-back failed (the file said no): their dirty pages
    /// stay, and only clean pages elsewhere were dropped.
    pub failed: usize,
}

/// The slot index and reference of the first live Paged object at or after
/// slot `from`: the walk of [`memobj_paged_reclaim`]'s write-back, one object
/// per lock hold.
fn paged_object_from(from: usize) -> Option<(usize, u32)> {
    let regions = MEMOBJS.lock();
    (from..MAX_MEMOBJS).find(|&i| regions[i].active && regions[i].kind == MemKind::Paged).map(|i| (i, regions[i].ident))
}

/// Write back every Paged object's dirty pages, then give back up to `max_pages`
/// clean frames (a page just written can go in the same pass). No lock across
/// the file I/O. An object closed between the walk and its write-back is skipped.
pub fn memobj_paged_reclaim(max_pages: usize) -> PagedReclaim {
    let mut out = PagedReclaim::default();
    let mut from = 0;
    while let Some((i, r)) = paged_object_from(from) {
        from = i + 1;
        match memobj_paged_writeback_ref(r) {
            Ok(n) => out.written += n,
            Err(PagedError::Io(_)) => out.failed += 1,
            // Closed since the walk: nothing to write, nothing to drop.
            Err(PagedError::Obj(_)) => {}
        }
    }
    out.dropped = memobj_paged_drop_clean(max_pages);
    out
}

/// What the cache holds of the Paged object `r` names.
pub fn memobj_paged_info_ref(r: u32) -> Result<PagedInfo, MemObjError> {
    let regions = MEMOBJS.lock();
    let i = paged_slot(&regions, r)?;
    let o = &regions[i];
    let Some(st) = o.paged else { return Err(MemObjError::BadArg) };
    let mut info = PagedInfo { first: st.first, size: st.size, resident: 0, dirty: 0, flushing: st.flushing };
    for idx in 0..o.page_count {
        if o.frame(idx).is_some() {
            info.resident |= 1u64 << idx;
            if must_flush(o, idx) {
                info.dirty |= 1u64 << idx;
            }
        }
    }
    Ok(info)
}

/// Unmap and drop pages `from_idx..` of Paged object `o`, dirty ones too.
/// `Busy`, with nothing dropped, while a holder is pinned (the mapping list
/// could miss a PTE) or a page of the range is being written back.
fn paged_forget_locked(o: &mut MemObj, from_idx: usize) -> Result<Reclaim, MemObjError> {
    let mut freed = Reclaim::new();
    if from_idx >= o.page_count {
        return Ok(freed);
    }
    let flushing = o.paged.map_or(0, |st| st.flushing);
    if any_pinned(o)
        || o.installing.iter().any(|&n| n != 0)
        || (from_idx..o.page_count).any(|idx| flushing & (1u64 << idx) != 0)
    {
        return Err(MemObjError::Busy);
    }
    for idx in from_idx..o.page_count {
        if o.frame(idx).is_some() {
            unmap_frame_in(o, idx);
            freed.take(o, idx);
        }
        if let Some(st) = o.paged.as_mut() {
            st.dirty &= !(1u64 << idx);
        }
    }
    Ok(freed)
}

/// Index in the object of the page that holds file byte `byte`, or past the
/// window when the byte is after it (`page_count` at most).
fn paged_page_of(o: &MemObj, st: &PagedState, byte: u64) -> usize {
    let file_page = byte / azos_arch::PAGE_SIZE as u64;
    file_page.saturating_sub(st.first).min(o.page_count as u64) as usize
}

/// Forget pages of Paged object `r` at or after file byte `from`, dirty and
/// unwritten: the file changed under them. Mappings go first. `Obj(Busy)` while
/// a page is being written back or a holder is pinned: nothing was forgotten.
pub fn memobj_paged_forget_ref(r: u32, from: u64) -> Result<(), PagedError> {
    let mut regions = MEMOBJS.lock();
    let i = paged_slot(&regions, r)?;
    let o = &mut regions[i];
    let Some(st) = o.paged else { return Err(MemObjError::BadArg.into()) };
    // A byte inside page `p` keeps the pages before `p` only.
    let idx = paged_page_of(o, &st, from);
    let freed = paged_forget_locked(o, idx)?;
    drop(regions);
    freed.free();
    Ok(())
}

/// The first page a resize of the cache to `new_size` drops.
fn set_size_from(o: &MemObj, st: &PagedState, new_size: u64) -> usize {
    if new_size > st.size { paged_page_of(o, st, st.size) } else { 0 }
}

/// Attach Paged object `r` to a file of `new_size` bytes. The same size is a no-op.
/// A longer file drops the old-end page (zeros past it are file bytes now) and
/// the pages after it; a shorter file drops every page. Dirty pages are written
/// back first, at the old size, and a writable mapping of a page that must go is
/// revoked before that, so a write after the write-back faults and shows as dirty.
/// `Obj(Busy)` if a page that must go stays dirty or in write-back; `Io` if
/// write-back fails (nothing changed).
pub fn memobj_paged_set_size_ref(r: u32, new_size: u64) -> Result<(), PagedError> {
    for _ in 0..PAGED_TRIES {
        let old = {
            let regions = MEMOBJS.lock();
            let i = paged_slot(&regions, r)?;
            let o = &regions[i];
            let size = o.paged.map_or(0, |st| st.size);
            if let Some(st) = o.paged.filter(|_| size != new_size) {
                for idx in set_size_from(o, &st, new_size)..o.page_count {
                    if o.frame(idx).is_some() && writable_mapped(o, idx) {
                        unmap_frame_in(o, idx);
                    }
                }
            }
            size
        };
        if old == new_size {
            return Ok(());
        }
        memobj_paged_writeback_ref(r)?;
        let mut regions = MEMOBJS.lock();
        let i = paged_slot(&regions, r)?;
        let o = &mut regions[i];
        let Some(st) = o.paged else { return Err(MemObjError::BadArg.into()) };
        if st.size != old {
            continue; // attached at another size meanwhile: decide again
        }
        let from = set_size_from(o, &st, new_size);
        // Dirtied since the write-back: the loop writes it at the old size.
        if (from..o.page_count).any(|idx| st.dirty & (1u64 << idx) != 0) {
            continue;
        }
        let freed = paged_forget_locked(o, from)?;
        if let Some(st) = o.paged.as_mut() {
            st.size = new_size;
        }
        drop(regions);
        freed.free();
        return Ok(());
    }
    Err(MemObjError::Busy.into())
}

/// End one window's page cache: write back, then drop the kernel's reference.
/// `Obj(Busy)` while another task holds a reference, or after a few passes that
/// each found the pages dirty again. A write-back error leaves the object.
pub fn memobj_paged_close_ref(r: u32) -> Result<(), PagedError> {
    for _ in 0..PAGED_TRIES {
        memobj_paged_writeback_ref(r)?;
        let mut regions = MEMOBJS.lock();
        let i = paged_slot(&regions, r)?;
        let o = &mut regions[i];
        if total_refs(o) != 1 || o.paged.is_some_and(|st| st.pinned && st.maps == 0) {
            return Err(MemObjError::Busy.into());
        }
        let busy = (0..o.page_count).any(|idx| {
            o.frame(idx).is_some()
                && (must_flush(o, idx) || o.paged.is_some_and(|st| st.flushing & (1u64 << idx) != 0))
        });
        if busy {
            continue; // written again since the pass: flush that too
        }
        let freed = release_locked(o, MEMOBJ_KERNEL_OWNER);
        drop(regions);
        return freed.map(Reclaim::free).ok_or(MemObjError::Busy.into());
    }
    Err(MemObjError::Busy.into())
}

// The purge writes nothing: the owner rebuilds what it dropped. Beside it, a
// clean cache page is re-read and a compressed page is restored on a fault.

/// `Rule::Purge`'s `what`: the page cache.
const PURGE_PAGE_CACHE: u64 = 1;
/// `Rule::Purge`'s `what`: anonymous pages (a volatile object's).
const PURGE_ANON: u64 = 2;

/// One `Rule::Purge` for `pages` dropped, Domain `key` (0: the machine).
/// No lock held: a record may flush to the medium. Nothing for no pages.
fn record_purge(key: u32, what: u64, pages: usize) {
    if pages != 0 {
        let bytes = (pages * azos_arch::PAGE_SIZE) as u64;
        azos_decision::record(azos_decision::Rule::Purge, azos_decision::Verdict::Admit, key, [what, bytes, 0]);
    }
}

/// Mark volatile object `r` droppable (`volatile`) or in use (`!volatile`).
/// `true`: already purged, contents gone, state unchanged. `BadArg` without
/// [`ATTR_VOLATILE`]. `Cap(MissingPerms)` unless `tid` owns it: a share must
/// not make it droppable under the others.
pub fn memobj_set_volatile_ref(tid: u32, r: u32, volatile: bool) -> Result<bool, MemObjError> {
    let key = holder_key(tid).ok_or(MemObjError::Closed)?;
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let o = &mut regions[i];
    if o.attrs & ATTR_VOLATILE == 0 {
        return Err(MemObjError::BadArg);
    }
    if o.owner_key != key {
        return Err(MemObjError::Cap(CapError::MissingPerms));
    }
    if o.purge == PurgeState::Purged {
        return Ok(true);
    }
    o.purge = if volatile { PurgeState::Volatile } else { PurgeState::Held };
    Ok(false)
}

/// Keep a volatile object from being purged while its mapping is built.
/// Leaves are installed before the record is booked; a purge in between would
/// free frames under them. Takes the kernel reference [`memobj_purge_volatile`]
/// respects; give it back with [`memobj_frames_unpin`]. `Ok(false)` if not
/// volatile, `Purged` if already gone, `Closed` if the holder table is full.
pub fn memobj_pin_for_map(r: u32) -> Result<bool, MemObjError> {
    let mut regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    let o = &mut regions[i];
    if o.attrs & ATTR_VOLATILE == 0 {
        return Ok(false);
    }
    if o.purge == PurgeState::Purged {
        return Err(MemObjError::Purged);
    }
    acquire_locked(o, MEMOBJ_KERNEL_OWNER).ok_or(MemObjError::Closed)?;
    Ok(true)
}

/// May reclaim take this object's frames now? `mem_locked` answers whether a
/// Domain key is on a `mem = "locked"` row. Frames a gone clone shared are
/// sole again first.
fn purgeable(o: &mut MemObj, mem_locked: fn(u32) -> bool) -> bool {
    reclaim_sole_frames(o);
    // Canaries: `memobj-purge-held-canary` takes an object in use too;
    // `memobj-purge-kernel-held-canary`: the kernel's own reference
    // (`memobj_frames_pin`: direct-map addresses of the frames; a guest's RAM)
    // does not stop the purge; `memobj-purge-locked-canary`: a `mem = "locked"`
    // Domain's object is taken like any other. The Domain is asked last:
    // `mem_locked` scans the tasks.
    o.active
        && o.attrs & ATTR_VOLATILE != 0
        && (o.purge == PurgeState::Volatile || (cfg!(feature = "memobj-purge-held-canary") && o.purge == PurgeState::Held))
        && o.cow_shared == 0
        && !any_pinned(o)
        && !(o.holders.iter().any(|h| h.refs > 0 && h.key == MEMOBJ_KERNEL_OWNER) && !cfg!(feature = "memobj-purge-kernel-held-canary"))
        && !(o.charge_key != 0 && mem_locked(o.charge_key) && !cfg!(feature = "memobj-purge-locked-canary"))
}

/// Take the frames of volatile object `o`: unmap it from every holder, take the
/// frames out, give the charge back. Table lock held. The Domain that was
/// charged, the pages taken, and their frames to free after the lock.
fn purge_locked(o: &mut MemObj) -> (u32, usize, Reclaim) {
    let mut freed = Reclaim::new();
    for hi in 0..MAX_MEMOBJ_HOLDERS {
        let h = &mut o.holders[hi];
        if h.is_mapped() {
            let (root, va, pages) = (h.root(), h.map_va, h.map_pages);
            h.clear_mapping();
            // The PTEs go now, shot down on every hart, before a frame is
            // freed; the records are the holder's to drop, as after a MOVE.
            unmap_range(root, va, pages);
            note_stale();
        }
    }
    let pages = o.page_count;
    for idx in 0..pages {
        freed.take(o, idx);
    }
    // The frames are not the Domain's any more; zeroed so the last release does
    // not give them back a second time. The metadata's charge (`meta_key`)
    // stays until the object does.
    let key = o.charge_key;
    if key != 0 {
        host().discharge(key, pages as u32);
        o.charge_key = 0;
    }
    o.purge = PurgeState::Purged;
    (key, pages, freed)
}

/// Drop volatile objects until `max_pages` pages are free, or none is left.
/// Stage 0: nothing is written. `mem_locked` keeps a `mem = "locked"` Domain.
/// One `Rule::Purge` record per object, lock not held. An object goes whole, so
/// the answer may pass `max_pages` by less than one object.
pub fn memobj_purge_volatile(max_pages: usize, mem_locked: fn(u32) -> bool) -> usize {
    let mut freed = 0usize;
    let mut from = 0usize;
    while freed < max_pages {
        let mut regions = MEMOBJS.lock();
        let Some(i) = (from..MAX_MEMOBJS).find(|&i| purgeable(&mut regions[i], mem_locked)) else { break };
        from = i + 1;
        let (key, pages, frames) = purge_locked(&mut regions[i]);
        drop(regions);
        frames.free();
        record_purge(key, PURGE_ANON, pages);
        freed += pages;
    }
    freed
}

/// The name the compressed pool gives the object `ident`: an odd value, never
/// the key of an address space (those name aligned objects).
pub fn pool_container(ident: u32) -> u64 {
    (u64::from(ident) << 1) | 1
}

/// The object a pool container names, if it names one.
pub fn container_ident(container: u64) -> Option<u32> {
    (container & 1 == 1).then_some((container >> 1) as u32)
}

/// Charged to `key`, Anon, opted in, and no holder pins its memory. The stable
/// half of eligibility; [`swap_ready`] is the half that changes.
///
/// Canary `swappable-ignored-canary`: the attribute is not read, so a plain
/// object is taken like an opted-in one. Canary `object-mapper-pin-canary`:
/// only the object's owner is asked whether its memory is pinned, not each
/// mapper.
fn swap_candidate(o: &mut MemObj, key: u32) -> bool {
    swap_eligible(o, key) && pinning_holder(o).is_none()
}

/// The object is the storm's by owner, kind and opt-in, whoever maps it.
fn swap_eligible(o: &mut MemObj, key: u32) -> bool {
    reclaim_sole_frames(o);
    let opted = o.attrs & ATTR_SWAPPABLE != 0 || cfg!(feature = "swappable-ignored-canary");
    o.active
        && key != 0
        && o.charge_key == key
        && o.kind == MemKind::Anon
        && opted
        && o.attrs & ATTR_VOLATILE == 0
        && o.cow_shared == 0
}

/// A holder that keeps the object's memory in place: the kernel
/// ([`MEMOBJ_KERNEL_OWNER`]), or a Domain with a task that pins its memory
/// ([`Host::pins_memory`]), whose TID is answered.
///
/// Canary `object-mapper-pin-canary`: only the object's owner is asked whether
/// its memory is pinned, not each holder. Canary `memobj-pin-not-asked-canary`:
/// no Domain is asked, so a real-time holder's object is taken.
fn pinning_holder(o: &MemObj) -> Option<u32> {
    o.holders.iter().filter(|h| h.refs > 0).find_map(|h| {
        if h.key == MEMOBJ_KERNEL_OWNER {
            return Some(h.key);
        }
        let asked = (!cfg!(feature = "object-mapper-pin-canary") || h.key == o.owner_key)
            && !cfg!(feature = "memobj-pin-not-asked-canary");
        if asked { host().pins_memory(h.key) } else { None }
    })
}

/// Is nothing in flight on the object that a reclaimer's unmap could miss?
///
/// Canary `swap-ready-ignored-canary`: an install in flight or a map being
/// built does not stop the take.
fn swap_ready(o: &MemObj, idx: usize) -> bool {
    cfg!(feature = "swap-ready-ignored-canary") || (o.installing[idx] == 0 && !any_pinned(o))
}

/// What the aging pass learned about one swappable object.
#[derive(Clone, Copy, Debug)]
pub struct AgedObject {
    /// The slot to resume the walk at.
    pub next: usize,
    pub ident: u32,
    pub pages: usize,
    /// Bit `i`: page `i` is resident and could be taken.
    pub resident: u64,
    /// Bit `i`: a mapping used page `i` since the last pass.
    pub accessed: u64,
}

/// The next swappable object of Domain `key` at or after slot `from`: resident
/// pages, and pages mappers used since the last pass. `harvest` runs under the
/// table lock. `None` when no object is left.
pub fn memobj_age_next(key: u32, from: usize, harvest: &dyn Fn(usize, usize, usize) -> u64) -> Option<AgedObject> {
    let mut regions = MEMOBJS.lock();
    let i = (from..MAX_MEMOBJS).find(|&i| swap_candidate(&mut regions[i], key))?;
    let o = &regions[i];
    let mut resident = 0u64;
    for idx in 0..o.page_count {
        if o.frame(idx).is_some() && o.transit & (1u64 << idx) == 0 {
            resident |= 1 << idx;
        }
    }
    let mut accessed = 0u64;
    for h in o.holders.iter().filter(|h| h.is_mapped()) {
        let n = h.map_pages.min(o.page_count.saturating_sub(h.map_off));
        if n != 0 && n <= 64 {
            accessed |= harvest(h.root(), h.map_va, n).checked_shl(h.map_off as u32).unwrap_or(0);
        }
    }
    Some(AgedObject { next: i + 1, ident: o.ident, pages: o.page_count, resident, accessed: accessed & resident })
}

/// Is `container` an object charged to the Domain `key` that its storm may
/// ask for pages? For the age table's walk, which keeps Domains apart.
pub fn memobj_swap_owned(container: u64, key: u32) -> bool {
    let Some(r) = container_ident(container) else { return false };
    let mut regions = MEMOBJS.lock();
    live_index(&regions, r).is_ok_and(|i| swap_candidate(&mut regions[i], key))
}

/// Take page `idx` of `ident` out of every mapping for Domain `key`'s storm.
/// The frame is the caller's and the page is in transit. Otherwise nothing
/// moves: not the storm's, something in flight ([`swap_ready`]), or not resident.
pub fn memobj_swap_take(ident: u32, idx: usize, key: u32) -> Take {
    let mut regions = MEMOBJS.lock();
    let Ok(i) = live_index(&regions, ident) else { return Take::Not };
    let o = &mut regions[i];
    let bit = page_bit(idx);
    if idx >= o.page_count || !swap_eligible(o, key) {
        return Take::Not;
    }
    if let Some(mapper) = pinning_holder(o) {
        // The kernel's own reference is a plain refusal; a process that pins
        // its memory is the storm's to say it left the object alone.
        return if mapper == MEMOBJ_KERNEL_OWNER { Take::Not } else { Take::Pinned { mapper, pages: o.page_count } };
    }
    if !swap_ready(o, idx) || o.frame(idx).is_none() || o.transit & bit != 0 {
        return Take::Not;
    }
    // Leaves go in this hold, before the frame stops being the object's
    // (`transit` blocks a new install); the shootdown is after, so no call
    // waits behind the IPIs. Canary `swap-rmap-skip-canary`: the leaves stay.
    let mut shots: [Shot; MAX_MEMOBJ_HOLDERS] = [None; MAX_MEMOBJ_HOLDERS];
    if !cfg!(feature = "swap-rmap-skip-canary") && !clear_frame_in(o, idx, &mut shots) {
        // A leaf the clear may not touch: the frame stays. Leaves that did go are shot down.
        drop(regions);
        shoot_down(&shots);
        return Take::Not;
    }
    let Some(frame) = o.frame(idx) else { return Take::Not };
    o.clear_frame(idx);
    o.transit |= bit;
    if cfg!(feature = "take-shootdown-under-table-canary") {
        shoot_down(&shots);
    }
    drop(regions);
    if !cfg!(feature = "take-shootdown-under-table-canary") {
        shoot_down(&shots);
    }
    Take::Frame(frame)
}

/// Host suites only: is the object table held right now? What a shootdown hook
/// asks to tell a take that shoots after its hold from one that shoots in it.
#[cfg(not(target_os = "none"))]
pub fn shim_table_held() -> bool {
    MEMOBJS.try_lock().is_none()
}

/// What [`memobj_swap_take`] found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Take {
    /// The page is out of every mapping and the frame is the caller's.
    Frame(usize),
    /// A process that maps the object pins its memory: the object is left alone.
    Pinned { mapper: u32, pages: usize },
    /// Not the storm's, or not takable now.
    Not,
}

/// The store of page `idx` succeeded: the pool holds the bytes, the page is
/// out. `false` when the object is gone or is not the one the store began on:
/// the caller drops the pool's copy.
pub fn memobj_swap_publish(ident: u32, idx: usize) -> bool {
    let mut regions = MEMOBJS.lock();
    let Ok(i) = live_index(&regions, ident) else { return false };
    let o = &mut regions[i];
    let bit = page_bit(idx);
    if idx >= o.page_count || o.transit & bit == 0 || o.out & bit != 0 {
        return false;
    }
    o.transit &= !bit;
    o.out |= bit;
    true
}

/// The store of page `idx` did not happen: `frame` is the object's again. No
/// leaf is written; the next access faults and installs it. `false` when the
/// object is gone: the frame is the caller's to free.
pub fn memobj_swap_put_back(ident: u32, idx: usize, frame: usize) -> bool {
    let mut regions = MEMOBJS.lock();
    let Ok(i) = live_index(&regions, ident) else { return false };
    let o = &mut regions[i];
    let bit = page_bit(idx);
    if idx >= o.page_count || o.transit & bit == 0 || o.out & bit != 0 || o.frame(idx).is_some() {
        return false;
    }
    // Canary `swap-put-back-lost-canary`: the frame is not given back to the
    // page, and the caller believes it was.
    if !cfg!(feature = "swap-put-back-lost-canary") {
        o.set_frame(idx, frame);
    }
    o.transit &= !bit;
    true
}

/// What a fault on a mapped page of a shared object finds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjLook {
    /// The page is resident: install this frame, writable as the mapping is.
    /// The object holds off every take until [`memobj_install_done_ref`].
    Frame { frame: usize, write: bool },
    /// A store or another fault's restore is moving the page: wait for it to
    /// end, look again.
    Wait,
    /// The page is out and this fault owns the way back:
    /// [`memobj_restore_install`] or [`memobj_restore_abort`] ends it.
    Restore,
    /// Not the pager's: the object is gone, the mapping does not reach the
    /// page, or the page has neither a frame nor a copy.
    Gone,
}

/// Decide a fault of the address space `root` on page `idx` of the object `r`
/// names, from the object's state under its lock.
pub fn memobj_fault_look(r: u32, root: usize, idx: usize) -> ObjLook {
    let mut regions = MEMOBJS.lock();
    let Ok(i) = live_index(&regions, r) else { return ObjLook::Gone };
    let o = &mut regions[i];
    let Some(write) = o.holders.iter().find(|h| h.is_mapped() && h.root() == root && h.maps_page(idx)).map(|h| h.map_write) else {
        // A mapping being booked (its leaves are made, its record is not yet) is
        // a retry for a sibling thread that touches it, not a bad address.
        // Canary `swap-building-gone-canary`: it is a bad address.
        let booking = o.holders.iter().any(MemHolder::leaves_in_flight) && !cfg!(feature = "swap-building-gone-canary");
        o.booking_waited |= booking;
        return if booking { ObjLook::Wait } else { ObjLook::Gone };
    };
    let bit = page_bit(idx);
    if idx >= o.page_count {
        return ObjLook::Gone;
    }
    // Canary `swap-transit-ignored-canary`: a page being stored is taken for a
    // page that has no copy.
    if o.transit & bit != 0 && !cfg!(feature = "swap-transit-ignored-canary") {
        return ObjLook::Wait;
    }
    if o.out & bit != 0 {
        o.transit |= bit;
        return ObjLook::Restore;
    }
    match o.frame(idx) {
        None => ObjLook::Gone,
        Some(frame) => {
            o.installing[idx] = o.installing[idx].saturating_add(1);
            ObjLook::Frame { frame, write }
        }
    }
}

/// What [`memobj_claim_restore`] found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RestoreClaim {
    /// The page is out and the caller owns the way back (as `ObjLook::Restore`).
    Claimed,
    /// The page is in memory.
    Resident,
    /// A store or another restore is moving it: wait, ask again.
    Moving,
    /// The object is gone or the page is past it.
    Gone,
}

/// Claim the restore of page `idx` of the object `r` names without a fault:
/// what the admission of a process that pins memory does for every page of
/// the objects it holds.
pub fn memobj_claim_restore(r: u32, idx: usize) -> RestoreClaim {
    let mut regions = MEMOBJS.lock();
    let Ok(i) = live_index(&regions, r) else { return RestoreClaim::Gone };
    let o = &mut regions[i];
    let bit = 1u64 << idx.min(63);
    if idx >= o.page_count {
        return RestoreClaim::Gone;
    }
    if o.transit & bit != 0 {
        return RestoreClaim::Moving;
    }
    if o.out & bit == 0 {
        return RestoreClaim::Resident;
    }
    o.transit |= bit;
    RestoreClaim::Claimed
}

/// Does reclaim leave the memory of `tid`'s Domain alone ([`Host::pins_memory`])?
/// What `MEMOBJ_RESTORE` asks before it restores for the caller.
pub fn memobj_holder_pins(tid: u32) -> bool {
    holder_key(tid).and_then(|k| host().pins_memory(k)).is_some()
}

/// The packed reference and page count of the first swappable object at or after
/// slot `from` that `tid` holds and has a page out or moving, and where to go on.
pub fn memobj_out_object_of(tid: u32, from: usize) -> Option<(usize, u32, usize)> {
    let key = holder_key(tid)?;
    out_object(from, |h| h.key == key)
}

/// [`memobj_out_object_of`] for every process of the Domain `key`: what its
/// lock brings back (`pager::restore_domain_objects`).
pub fn memobj_out_object_in_domain(key: u32, from: usize) -> Option<(usize, u32, usize)> {
    out_object(from, |h| h.key == key)
}

fn out_object(from: usize, holds: impl Fn(&MemHolder) -> bool) -> Option<(usize, u32, usize)> {
    let regions = MEMOBJS.lock();
    (from..MAX_MEMOBJS)
        .find(|&i| {
            let o = &regions[i];
            o.active && o.attrs & ATTR_SWAPPABLE != 0 && away_pages(o) != 0 && o.holders.iter().any(|h| h.refs > 0 && holds(h))
        })
        .map(|i| (i + 1, regions[i].ident, regions[i].page_count))
}

/// Does `tid`, holding `r`, pin its memory while a page is out or moving?
/// Admission brings those pages back; a later map is refused rather than waited.
/// Once the holder exists no take reaches the object.
pub fn memobj_pins_with_pages_away(tid: u32, r: u32) -> Result<bool, MemObjError> {
    let pins = memobj_holder_pins(tid);
    let regions = MEMOBJS.lock();
    let i = live_index(&regions, r)?;
    Ok(away_pages(&regions[i]) != 0 && pins)
}

/// End the hold a [`memobj_fault_look`] `Frame` answer put on `r`.
pub fn memobj_install_done_ref(r: u32, idx: usize) {
    let mut regions = MEMOBJS.lock();
    if let Ok(i) = live_index(&regions, r) {
        if let Some(n) = regions[i].installing.get_mut(idx) {
            *n = n.saturating_sub(1);
        }
    }
}

/// The restore of page `idx` has its bytes in `frame`: the page is resident
/// again. `false` when the object ended meanwhile (the caller frees the frame).
pub fn memobj_restore_install(r: u32, idx: usize, frame: usize) -> bool {
    let mut regions = MEMOBJS.lock();
    let Ok(i) = live_index(&regions, r) else { return false };
    let o = &mut regions[i];
    let bit = page_bit(idx);
    if idx >= o.page_count || o.transit & bit == 0 || o.out & bit == 0 || o.frame(idx).is_some() {
        return false;
    }
    // Charged in the hold that clears `out`: an object that ends right after
    // gives back what is resident, this page included, and the charge is there.
    if o.charge_key != 0 {
        host().charge_restore(o.charge_key);
    }
    o.set_frame(idx, frame);
    o.out &= !bit;
    o.transit &= !bit;
    true
}

/// The restore of page `idx` failed: the page stays out, free for another try.
pub fn memobj_restore_abort(r: u32, idx: usize) {
    let mut regions = MEMOBJS.lock();
    if let Ok(i) = live_index(&regions, r) {
        if idx < regions[i].page_count {
            regions[i].transit &= !(1u64 << idx);
        }
    }
}

/// Pages of `o` that are out or moving: what a MOVE or a clone is refused for.
///
/// Canary `swap-away-guards-canary`: nothing is ever away.
fn away_pages(o: &MemObj) -> u32 {
    if cfg!(feature = "swap-away-guards-canary") { 0 } else { (o.out | o.transit).count_ones() }
}

// `memobj_create_cap` mints the cap with the region and frees the region if the grant fails.

/// Errors returned by the typed `shm_*_cap` functions.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MemObjError {
    /// Capability dereference failed (stale / wrong kind / missing perms).
    Cap(CapError),
    /// Out of memory or no free region slot.
    NoMem,
    /// Caller asked for 0 pages or > [`MAX_MEMOBJ_PAGES`].
    BadArg,
    /// Region doesn't exist or has been released.
    Closed,
    /// Cap-table slot table is full — the region was rolled back.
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
    for i in 0..MAX_MEMOBJS {
        regions[i] = MemObj::empty();
        regions.next_gen[i] = 1;
    }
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
mod tests {
    use super::*;
    use crate::cap::objref;
    use crate::memobj_cap::*;
    use core::sync::atomic::AtomicUsize;
    use crate::cap::targets::{IoRing, Shm};
    use crate::cap::{Cap, CapPerms};
    use crate::cap_store;

    // A TID below `MAX_TASKS` is the task-pool slot of the same number.
    const A: u32 = 21;
    const B: u32 = 22;
    const C: u32 = 23;
    const STALE: MemObjError = MemObjError::Cap(CapError::Stale);

    /// The page shim is shared with the io_ring and port suites.
    fn setup() -> std::sync::MutexGuard<'static, ()> {
        let g = crate::harness::serial();
        __memobj_reset_for_tests();
        for tid in [A, B, C] {
            cap_store::reset(tid);
        }
        g
    }

    const MAP_OP: u16 = azos_abi::invoke::op(azos_abi::cap::CapKind::MemObj, azos_abi::invoke::CLASS_CTL, 0);

    fn create(tid: u32) -> (Cap<Shm>, u32) {
        let cap = memobj_create_cap(tid, 1, &MemSpec::anon(MemPerms::ReadWrite)).expect("create");
        (cap, cap_store::get(tid, cap, CapPerms::READ).expect("a fresh capability resolves"))
    }

    fn mint(tid: u32, r: u32) -> Cap<Shm> {
        objref::grant_packed::<Shm>(tid, CapPerms::RW, r).expect("mint")
    }

    fn acquire(tid: u32, cap: Cap<Shm>) -> Result<usize, MemObjError> {
        cap_store::with_table(tid, |t| memobj_acquire_cap(tid, t, cap, azos_abi::invoke::MEMOBJ_ACQUIRE))
            .expect("a live tid")
            .map(|(pages, _)| pages)
    }

    fn release(tid: u32, cap: Cap<Shm>) -> Result<(), MemObjError> {
        cap_store::with_table(tid, |t| memobj_release_cap(tid, t, cap)).expect("a live tid")
    }

    fn refs(shm_id: u32) -> Option<u32> {
        memobj_info(shm_id).map(|(_, refs, _)| refs)
    }

    fn rows(r: u32) -> usize {
        let regions = MEMOBJS.lock();
        let i = live_index(&regions, r).expect("a live object");
        regions[i].holders.iter().filter(|h| h.refs > 0).count()
    }

    /// `tid` runs in the address space `root` until `f` returns, and its exit ends that space.
    fn in_space(tid: u32, root: usize, f: impl FnOnce()) {
        azos_sched::shim_set_space(tid, root);
        f();
        azos_sched::shim_set_space(tid, 0);
    }

    /// `thread` is a second thread of `leader`'s Domain until dropped.
    struct Thread(u32);
    impl Thread {
        fn of(thread: u32, leader: u32) -> Self {
            azos_sched::shim_join_domain(thread, leader);
            Thread(thread)
        }
    }
    impl Drop for Thread {
        fn drop(&mut self) {
            azos_sched::shim_join_domain(self.0, 0);
        }
    }

    /// **Canary.** `memobj-holder-per-thread-canary`: holders are keyed by the
    /// thread again, so B takes a row of its own.
    #[test]
    fn two_threads_of_one_domain_hold_one_row() {
        let _g = setup();
        let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
        let _t = Thread::of(B, A);
        assert_eq!(memobj_acquire_ref(B, r).map(|(n, _)| n), Ok(1));
        assert_eq!(rows(r), 1, "one Domain, one holder row");
        assert_eq!(refs(LAYOUT.idx(r)), Some(2));
        let key = holder_key(A).unwrap();
        assert_eq!(holder_key(B).unwrap(), key, "the thread names its Domain");
        assert_eq!(memobj_owner(LAYOUT.idx(r)), Some(key), "the Domain owns it");
        drop(_t);
        memobj_release_all(A);
        assert_eq!(refs(LAYOUT.idx(r)), None, "the last member took the references with it");
    }

    /// **Canary.** `memobj-holder-tid-fallback-canary`: the dead TID keys its
    /// own row, which is A's.
    #[test]
    fn a_tid_that_names_no_task_books_nothing() {
        let _g = setup();
        let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
        let dead = holder_key(A).unwrap();
        assert!(azos_sched::idx_for_tid(dead).is_none(), "a TID that names no task");
        assert_eq!(memobj_acquire_ref(dead, r).err(), Some(MemObjError::Closed));
        assert_eq!(memobj_release_ref(dead, r).err(), Some(MemObjError::Closed));
        assert_eq!(memobj_move(A, dead, r).err(), Some(MemObjError::BadArg));
        assert_eq!(refs(LAYOUT.idx(r)), Some(1), "A's reference is untouched");
        assert!(memobj_create_ref(dead, 1, MemPerms::ReadWrite).is_none(), "and nothing is made for it");
        memobj_release_all(A);
        assert_eq!(refs(LAYOUT.idx(r)), None);
    }

    /// **Canary.** The guard in `memobj_release_all` dropped: B's exit gives the
    /// Domain's references back (see `memobj-release-at-thread-exit-canary`).
    #[test]
    fn a_threads_exit_keeps_the_domains_reference() {
        let _g = setup();
        let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
        let t = Thread::of(B, A);
        memobj_acquire_ref(B, r).expect("acquire");
        memobj_release_all(B);
        assert_eq!(refs(LAYOUT.idx(r)), Some(2), "a thread's exit released the Domain's references");
        drop(t);
        memobj_release_all(A);
        assert_eq!(refs(LAYOUT.idx(r)), None);
    }

    /// **Canary.** `memobj-release-at-thread-exit-canary`: B's exit releases the
    /// Domain's references and the frames go back while A still holds the object.
    #[test]
    fn the_domains_charge_comes_back_once_at_the_last_member() {
        let _g = setup();
        let before = azos_sched::shim_charged(A);
        let r = memobj_create_ref(A, 2, MemPerms::ReadWrite).expect("create");
        assert_eq!(azos_sched::shim_charged(A), before + 2, "the frames are the Domain's");
        let t = Thread::of(B, A);
        memobj_acquire_ref(B, r).expect("acquire");
        memobj_release_all(B);
        assert_eq!(azos_sched::shim_charged(A), before + 2, "a thread's exit gave the charge back");
        drop(t);
        memobj_release_all(A);
        assert_eq!(azos_sched::shim_charged(A), before, "the last member returns it, once");
        assert_eq!(refs(LAYOUT.idx(r)), None);
    }

    /// **Canary.** `memobj-holder-per-thread-canary`: B and D are two holders,
    /// so the second MOVE goes through.
    #[test]
    fn the_move_receiver_is_the_domain() {
        let _g = setup();
        let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
        let t = Thread::of(C, B);
        assert!(memobj_move(A, C, r).expect("move").transferred);
        assert_eq!(memobj_owner(LAYOUT.idx(r)), Some(holder_key(B).unwrap()), "the receiver's Domain owns it");
        assert_eq!(memobj_move(B, C, r).err(), Some(MemObjError::BadArg), "B and C are one Domain");
        assert_eq!(rows(r), 1);
        drop(t);
        memobj_release_all(B);
        assert_eq!(refs(LAYOUT.idx(r)), None);
    }

    /// **Canary.** `memobj-holder-per-thread-canary`: B is a fresh owner with a
    /// quota of its own.
    #[test]
    fn the_object_quota_is_the_domains() {
        let _g = setup();
        let t = Thread::of(B, A);
        let made: Vec<u32> = (0..MAX_MEMOBJS_PER_DOMAIN).map(|_| memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("under quota")).collect();
        assert!(memobj_create_ref(B, 1, MemPerms::ReadWrite).is_none(), "a thread of the Domain is over its quota");
        let other = memobj_create_ref(C, 1, MemPerms::ReadWrite).expect("another Domain has its own");
        drop(t);
        memobj_release_all(A);
        memobj_release_all(C);
        assert_eq!((made.len(), refs(LAYOUT.idx(other))), (MAX_MEMOBJS_PER_DOMAIN, None));
    }

    /// **Canary (by hand).** In `memobj_with_word_ref`, `drop(regions)`
    /// before calling `f`: red on "the region table was unlocked during the load".
    #[test]
    fn the_notify_word_is_loaded_with_the_region_table_locked() {
        let _g = setup();
        let (_cap, r) = create(A);
        let phys = memobj_page_phys_ref(r, 0).unwrap().unwrap();
        let w = azos_mm::addr::phys_to_virt(phys) + 8;
        unsafe { (*(w as *const AtomicU32)).store(0x5eed_f00d, Ordering::Release) };
        let (v, unlocked) = memobj_with_word_ref(r, 8, |word| {
            (word.load(Ordering::Acquire), __memobj_table_unlocked_for_tests())
        })
        .expect("a live reference")
        .expect("offset 8 is inside the region");
        assert_eq!(v, 0x5eed_f00d, "the word was not read through the region's page");
        assert!(!unlocked, "the region table was unlocked during the load");
        assert!(__memobj_table_unlocked_for_tests(), "the lock outlived the call");
        let page = azos_arch::PAGE_SIZE;
        assert_eq!(memobj_with_word_ref(r, page, |w| w.load(Ordering::Acquire)), Ok(None));
        assert_eq!(memobj_with_word_ref(r, 6, |w| w.load(Ordering::Acquire)), Ok(None));
    }

    /// **Canary (by hand).** Drop the `cow_shared` test: the shared region
    /// hands out its address. Drop the contiguity loop: the broken region does.
    #[test]
    fn a_span_is_the_regions_own_memory_under_the_lock_and_only_when_whole() {
        let _g = setup();
        let page = azos_arch::PAGE_SIZE;
        let (cap, r) = create(A);
        let phys = memobj_page_phys_ref(r, 0).unwrap().unwrap();
        let (base, unlocked) = memobj_with_span_ref(r, 64, |b| {
            unsafe { *(b as *mut u8) = 0x5a };
            (b, __memobj_table_unlocked_for_tests())
        })
        .expect("live")
        .expect("one page, read-write, whole");
        assert_eq!(base, azos_mm::addr::phys_to_virt(phys), "not the region's first frame");
        assert!(!unlocked, "the region table was unlocked during the closure");
        assert_eq!(unsafe { *(base as *const u8) }, 0x5a);
        assert_eq!(memobj_with_span_ref(r, page + 1, |_| ()), Ok(None), "longer than the region");
        assert_eq!(memobj_with_span_ref(r, 0, |_| ()), Ok(None), "an empty span names nothing");

        let set = |f: &dyn Fn(&mut MemObj)| {
            let mut regions = MEMOBJS.lock();
            let i = live_index(&regions, r).unwrap();
            f(&mut regions[i]);
        };
        set(&|o| o.cow_shared = 1);
        assert_eq!(memobj_with_span_ref(r, 8, |_| ()), Ok(None), "a frame a clone shares");
        set(&|o| o.cow_shared = 0);
        set(&|o| o.perms = MemPerms::ReadOnly);
        assert_eq!(memobj_with_span_ref(r, 8, |_| ()), Ok(None), "a read-only region");
        set(&|o| o.perms = MemPerms::ReadWrite);
        set(&|o| o.attrs = ATTR_NO_KERNEL_MAP);
        assert_eq!(memobj_with_span_ref(r, 8, |_| ()), Ok(None), "an object the kernel does not map");
        set(&|o| o.attrs = 0);
        assert_eq!(memobj_with_span_ref(r, 8, |_| ()).map(|o| o.is_some()), Ok(true), "back to whole");

        // Two pages, the second not the frame after the first.
        let two = memobj_create_cap(A, 2, &MemSpec::anon(MemPerms::ReadWrite)).expect("two pages");
        let r2 = cap_store::get(A, two, CapPerms::READ).expect("resolves");
        let fix = |delta: usize| {
            let mut regions = MEMOBJS.lock();
            let i = live_index(&regions, r2).unwrap();
            let first = regions[i].frame(0).unwrap();
            regions[i].set_frame(1, first + page + delta);
        };
        fix(0);
        assert!(memobj_with_span_ref(r2, 2 * page, |_| ()).unwrap().is_some(), "contiguous frames");
        let kept = {
            let regions = MEMOBJS.lock();
            regions[live_index(&regions, r2).unwrap()].frame(1).unwrap()
        };
        fix(page);
        assert_eq!(memobj_with_span_ref(r2, 2 * page, |_| ()), Ok(None), "frames that are not contiguous");
        assert!(memobj_with_span_ref(r2, page, |_| ()).unwrap().is_some(), "the first page alone still is");
        {
            // Put the real frame back so the release frees what was allocated.
            let mut regions = MEMOBJS.lock();
            let i = live_index(&regions, r2).unwrap();
            regions[i].set_frame(1, kept);
        }

        cap_store::with_table(A, |t| memobj_release_cap(A, t, cap)).expect("a live tid").expect("released");
        assert_eq!(memobj_with_span_ref(r, 8, |_| ()), Err(STALE), "a released region is never an address");
    }

    #[test]
    fn the_notify_word_is_the_word_the_mapping_shows_on_every_page() {
        let _g = setup();
        const PAGES: usize = 3;
        const VA: usize = 0x4000_0000;
        let page = azos_arch::PAGE_SIZE;
        let cap = memobj_create_cap(A, PAGES, &MemSpec::anon(MemPerms::ReadWrite)).expect("create");
        let r = cap_store::get(A, cap, CapPerms::READ).expect("a fresh capability resolves");
        assert_eq!(memobj_note_mapping_ref(A, r, sp(0x1000), VA, PAGES, MapAccess::RW), Ok(true));
        let mut tag = 0x5100_0000u32;
        for p in 0..PAGES {
            for off in [p * page, p * page + page / 2 + 4, p * page + page - 4] {
                tag += 1;
                assert_eq!(memobj_resolve_mapped(A, VA + off), Some((r, off)));
                assert_eq!(memobj_with_mapped_word(A, VA + off, true, |_, _, w| w.store(tag, Ordering::Release)), Ok(Some(())));
                let v = memobj_with_word_ref(r, off, |word| word.load(Ordering::Acquire));
                assert_eq!(v, Ok(Some(tag)), "offset {off:#x}: the notify word is not the mapped word");
            }
        }
        assert_eq!(memobj_with_word_ref(r, PAGES * page, |w| w.load(Ordering::Acquire)), Ok(None));
        assert_eq!(memobj_resolve_mapped(A, VA + PAGES * page), None);
        assert_eq!(memobj_with_mapped_word(A, VA + PAGES * page, false, |_, _, w| w.load(Ordering::Acquire)), Ok(None));
    }

    /// **Canary (by hand).** `map_off` ignored in `mapped_word_locked`, or in
    /// `maps_page`: red.
    #[test]
    fn a_mapping_that_starts_inside_the_object_is_found_from_its_own_page() {
        let _g = setup();
        let _h = Hooks::install();
        const VA: usize = 0x4000_0000;
        const ROOT: usize = 0xA000;
        let page = azos_arch::PAGE_SIZE;
        let cap = memobj_create_cap(A, 4, &MemSpec::anon(MemPerms::ReadWrite)).expect("create");
        let r = cap_store::get(A, cap, CapPerms::READ).expect("a fresh capability resolves");
        assert_eq!(memobj_note_mapping_at_ref(A, r, sp(ROOT), VA, 2, 2, MapAccess::RW), Ok(true));
        assert_eq!(memobj_resolve_mapped(A, VA), Some((r, 2 * page)));
        assert_eq!(memobj_resolve_mapped(A, VA + page + 8), Some((r, 3 * page + 8)));
        assert_eq!(memobj_resolve_mapped(A, VA + 2 * page), None, "past the mapping");
        assert_eq!(memobj_resolve_mapped(A, VA - page), None, "before it");
        assert_eq!(memobj_mapping_of_ref(A, r), Ok(Some((VA, 2))));

        let regions = MEMOBJS.lock();
        let region = &regions[LAYOUT.idx(r) as usize];
        UNMAPS.lock().unwrap().clear();
        assert_eq!(unmap_frame_in(region, 0), 0, "page 0 is not mapped");
        assert_eq!(unmap_frame_in(region, 1), 0, "nor page 1");
        assert_eq!(unmap_frame_in(region, 3), 1);
        assert_eq!(UNMAPS.lock().unwrap().as_slice(), &[(ROOT, VA + page, 1)], "page 3 is the mapping's second");
        assert!(writable_mapped(region, 2) && writable_mapped(region, 3));
        assert!(!writable_mapped(region, 1) && !writable_mapped(region, 0));
    }

    /// Both split a region offset on `azos_arch::PAGE_SIZE` and mask the page
    /// index after the bounds check (Spectre v1; a speculative load is invisible
    /// here, so the mask is asserted in the source).
    /// **Canary.** Delete the `array_index_nospec` line from
    /// `memobj_with_word_ref`: red, naming it.
    #[test]
    fn no_fixed_page_size_in_the_offset_split() {
        const SRC: &str = include_str!("memobj.rs");
        let body = |name: &str| {
            let start = SRC.find(&format!("fn {name}")).unwrap_or_else(|| panic!("{name} not found"));
            let end = start + SRC[start..].find("\n}\n").expect("end of fn");
            &SRC[start..end]
        };
        for name in ["memobj_with_word_ref", "mapped_word_locked"] {
            let b = body(name);
            assert!(b.contains("azos_arch::PAGE_SIZE"), "{name} does not take the build's granule");
            for fixed in ["4096", "0x1000", "16384", "65536"] {
                assert!(!b.contains(fixed), "{name} splits the offset with a fixed {fixed}");
            }
            let mask = b.find("nospec::array_index_nospec(")
                .unwrap_or_else(|| panic!("{name} indexes the slots without the Spectre v1 mask"));
            let load = b.find(".frame(").expect("frame load");
            assert!(mask < load, "{name} masks after its frame load");
        }
    }

    /// The uncached scan [`memobj_resolve_mapped`]'s cache is held to.
    fn resolve_by_scan(tid: u32, va: usize) -> Option<(u32, usize)> {
        let page = azos_arch::PAGE_SIZE;
        let regions = MEMOBJS.lock();
        for (i, region) in regions.iter().enumerate() {
            if !region.active || region.attrs & ATTR_NO_KERNEL_MAP != 0 {
                continue;
            }
            for h in region.holders.iter() {
                if h.refs == 0 || h.key != holder_key(tid).unwrap() || h.map_va == 0 {
                    continue;
                }
                let span = h.map_pages.min(region.page_count) * page;
                if va >= h.map_va && va - h.map_va < span {
                    let off = va - h.map_va;
                    if region.frame(off / page).is_none() {
                        continue;
                    }
                    return Some((LAYOUT.pack(i as u32, region.generation), off));
                }
            }
        }
        None
    }

    /// Canary `memobj-resolve-stale-canary`: a new mapping does not move
    /// `map_epoch`, so a cached gap keeps answering "no mapping" over it: red.
    #[test]
    fn the_resolve_cache_answers_what_the_scan_answers() {
        let _g = setup();
        let page = azos_arch::PAGE_SIZE;
        // A's cache entry, another process.
        const D: u32 = A + RESOLVE_WAYS as u32;
        let tids = [A, B, D];
        let base = |k: usize| 0x4000_0000 + k * 16 * page;
        let make = || {
            let r = memobj_create_ref(A, 3, MemPerms::ReadWrite).expect("create");
            for t in [B, D] {
                memobj_acquire_ref(t, r).expect("acquire");
            }
            r
        };
        let mut regs = [make(), make(), make()];
        let mut x = 0x2545_F491_4F6C_DD1Du64;
        let mut rnd = |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        let (mut hits, mut misses) = (0, 0);
        for step in 0..4000 {
            let t = tids[rnd(3)];
            let k = rnd(3);
            match rnd(8) {
                0 | 1 => {
                    let _ = memobj_note_mapping_ref(t, regs[k], sp(0x1000), base(k) + rnd(3) * page, 1 + rnd(3), MapAccess::RW);
                }
                2 => {
                    let _ = memobj_take_mapping_ref(t, regs[k]);
                }
                3 => {
                    for t in tids {
                        let _ = memobj_take_mapping_ref(t, regs[k]);
                        while memobj_release_ref(t, regs[k]).is_ok() {}
                    }
                    regs[k] = make();
                }
                _ => {}
            }
            for _ in 0..4 {
                let q = tids[rnd(3)];
                // Mostly around one region's window (a page each side), else anywhere.
                let va = if rnd(4) != 0 {
                    base(rnd(3)) - page + rnd(6 * page / 4) * 4
                } else {
                    base(0) - 2 * page + rnd(52 * page / 4) * 4
                };
                let want = resolve_by_scan(q, va);
                assert_eq!(memobj_resolve_mapped(q, va), want, "step {step}: tid {q} at {va:#x}");
                if want.is_some() { hits += 1 } else { misses += 1 }
            }
        }
        // The walk reaches both answers often (not a vacuous run).
        assert!(hits > 700 && misses > 7000, "{hits} mapped answers, {misses} unmapped");
    }

    /// Canary `memobj-map-unrecorded-canary`: red.
    #[test]
    fn a_failed_map_and_a_kernel_pin_keep_the_frames_where_they_are() {
        let _g = setup();
        let frame = |r| memobj_page_phys_ref(r, 0).unwrap().unwrap();
        let shared = |r| memobj_describe_ref(r).unwrap().cow_shared != 0;

        let failed = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
        let earlier = memobj_clone(A, failed, A, MemPerms::ReadOnly).expect("clone");
        let f = frame(failed);
        let mut pages = [0usize; 1];
        assert_eq!(memobj_map_begin_ref(A, failed, false, &mut pages), Ok(()));
        memobj_map_abandon_ref(A, failed);
        assert_eq!(memobj_cow_break_all(failed), Err(MemObjError::Busy), "a break under a failed map's leaves");
        assert_eq!(frame(failed), f);
        assert_eq!(memobj_release_ref(A, earlier), Ok(()));

        let buffer = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
        let earlier = memobj_clone(A, buffer, A, MemPerms::ReadOnly).expect("clone");
        let f = frame(buffer);
        let mut addrs = [0usize; 1];
        assert_eq!(memobj_frames_pin(buffer, &mut addrs), Err(MemObjError::Busy), "addresses of frames a clone shares");
        assert_eq!(memobj_cow_break_all(buffer), Ok(()));
        assert_ne!(frame(buffer), f);
        assert_eq!(memobj_frames_pin(buffer, &mut addrs), Ok(1), "after the break the frames are its own");
        assert_eq!(memobj_cow_break_all(buffer), Ok(()), "nothing is shared any more");
        assert_eq!(memobj_release_ref(A, earlier), Ok(()));
        memobj_frames_unpin(buffer);

        let pinned = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
        assert_eq!(memobj_frames_pin(pinned, &mut addrs), Ok(1));
        let c = memobj_clone(A, pinned, A, MemPerms::ReadOnly).expect("clone");
        assert!(!shared(pinned), "a clone shared frames the kernel may write");
        assert_ne!(frame(c), frame(pinned));
        memobj_frames_unpin(pinned);
    }

    /// Canary `memobj-write-first-frame-canary` (page `k` is the first frame plus
    /// `k` pages): red.
    #[test]
    fn a_write_hold_addresses_scattered_frames_and_outlives_its_owner() {
        let _g = setup();
        let page = azos_arch::PAGE_SIZE;
        let r = memobj_create_ref(A, 3, MemPerms::ReadWrite).expect("create");
        __memobj_swap_pages_for_tests(r, 0, 2);
        let want: [usize; 3] = core::array::from_fn(|k| crate::addr::phys_to_virt(memobj_page_phys_ref(r, k).unwrap().unwrap()));
        assert_ne!(want[1], want[0] + page, "the frames are not in order");
        let mut out = [0usize; 4];
        assert_eq!(memobj_write_pin(r, 2 * page + 10, &mut out), Ok(Some(3)), "a partial last page counts whole");
        assert_eq!(out[..3], want);
        assert!(__memobj_table_unlocked_for_tests(), "the table is free while the kernel writes");
        let before = azos_mm::shim_pages_in_use();
        assert_eq!(memobj_release_ref(A, r), Ok(()));
        assert_eq!(azos_mm::shim_pages_in_use(), before, "the hold keeps the frames the owner let go of");
        memobj_frames_unpin(r);
        assert_eq!(azos_mm::shim_pages_in_use(), 0, "and gives them back");
    }

    /// Canary: drop the `Paged` test in `memobj_write_pin`: red.
    #[test]
    fn a_write_hold_refuses_what_the_kernel_must_not_write_and_holds_nothing() {
        let _g = setup();
        let page = azos_arch::PAGE_SIZE;
        let mut out = [0usize; 2];
        let ro = memobj_create_ref(A, 1, MemPerms::ReadOnly).expect("create");
        assert_eq!(memobj_write_pin(ro, 1, &mut out), Ok(None), "read-only");
        let rw = memobj_create_ref(A, 2, MemPerms::ReadWrite).expect("create");
        assert_eq!(memobj_write_pin(rw, 3 * page, &mut [0usize; 4]), Ok(None), "longer than the object");
        assert_eq!(memobj_write_pin(rw, 0, &mut out), Ok(None), "nothing to write");
        assert_eq!(memobj_write_pin(rw, 2 * page, &mut out[..1]), Ok(None), "more pages than room");
        let hidden = memobj_create_spec(A, 1, &MemSpec { attrs: ATTR_NO_KERNEL_MAP, ..MemSpec::anon(MemPerms::ReadWrite) }).expect("create");
        assert_eq!(memobj_write_pin(hidden, 1, &mut out), Ok(None), "hidden from the kernel");
        let clone = memobj_clone(A, rw, A, MemPerms::ReadOnly).expect("clone");
        assert_eq!(memobj_write_pin(rw, 1, &mut out), Ok(None), "shares a frame with a clone");
        assert_eq!(memobj_release_ref(A, clone), Ok(()));
        let cached = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
        let set_kind = |kind| {
            let mut regions = MEMOBJS.lock();
            let i = live_index(&regions, cached).unwrap();
            regions[i].kind = kind;
        };
        set_kind(MemKind::Paged);
        assert_eq!(memobj_write_pin(cached, 1, &mut out), Ok(None), "a page cache's");
        set_kind(MemKind::Anon);
        assert_eq!(memobj_release_ref(A, cached), Ok(()));
        let holed = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
        {
            let mut regions = MEMOBJS.lock();
            let i = live_index(&regions, holed).unwrap();
            regions[i].clear_frame(0);
        }
        assert_eq!(memobj_write_pin(holed, 1, &mut out), Ok(None), "a page with no frame");
        for r in [ro, rw, hidden] {
            assert_eq!(memobj_release_ref(A, r), Ok(()));
        }
        assert_eq!(memobj_write_pin(rw, 1, &mut out), Err(MemObjError::Cap(CapError::Stale)), "a released object");
    }

    /// Canary `memobj-map-unrecorded-canary`: red.
    #[test]
    fn a_map_in_flight_keeps_a_volatile_object_from_being_purged() {
        let _g = setup();
        let (_cap, r) = create_volatile(A, 1);
        assert_eq!(memobj_set_volatile_ref(A, r, true), Ok(false));
        let mut pages = [0usize; 1];
        assert_eq!(memobj_map_begin_ref(A, r, false, &mut pages), Ok(()));
        assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 0, "purged under leaves being installed");
        assert_eq!(memobj_map_commit_ref(A, r, sp(0x1000), 0x4000_0000, 1, MapAccess::RO), Ok(true));
        assert_eq!(memobj_take_mapping_ref(A, r), Ok(Some((0x4000_0000, 1))));
        assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 1);
        assert_eq!(memobj_map_begin_ref(A, r, false, &mut pages), Err(MemObjError::Purged));
    }

    /// **Canary (by hand).** Drop the `cow_shared` test in
    /// `memobj_map_begin_ref`: the write map starts on the clone's frame.
    #[test]
    fn a_write_map_refuses_frames_a_clone_shares_at_its_begin() {
        let _g = setup();
        let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
        let first = memobj_clone(A, r, A, MemPerms::ReadOnly).expect("clone");
        assert_eq!(memobj_cow_break_all(r), Ok(()));
        assert_eq!(memobj_describe_ref(r).unwrap().cow_shared, 0, "precondition: the break gave frames of its own");
        let second = memobj_clone(A, r, A, MemPerms::ReadOnly).expect("clone");
        assert_ne!(memobj_describe_ref(r).unwrap().cow_shared, 0, "precondition: shared again");

        let mut pages = [0usize; 1];
        assert_eq!(memobj_map_begin_ref(A, r, true, &mut pages), Err(MemObjError::Busy), "a write map over shared frames");
        assert_eq!(pages[0], 0, "a refused begin handed out a frame");
        assert_eq!(memobj_map_begin_ref(A, r, false, &mut pages), Ok(()), "the refusal left the holder marked");
        assert_eq!(memobj_map_commit_ref(A, r, sp(0x1000), 0x4000_0000, 1, MapAccess::RO), Ok(true));
        assert_eq!(memobj_take_mapping_ref(A, r), Ok(Some((0x4000_0000, 1))));
        assert_eq!(memobj_release_ref(A, first), Ok(()));
        assert_eq!(memobj_release_ref(A, second), Ok(()));
    }

    /// One leaf per page, and what runs while the copy is made.
    struct ModelLeaves {
        frames: Vec<usize>,
        leaves: Vec<Option<(usize, bool)>>,
        refuse_write: bool,
        during_copy: Option<Box<dyn FnOnce()>>,
        copied: u32,
        removed: u32,
    }

    impl ModelLeaves {
        fn of(r: u32, pages: usize) -> Self {
            let frames = (0..pages).map(|k| memobj_page_phys_ref(r, k).unwrap().unwrap()).collect();
            ModelLeaves { frames, leaves: vec![None; pages], refuse_write: false, during_copy: None, copied: 0, removed: 0 }
        }
        fn writable(&self) -> Option<bool> {
            self.leaves.iter().map(|l| l.map(|(_, w)| w)).collect::<Option<Vec<_>>>().map(|w| w.iter().all(|&w| w))
        }
    }

    impl ChildLeaves for ModelLeaves {
        fn copy(&mut self) -> bool {
            self.copied += 1;
            self.leaves = self.frames.iter().map(|&f| Some((f, true))).collect();
            if let Some(f) = self.during_copy.take() {
                f();
            }
            true
        }
        fn leaf(&self, va: usize) -> Option<(usize, bool)> {
            *self.leaves.get((va - 0x4000_0000) / azos_arch::PAGE_SIZE)?
        }
        fn set_write(&mut self, write: bool) {
            let w = write && !self.refuse_write;
            self.leaves.iter_mut().flatten().for_each(|l| l.1 = w);
        }
        fn remove(&mut self) {
            self.removed += 1;
            self.leaves.iter_mut().for_each(|l| *l = None);
        }
    }

    /// Canary `memobj-inherit-unmarked-canary`: the clone shares the frame.
    /// **Canary (by hand).** Copy before the mark in `memobj_inherit_ref`: the
    /// clone shares the frame.
    #[test]
    fn an_inherited_mapping_counts_from_before_its_copy_and_takes_the_parents_access() {
        let _g = setup();
        const VA: usize = 0x4000_0000;
        const CHILD_ROOT: usize = 0xB000;
        let page = azos_arch::PAGE_SIZE;
        let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
        assert_eq!(memobj_note_mapping_ref(A, r, sp(0x1000), VA, 1, MapAccess::RW), Ok(true));
        assert!(memobj_acquire_ref(B, r).is_ok());
        let mut leaves = ModelLeaves::of(r, 1);
        assert_eq!(memobj_inherit_ref(A, B, r, sp(CHILD_ROOT), VA + page, 1, &mut leaves), Err(MemObjError::Closed), "not the parent's mapping");
        assert_eq!(leaves.copied, 0);

        let shared = std::rc::Rc::new(core::cell::Cell::new(None));
        let seen = shared.clone();
        leaves.during_copy = Some(Box::new(move || {
            assert_eq!(memobj_protect_ref(A, r, false), Ok(()));
            let c = memobj_clone(A, r, A, MemPerms::ReadOnly).expect("clone");
            seen.set(Some(memobj_describe_ref(r).unwrap().cow_shared));
            assert_eq!(memobj_release_ref(A, c), Ok(()));
        }));
        assert_eq!(memobj_inherit_ref(A, B, r, sp(CHILD_ROOT), VA, 1, &mut leaves), Ok(MapAccess { write: false, max_write: true }));
        assert_eq!(shared.get(), Some(0), "a clone shared frames under the child's copied leaves");
        assert_eq!(leaves.writable(), Some(false), "the child is booked read-only over a writable leaf");
        assert_eq!(memobj_mapping_of_ref(B, r), Ok(Some((VA, 1))));
        let unbook = |leaves: &mut ModelLeaves| {
            assert_eq!(memobj_unmap_begin_ref(B, r), Ok(Some((VA, 1))));
            leaves.remove();
            memobj_unmap_end_ref(B, r);
        };
        unbook(&mut leaves);

        // A writable record over shared frames, forced: the table keeps it from arising.
        assert_eq!(memobj_protect_ref(A, r, true), Ok(()));
        let set_shared = |bits| {
            let mut regions = MEMOBJS.lock();
            let i = live_index(&regions, r).unwrap();
            regions[i].cow_shared = bits;
        };
        set_shared(1);
        let removed = leaves.removed;
        assert_eq!(memobj_inherit_ref(A, B, r, sp(CHILD_ROOT), VA, 1, &mut leaves), Err(MemObjError::Busy));
        assert_eq!(leaves.removed, removed + 1, "a refusal left the copied leaves");
        set_shared(0);

        // A leaf that names another frame.
        leaves.frames[0] ^= page;
        assert_eq!(memobj_inherit_ref(A, B, r, sp(CHILD_ROOT), VA, 1, &mut leaves), Err(MemObjError::Closed), "a leaf not the object's");
        leaves.frames[0] ^= page;

        // A leaf that refuses write: the record says read-only, as the leaf does.
        leaves.refuse_write = true;
        assert_eq!(memobj_inherit_ref(A, B, r, sp(CHILD_ROOT), VA, 1, &mut leaves), Ok(MapAccess { write: false, max_write: true }));
        assert_eq!(leaves.writable(), Some(false));
        unbook(&mut leaves);
        leaves.refuse_write = false;

        assert_eq!(memobj_inherit_ref(A, B, r, sp(CHILD_ROOT), VA, 1, &mut leaves), Ok(MapAccess::RW), "the parent's access now");
        assert_eq!(leaves.writable(), Some(true));
        let removed = leaves.removed;
        assert_eq!(memobj_inherit_ref(A, B, r, sp(CHILD_ROOT), VA, 1, &mut leaves), Err(MemObjError::Busy), "booked once");
        assert_eq!(leaves.removed, removed, "a refused begin touched the leaves");
        unbook(&mut leaves);
        assert_eq!(memobj_take_mapping_ref(A, r), Ok(Some((VA, 1))));
    }

    #[test]
    fn an_exit_releases_a_holder_with_a_map_in_flight() {
        let _g = setup();
        let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
        let mut pages = [0usize; 1];
        assert_eq!(memobj_map_begin_ref(A, r, true, &mut pages), Ok(()));
        assert_eq!(memobj_map_begin_ref(A, r, true, &mut pages), Err(MemObjError::Busy), "one map at a time");
        memobj_release_all(A);
        assert!(memobj_describe_ref(r).is_err(), "the object outlived its only holder");
    }

    /// Canary `memobj-resolve-one-answer-canary`: one answer a process: red.
    #[test]
    fn a_process_alternating_a_shm_word_and_a_private_word_keeps_both_answers() {
        let _g = setup();
        const VA: usize = 0x4000_0000;
        const PRIVATE: usize = VA + 0x10_0000;
        let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
        assert_eq!(memobj_note_mapping_ref(A, r, sp(0x1000), VA, 1, MapAccess::RW), Ok(true));
        let kept = |want_hit: bool| {
            MEMOBJS.lock_irqsave().resolved.iter().flatten().any(|e| e.key == holder_key(A).unwrap() && e.hit.is_some() == want_hit)
        };
        for _ in 0..2 {
            assert!(memobj_resolve_mapped(A, VA).is_some());
            assert_eq!(memobj_resolve_mapped(A, PRIVATE), None);
            assert!(kept(true), "the private word's answer evicted the shm word's");
            assert!(kept(false), "no answer for the private word was kept");
        }
        // Both stay correct: the gap answer still yields to a new mapping.
        let r2 = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
        assert_eq!(memobj_note_mapping_ref(A, r2, sp(0x1000), PRIVATE, 1, MapAccess::RW), Ok(true));
        assert!(memobj_resolve_mapped(A, PRIVATE).is_some(), "a cached gap answered over a new mapping");
        assert!(memobj_resolve_mapped(A, VA).is_some());
    }

    /// Fails when the table is sized or indexed by a literal instead of
    /// `MEMOBJ_RESOLVE_WAYS`.
    #[test]
    fn the_resolve_cache_keeps_one_process_per_kconfig_way() {
        let _g = setup();
        let ways = azos_limits::MEMOBJ_RESOLVE_WAYS as u32;
        // Outside every mapping: each answer fills its process's entry.
        const VA: usize = 0x4000_0000;
        let kept = |t: u32| MEMOBJS.lock().resolved.iter().flatten().any(|e| e.key == holder_key(t).unwrap());
        for t in A..A + ways {
            assert_eq!(memobj_resolve_mapped(t, VA), None);
        }
        assert!((A..A + ways).all(kept), "{ways} processes did not keep {ways} entries");
        assert_eq!(memobj_resolve_mapped(A + ways, VA), None);
        assert!(kept(A + ways), "the process past the last way kept no entry");
        assert!(!kept(A), "process {A} kept its entry past {ways} ways: the cache is wider than Kconfig says");
    }

    #[test]
    fn a_mapped_word_is_written_only_through_a_writable_mapping() {
        let _g = setup();
        const VA: usize = 0x4000_0000;
        let store = |va: usize| memobj_with_mapped_word(A, va, true, |_, _, w| w.store(7, Ordering::Release)).ok().flatten();
        let load = |va: usize| memobj_with_mapped_word(A, va, false, |_, _, w| w.load(Ordering::Acquire)).ok().flatten();

        let rw = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
        assert_eq!(memobj_note_mapping_ref(A, rw, sp(0x1000), VA, 1, MapAccess::RO), Ok(true));
        assert_eq!(store(VA), None, "a read-only mapping is written");
        assert_eq!(load(VA), Some(0));
        assert_eq!(memobj_take_mapping_ref(A, rw), Ok(Some((VA, 1))));
        assert_eq!(memobj_note_mapping_ref(A, rw, sp(0x1000), VA, 1, MapAccess::RW), Ok(true));
        assert_eq!(store(VA), Some(()));
        assert_eq!(load(VA), Some(7));
        assert_eq!(store(VA + 2), None, "a misaligned word");
        assert_eq!(memobj_take_mapping_ref(A, rw), Ok(Some((VA, 1))));

        let ro = memobj_create_ref(A, 1, MemPerms::ReadOnly).expect("create");
        assert_eq!(memobj_note_mapping_ref(A, ro, sp(0x1000), VA, 1, MapAccess::RW), Ok(true));
        assert_eq!(store(VA), None, "a read-only object is written");
        assert_eq!(load(VA), Some(0));
        assert_eq!(memobj_take_mapping_ref(A, ro), Ok(Some((VA, 1))));

        let _clone = memobj_clone(A, rw, A, MemPerms::ReadWrite).expect("clone");
        assert_ne!(memobj_describe_ref(rw).expect("live").cow_shared, 0, "the clone shares the frame");
        assert_eq!(memobj_note_mapping_ref(A, rw, sp(0x1000), VA, 1, MapAccess::RW), Ok(true));
        assert_eq!(store(VA), None, "a page a clone shares is written");
        assert_eq!(load(VA), Some(7));
    }

    /// **Canary.** Drop `regions[i].generation != g` from `live_index`: both
    /// old capabilities acquire the new region.
    #[test]
    fn a_recreated_index_is_stale_in_every_table_that_named_the_old_region() {
        let _g = setup();
        let (cap_a, old) = create(A);
        let in_b = mint(B, old);
        assert_eq!(acquire(B, in_b), Ok(1), "precondition: B's capability resolves");
        let idx = LAYOUT.idx(old);
        assert!(memobj_release(B, idx), "B's reference");
        assert!(memobj_release(A, idx), "A's reference: the region is freed");

        let (cap_c, new) = create(C);
        assert_eq!(LAYOUT.idx(new), idx, "precondition: the index was reused");
        assert_ne!(LAYOUT.gen(new), LAYOUT.gen(old), "precondition: another generation");

        assert_eq!(acquire(A, cap_a), Err(STALE), "the creator's table");
        assert_eq!(acquire(B, in_b), Err(STALE), "a second table");
        assert_eq!(refs(idx), Some(1), "the new region gained no reference");
        assert_eq!(release(C, cap_c), Ok(()));
    }

    /// **Canaries.** Keep the generation across `*region = MemObj::empty()`
    /// in `release_locked`: the slot's generation reads non-zero. Resolve by
    /// index only (drop the `g == 0`, active and generation tests from
    /// `live_index`): B's acquire books a reference on the freed slot.
    #[test]
    fn a_kernel_release_of_the_last_reference_stales_a_holder() {
        let _g = setup();
        let (_cap_a, r) = create(A);
        let in_b = mint(B, r);
        azos_sched::shim_set_current(0, 0);
        assert!(memobj_release(A, LAYOUT.idx(r)), "the kernel drops A's only reference");
        assert_eq!(__memobj_generation_for_tests(LAYOUT.idx(r)), 0, "the freed slot is vacant");
        assert_eq!(acquire(B, in_b), Err(STALE));
        assert_eq!(refs(LAYOUT.idx(r)), None, "nothing was booked on the freed slot");
    }

    /// **Canary.** `break` in `memobj_release_all` right after `memobj_take_mapping`:
    /// the region stays live and B's acquire reads `Ok(1)`.
    #[test]
    fn the_exit_of_the_last_holder_stales_the_other_tables() {
        let _g = setup();
        let (_cap_a, r) = create(A);
        let in_b = mint(B, r);
        memobj_release_all(A);
        assert_eq!(refs(LAYOUT.idx(r)), None, "precondition: A's exit freed the region");
        assert_eq!(acquire(B, in_b), Err(STALE));
    }

    /// **Canary.** Clear `region.generation` where a holder's `refs` reaches 0
    /// in `release_locked`: A's acquires read `Stale`.
    #[test]
    fn one_holders_release_leaves_the_other_holders_capability_live() {
        let _g = setup();
        let (cap_a, r) = create(A);
        let in_b = mint(B, r);
        let in_c = mint(C, r);
        assert_eq!(acquire(B, in_b), Ok(1));
        assert_eq!(acquire(C, in_c), Ok(1));
        assert_eq!(release(B, in_b), Ok(()), "B's typed release");
        assert_eq!(acquire(A, cap_a), Ok(1), "after B's release");
        memobj_release_all(C);
        assert_eq!(acquire(A, cap_a), Ok(1), "after C's exit");
        assert_eq!(__memobj_generation_for_tests(LAYOUT.idx(r)), LAYOUT.gen(r));
        assert_eq!(refs(LAYOUT.idx(r)), Some(3), "A's create reference and two acquires");
    }

    /// **Canaries.** Give back one reference in `memobj_release_cap`
    /// (`memobj_release_ref`): the count after A's release reads `Some(3)`. Give
    /// back the region's whole count in `release_holder_locked`: it reads `None`.
    #[test]
    fn the_typed_release_gives_back_every_reference_its_holder_booked() {
        let _g = setup();
        let (cap_a, r) = create(A);
        let idx = LAYOUT.idx(r);
        assert_eq!(acquire(A, cap_a), Ok(1));
        assert_eq!(acquire(A, cap_a), Ok(1));
        let in_b = mint(B, r);
        assert_eq!(acquire(B, in_b), Ok(1));
        assert_eq!(refs(idx), Some(4), "precondition");

        assert_eq!(release(A, cap_a), Ok(()), "A's creation reference and two acquires");
        assert_eq!(refs(idx), Some(1), "B's reference only");
        assert_eq!(__memobj_generation_for_tests(idx), LAYOUT.gen(r), "the region is live");
        assert_eq!(acquire(B, in_b), Ok(1), "B's capability still resolves");
        assert_eq!(release(B, in_b), Ok(()), "B's two references");
        assert_eq!(refs(idx), None, "the last holder's release freed the region");
        assert_eq!(__memobj_generation_for_tests(idx), 0);
    }

    /// **Canary.** Ignore `pinned` in `release_holder_locked`: the count after
    /// A's release reads `None`.
    #[test]
    fn a_pinned_reference_waits_for_the_exit_and_a_recorded_mapping_refuses() {
        let _g = setup();
        let (cap_a, r) = create(A);
        let idx = LAYOUT.idx(r);
        assert_eq!(memobj_acquire_ref(A, r).map(|(n, _)| n), Ok(1), "a map's reference");
        assert_eq!(memobj_pin_ref(A, r), Ok(true), "the map failed part-way");
        assert_eq!(memobj_pin_ref(B, r), Ok(false), "B holds nothing to pin");
        assert_eq!(release(A, cap_a), Ok(()), "the creation reference");
        assert_eq!(refs(idx), Some(1), "the pinned reference stays");
        assert_eq!(memobj_release_holder_ref(A, r), Err(MemObjError::Closed), "only the pinned one is left");
        memobj_release_all(A);
        assert_eq!(refs(idx), None, "the exit gave it back");

        let (cap_c, rc) = create(C);
        assert_eq!(memobj_note_mapping_ref(C, rc, sp(0x1000), 0x6000_0000, 1, MapAccess::RW), Ok(true));
        assert_eq!(release(C, cap_c), Err(MemObjError::Closed), "a recorded mapping");
        assert_eq!(refs(LAYOUT.idx(rc)), Some(1), "nothing was given back");
        memobj_release_all(C);
        assert_eq!(refs(LAYOUT.idx(rc)), None);
    }

    /// **Canary.** Drop the `regions.next_gen[i] != 0` guard from
    /// `create_core`'s free-slot scan: a concurrent create could select slot 1
    /// while it is mid-sweep.
    #[test]
    fn a_slots_own_wrap_sweeps_only_that_index_and_the_slot_still_comes_back() {
        let _g = setup();

        // Created first so it lands on slot 0.
        let (cap_b, r_b) = create(B);
        assert_eq!(LAYOUT.idx(r_b), 0, "precondition: B's region is slot 0");
        let ring: Cap<IoRing> = cap_store::grant(B, CapPerms::RW, objref::IO_RING.pack(1, 5)).unwrap();

        let (cap_a1, r1) = create(A);
        assert_eq!(LAYOUT.idx(r1), 1, "precondition: A's churn lands on slot 1");
        assert_eq!(release(A, cap_a1), Ok(()));
        __memobj_set_next_gen_for_tests(1, LAYOUT.gen_max() - 1);

        let (cap_a2, r1) = create(A);
        assert_eq!(LAYOUT.idx(r1), 1);
        assert_eq!(LAYOUT.gen(r1), LAYOUT.gen_max() - 1);
        assert_eq!(release(A, cap_a2), Ok(()));

        let (cap_a3, r1) = create(A);
        assert_eq!(LAYOUT.idx(r1), 1);
        assert_eq!(LAYOUT.gen(r1), LAYOUT.gen_max(), "the last generation slot 1 can carry");
        // C's capability is on this incarnation; the release below makes it stale.
        let in_c = mint(C, r1);
        assert_eq!(release(A, cap_a3), Ok(()));

        let (_cap_a4, r_new) = create(A);
        assert_eq!(LAYOUT.idx(r_new), 1, "the slot comes back — no permanent loss");
        assert_eq!(LAYOUT.gen(r_new), 1, "reused from generation 1 after its own wrap");

        assert_eq!(cap_store::get(B, cap_b, CapPerms::READ), Ok(r_b), "B's capability");
        assert_eq!(cap_store::get(B, ring, CapPerms::READ), Ok(objref::IO_RING.pack(1, 5)), "another kind");
        assert_eq!(memobj_ref(0), Some(r_b), "B's region is still live");
        assert_eq!(cap_store::get(C, in_c, CapPerms::READ), Err(CapError::Stale), "C's stale capability, swept");
        assert_eq!(memobj_ref(1), Some(r_new), "slot 1 now answers for the new incarnation");
    }

    /// **Canary.** Drop `g == 0` and the generation compare from `live_index`:
    /// the bare capability acquires A's live region.
    #[test]
    fn a_bare_index_capability_never_resolves() {
        let _g = setup();
        let (_cap_a, r) = create(A);
        let idx = LAYOUT.idx(r);
        let bare: Cap<Shm> = cap_store::grant(B, CapPerms::RW, idx).unwrap();
        let bare_free: Cap<Shm> = cap_store::grant(B, CapPerms::RW, idx + 1).unwrap();
        assert_eq!(acquire(B, bare), Err(STALE), "a live region");
        assert_eq!(acquire(B, bare_free), Err(STALE), "a free slot");
        assert_eq!(memobj_acquire_ref(B, idx).map(|(n, _)| n), Err(STALE));
        assert_eq!(refs(idx), Some(1), "no reference was booked");
    }

    /// **Canary.** Resolve `memobj_note_mapping_ref` by `objref::idx` instead of
    /// `live_index`: the stale note reads `Ok(false)`.
    #[test]
    fn the_reference_forms_refuse_an_old_reference() {
        let _g = setup();
        let old = memobj_create_ref(A, 2, MemPerms::ReadWrite).expect("create");
        assert_eq!(memobj_has_mapping_ref(A, old), Ok(false));
        assert_eq!(memobj_page_phys_ref(old, 1).map(|p| p.is_some()), Ok(true));
        assert_eq!(memobj_page_phys_ref(old, 2), Ok(None), "past the region");
        assert_eq!(memobj_note_mapping_ref(A, old, sp(0x1000), 0x6000_0000, 2, MapAccess::RW), Ok(true));
        assert_eq!(memobj_has_mapping_ref(A, old), Ok(true));
        assert_eq!(memobj_release_ref(A, old), Err(MemObjError::Closed), "a live mapping refuses");
        assert_eq!(memobj_take_mapping_ref(A, old), Ok(Some((0x6000_0000, 2))));
        assert_eq!(memobj_release_ref(A, old), Ok(()), "the last reference");

        let new = memobj_create_ref(B, 1, MemPerms::ReadOnly).expect("create");
        assert_eq!(LAYOUT.idx(new), LAYOUT.idx(old), "precondition: the index was reused");
        let answers = [
            ("has_mapping", memobj_has_mapping_ref(A, old).map(|_| ())),
            ("page_phys", memobj_page_phys_ref(old, 0).map(|_| ())),
            ("note_mapping", memobj_note_mapping_ref(A, old, sp(0x1000), 0x6100_0000, 1, MapAccess::RW).map(|_| ())),
            ("take_mapping", memobj_take_mapping_ref(A, old).map(|_| ())),
            ("acquire", memobj_acquire_ref(A, old).map(|_| ())),
            ("release", memobj_release_ref(A, old)),
        ];
        for (what, got) in answers {
            assert_eq!(got, Err(STALE), "{what}");
        }
        assert!(!memobj_has_mapping(B, LAYOUT.idx(new)));
        assert_eq!(refs(LAYOUT.idx(new)), Some(1));
    }

    // The host shim zeroes in `alloc_page`. The kernel's zero is `tests/host/mm-tests`.

    /// **Canary.** Delete the `write_bytes` in the mm shim's `alloc_page`
    /// (the stand-in for `pmm::alloc_page`'s zero): the new region shows the old bytes.
    #[test]
    fn a_recycled_page_reaches_the_new_region_zeroed() {
        let _g = setup();
        let old = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
        let p = memobj_page_phys_ref(old, 0).expect("live").expect("page 0");
        unsafe { core::ptr::write_bytes(crate::addr::phys_to_virt(p) as *mut u8, 0xAA, azos_arch::PAGE_SIZE) };
        assert_eq!(memobj_release_ref(A, old), Ok(()), "the last reference");
        assert_eq!(azos_mm::shim_free_count(p), 1, "the region's page went back");

        let new = memobj_create_ref(B, 1, MemPerms::ReadWrite).expect("create");
        let q = memobj_page_phys_ref(new, 0).expect("live").expect("page 0");
        assert_eq!(q, p, "precondition: the new region got the poisoned page back");
        let bytes = unsafe { core::slice::from_raw_parts(crate::addr::phys_to_virt(q) as *const u8, azos_arch::PAGE_SIZE) };
        assert!(bytes.iter().all(|&b| b == 0), "a new region shows the previous owner's bytes");
    }

    /// **Canary.** Drop `free_frames(&pages[..i])` from the OOM arm: the
    /// shim's whole pool stays checked out.
    #[test]
    fn a_create_that_runs_out_of_pages_gives_back_every_page_it_took() {
        let _g = setup();
        let more_than_the_pool = azos_mm::SHIM_PAGES + 6;
        assert!(more_than_the_pool <= MAX_MEMOBJ_PAGES, "precondition: a legal size");
        assert_eq!(memobj_create_ref(A, more_than_the_pool, MemPerms::ReadWrite), None);
        assert_eq!(azos_mm::shim_pages_in_use(), 0, "pages leaked on the OOM path");
        assert!(memobj_create_ref(A, 1, MemPerms::ReadWrite).is_some(), "the table slot was not consumed");
    }

    /// **Canaries.** (1) Delete the `has_room` pre-check at the top of
    /// `create_core`: the refused call allocates and frees four pages, and the
    /// free-count assertion fails. (2) Also drop the `free_frames` after
    /// `claim_slot` returns `None`: the in-use assertion fails with 12.
    #[test]
    fn a_create_over_quota_allocates_nothing_and_leaks_nothing() {
        let _g = setup();
        let mut first = 0usize;
        for k in 0..MAX_MEMOBJS_PER_DOMAIN {
            let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("under quota");
            if k == 0 {
                first = memobj_page_phys_ref(r, 0).expect("live").expect("page 0");
            }
        }
        let held = azos_mm::shim_pages_in_use();
        assert_eq!(held, MAX_MEMOBJS_PER_DOMAIN);
        assert_eq!(memobj_create_ref(A, 4, MemPerms::ReadWrite), None, "over quota");
        assert_eq!(azos_mm::shim_pages_in_use(), held, "pages leaked on a quota refusal");
        let page = azos_arch::PAGE_SIZE;
        for k in held..held + 4 {
            assert_eq!(azos_mm::shim_free_count(first + k * page), 0,
                       "a refused create allocated page {k} before checking the quota");
        }
    }

    /// **Canaries** (run by hand): drop the `mm_discharge_tid` in
    /// `drop_refs_locked` — "freed by B, discharged to A" fails, 4 != 0; drop
    /// the pre-charge in `create_core` — "create charged the creator" fails,
    /// 0 != 4.
    #[test]
    fn frames_are_charged_to_the_creator_until_freed() {
        let _g = setup();
        azos_sched::shim_set_current(A, 0x1000);
        let (cap_a, r) = {
            let cap = memobj_create_cap(A, 4, &MemSpec::anon(MemPerms::ReadWrite)).expect("create");
            (cap, cap_store::get(A, cap, CapPerms::READ).expect("resolves"))
        };
        assert_eq!(azos_sched::shim_charged(A), 4, "create charged the creator");
        let in_b = mint(B, r);
        acquire(B, in_b).expect("B holds it");
        release(A, cap_a).expect("A lets go");
        assert_eq!(azos_sched::shim_charged(A), 4, "still allocated: B holds it");
        azos_sched::shim_set_current(B, 0x2000);
        release(B, in_b).expect("B lets go, the frames are freed");
        assert_eq!(azos_sched::shim_charged(A), 0, "freed by B, discharged to A");
        assert_eq!(azos_sched::shim_charged(B), 0, "B was never charged");

        azos_sched::shim_set_current(A, 0x1000);
        azos_sched::shim_set_limit(A, 3);
        let before = azos_mm::shim_pages_in_use();
        assert!(memobj_create_cap(A, 4, &MemSpec::anon(MemPerms::ReadWrite)).is_err());
        assert_eq!(azos_mm::shim_pages_in_use(), before, "no frame taken");
        assert_eq!(azos_sched::shim_charged(A), 0);

        // A kernel caller creating for A charges A; a kernel-owned object charges nobody.
        azos_sched::shim_set_current(0, 0);
        azos_sched::shim_set_limit(A, 0);
        let cap = memobj_create_cap(A, 4, &MemSpec::anon(MemPerms::ReadWrite)).expect("create for A");
        assert_eq!(azos_sched::shim_charged(A), 4, "charged to the owner's Domain");
        release(A, cap).expect("A lets go");
        assert_eq!(azos_sched::shim_charged(A), 0);
        let (k, _) = memobj_create_kernel(2, &MemSpec::contig(MemPerms::ReadWrite, false)).expect("kernel object");
        assert_eq!(azos_sched::shim_charged_domain(azos_sched::task_domain(0)), 0, "a kernel-owned object charges nobody");
        let _ = k;
    }

    // Canary discipline: each test names the `--features memobj-...-canary`
    // switch that puts its hole back; the gate row runs it alone and requires it to fail.

    use std::sync::Mutex as StdMutex;

    /// `(root, va, pages)` of every unmap and `(root, va, pages, write)` of
    /// every protect the hooks saw.
    static UNMAPS: StdMutex<Vec<(usize, usize, usize)>> = StdMutex::new(Vec::new());
    static PROTECTS: StdMutex<Vec<(usize, usize, usize, bool)>> = StdMutex::new(Vec::new());

    fn rec_unmap(root: usize, va: usize, pages: usize) {
        UNMAPS.lock().unwrap().push((root, va, pages));
    }
    fn rec_protect(root: usize, va: usize, pages: usize, write: bool) -> usize {
        PROTECTS.lock().unwrap().push((root, va, pages, write));
        pages
    }

    /// Installs the hooks and clears the record; dropped, it removes them.
    struct Hooks;
    impl Hooks {
        fn install() -> Hooks {
            UNMAPS.lock().unwrap().clear();
            PROTECTS.lock().unwrap().clear();
            set_unmap_hook(rec_unmap);
            set_protect_hook(rec_protect);
            cap_store::set_move_hook(memobj_moved);
            cap_store::set_swept_hook(memobj_warrant_swept);
            Hooks
        }
    }
    impl Drop for Hooks {
        fn drop(&mut self) {
            __clear_hooks_for_tests();
            cap_store::__clear_move_hook_for_tests();
            cap_store::__clear_swept_hook_for_tests();
        }
    }

    const ROOT_A: usize = 0xA000;
    const VA: usize = 0x6000_0000;

    fn transfer(from: u32, to: u32, cap: Cap<Shm>, dup: bool, rights: Option<CapPerms>) -> Result<Cap<Shm>, CapError> {
        let x = cap_store::CapXfer { rights, ..cap_store::CapXfer::new(cap.raw(), dup) };
        let mut out = [crate::cap::CapHandle(0); 1];
        cap_store::move_caps(from, to, &[x], false, &mut out)?;
        Ok(Cap::<Shm>::from_raw(out[0]))
    }

    #[test]
    fn a_memobj_lives_from_create_to_release_whatever_its_kind() {
        let _g = setup();
        let _h = Hooks::install();
        azos_sched::shim_set_current(A, 0x1000);
        let before = azos_mm::shim_pages_in_use();

        let spec = MemSpec::anon(MemPerms::ReadWrite).with_attrs(ATTR_SWAPPABLE);
        let cap = memobj_create_cap(A, 3, &spec).expect("create");
        let r = cap_store::get(A, cap, CapPerms::READ).unwrap();
        let d = memobj_describe_ref(r).unwrap();
        assert_eq!((d.kind, d.page_count, d.attrs, d.owner_key), (MemKind::Anon, 3, ATTR_SWAPPABLE, holder_key(A).unwrap()));
        assert_ne!(d.charge_key, 0, "an owned object is charged to a Domain");
        assert_eq!(azos_sched::shim_charged(A), 3);
        assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 3, MapAccess::RW), Ok(true));
        assert_eq!(memobj_protect_ref(A, r, false), Ok(()), "RW to RO");
        assert_eq!(PROTECTS.lock().unwrap().as_slice(), &[(ROOT_A, VA, 3, false)]);
        assert_eq!(memobj_protect_ref(A, r, true), Ok(()), "back, within what the map was allowed");
        assert_eq!(memobj_protect_ref(B, r, true), Err(MemObjError::Closed), "a task with no mapping of it");
        assert_eq!(memobj_take_mapping_ref(A, r), Ok(Some((VA, 3))));
        release(A, cap).expect("release");
        assert_eq!(azos_mm::shim_pages_in_use(), before, "every frame went back");
        assert_eq!(azos_sched::shim_charged(A), 0, "and the charge");

        let (kr, base) = memobj_create_kernel(4, &MemSpec::contig(MemPerms::ReadWrite, true)).expect("contig");
        let kd = memobj_describe_ref(kr).unwrap();
        assert_eq!((kd.kind, kd.charge_key, kd.owner_key), (MemKind::Contig, 0, MEMOBJ_KERNEL_OWNER));
        assert!(kd.device_visible);
        let page = azos_arch::PAGE_SIZE;
        for i in 0..4 {
            assert_eq!(memobj_page_phys_ref(kr, i), Ok(Some(base + i * page)), "page {i} follows page {}", i.max(1) - 1);
        }
        assert_eq!(memobj_release_ref(MEMOBJ_KERNEL_OWNER, kr), Ok(()));
        assert_eq!(azos_mm::shim_pages_in_use(), before, "a contiguous run goes back page by page");

        let paged = MemSpec { kind: MemKind::Paged, ..MemSpec::anon(MemPerms::ReadOnly) };
        assert_eq!(memobj_create_spec(A, 1, &paged), Err(MemObjError::BadArg), "Paged is reserved");
        let vol_contig = MemSpec::contig(MemPerms::ReadOnly, false).with_attrs(ATTR_VOLATILE);
        assert_eq!(memobj_create_spec(A, 1, &vol_contig), Err(MemObjError::BadArg), "only Anon memory is purgeable");
        assert_eq!(memobj_create_spec(A, 1, &MemSpec::anon(MemPerms::ReadOnly).with_attrs(0x80)), Err(MemObjError::BadArg));
        assert_eq!(azos_mm::shim_pages_in_use(), before, "a refusal takes no frame");
    }

    /// **Canary** `memobj-kernel-view-any-owner-canary`: a task's object gets
    /// a view, which its owner's release would free under the view.
    #[test]
    fn a_kernel_view_is_some_of_a_kernel_objects_frames() {
        let _g = setup();
        azos_sched::shim_set_current(A, 0x1000);
        let (kr, base) = memobj_create_kernel(4, &MemSpec::contig(MemPerms::ReadOnly, false)).expect("kernel object");
        let before = azos_mm::shim_pages_in_use();
        let v = memobj_create_kernel_view(kr, 2, 2, MemPerms::ReadOnly).expect("a view of the last two pages");
        assert_eq!(azos_mm::shim_pages_in_use(), before, "the view takes no frame");
        let d = memobj_describe_ref(v).unwrap();
        assert_eq!((d.kind, d.perms, d.page_count, d.owner_key, d.charge_key, d.cow_shared), (MemKind::Contig, MemPerms::ReadOnly, 2, MEMOBJ_KERNEL_OWNER, 0, 0));
        let page = azos_arch::PAGE_SIZE;
        for i in 0..2 {
            assert_eq!(memobj_page_phys_ref(v, i), Ok(Some(base + (2 + i) * page)), "page {i} is the object's page {}", 2 + i);
        }
        assert_ne!(v, kr, "an object of its own");
        assert!(memobj_create_kernel_view(kr, 3, 2, MemPerms::ReadOnly).is_none(), "past the object");
        assert!(memobj_create_kernel_view(kr, 1, 0, MemPerms::ReadOnly).is_none(), "no page");
        assert!(memobj_create_kernel_view(kr, usize::MAX, 2, MemPerms::ReadOnly).is_none(), "a range that wraps");
        let task_cap = memobj_create_cap(A, 1, &MemSpec::contig(MemPerms::ReadWrite, false)).expect("a task's contiguous object");
        let task_obj = cap_store::get(A, task_cap, CapPerms::READ).unwrap();
        assert!(memobj_create_kernel_view(task_obj, 0, 1, MemPerms::ReadOnly).is_none(), "a task's object");
        assert!(memobj_create_kernel_view(LAYOUT.pack(LAYOUT.idx(kr), LAYOUT.gen(kr) + 1), 0, 1, MemPerms::ReadOnly).is_none(), "a stale reference");
    }

    /// **Canary** `memobj-no-kernel-map-canary`: the attribute is not consulted;
    /// the word is read, and "the kernel read a NO_KERNEL_MAP object" fails.
    #[test]
    fn no_kernel_map_hides_the_object_from_the_kernels_own_reads() {
        let _g = setup();
        azos_sched::shim_set_current(A, 0x1000);
        let hidden = memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite).with_attrs(ATTR_NO_KERNEL_MAP)).unwrap();
        let open = memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
        let rh = cap_store::get(A, hidden, CapPerms::READ).unwrap();
        let ro = cap_store::get(A, open, CapPerms::READ).unwrap();
        assert!(matches!(memobj_with_word_ref(ro, 0, |w| w.load(Ordering::Acquire)), Ok(Some(_))), "the open object is readable");
        assert_eq!(memobj_kernel_page_phys_ref(ro, 0).map(|p| p.is_some()), Ok(true));
        assert_eq!(
            memobj_with_word_ref(rh, 0, |w| w.load(Ordering::Acquire)),
            Ok(None),
            "the kernel read a NO_KERNEL_MAP object"
        );
        assert_eq!(memobj_kernel_page_phys_ref(rh, 0), Ok(None));
        assert!(memobj_page_phys_ref(rh, 0).unwrap().is_some(), "a user mapping still reaches its frames");
        assert_eq!(memobj_note_mapping_ref(A, rh, sp(ROOT_A), VA, 1, MapAccess::RW), Ok(true));
        assert_eq!(memobj_resolve_mapped(A, VA), None, "notify cannot key a word the kernel may not read");
        assert!(memobj_resolve_mapped(A, VA).is_none());
    }

    /// **Canary** `memobj-cow-no-break-canary`: the break clears its bit and keeps
    /// the frame; "the clone's write reached the source" fails.
    #[test]
    fn a_clone_shares_frames_until_it_is_written() {
        let _g = setup();
        azos_sched::shim_set_current(A, 0x1000);
        let src_cap = memobj_create_cap(A, 2, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
        let src = cap_store::get(A, src_cap, CapPerms::READ).unwrap();
        let page = azos_arch::PAGE_SIZE;
        let p0 = memobj_page_phys_ref(src, 0).unwrap().unwrap();
        let p1 = memobj_page_phys_ref(src, 1).unwrap().unwrap();
        unsafe {
            core::ptr::write_bytes(crate::addr::phys_to_virt(p0) as *mut u8, 0x11, page);
            core::ptr::write_bytes(crate::addr::phys_to_virt(p1) as *mut u8, 0x22, page);
        }

        let clone_cap = memobj_clone_cap(A, src_cap, MemPerms::ReadWrite, 0).expect("clone");
        let clone = cap_store::get(A, clone_cap, CapPerms::READ).unwrap();
        assert_ne!(clone, src);
        assert_eq!(memobj_page_phys_ref(clone, 0), Ok(Some(p0)), "the clone shares the source's frame");
        assert_eq!(azos_mm::cow::page_getref(p0), 2, "and the frame counts both");
        assert_eq!(memobj_describe_ref(clone).unwrap().cow_shared, 0b11);
        assert_eq!(memobj_describe_ref(src).unwrap().cow_shared, 0b11);
        assert_eq!(azos_sched::shim_charged(A), 4, "the clone is charged its own pages, shared or not");

        // A write mapping of a shared object is refused while another holder maps it.
        assert_eq!(memobj_note_mapping_ref(A, src, sp(ROOT_A), VA, 2, MapAccess::RO), Ok(true));
        assert_eq!(memobj_cow_break(clone, 0), Ok(()), "the clone's mappers are none: it may break");
        assert_eq!(memobj_cow_break(src, 0), Err(MemObjError::Busy), "a mapping names the old frame: no break under it");
        assert_eq!(memobj_protect_ref(A, src, true), Err(MemObjError::Cap(CapError::MissingPerms)), "RO map, max RO");
        memobj_take_mapping_ref(A, src).unwrap();

        let c0 = memobj_page_phys_ref(clone, 0).unwrap().unwrap();
        assert_ne!(c0, p0, "the break gave the clone a frame");
        assert_eq!(unsafe { *(crate::addr::phys_to_virt(c0) as *const u8) }, 0x11, "with the same bytes");
        assert!(azos_mm::cow::page_is_sole(p0), "the source is the frame's only holder again");
        unsafe { core::ptr::write_bytes(crate::addr::phys_to_virt(c0) as *mut u8, 0x99, page) };
        assert_eq!(unsafe { *(crate::addr::phys_to_virt(p0) as *const u8) }, 0x11, "the clone's write reached the source");
        assert_eq!(memobj_page_phys_ref(clone, 1), Ok(Some(p1)), "page 1 is still shared");

        assert_eq!(memobj_cow_break_all(clone), Ok(()));
        assert_eq!(memobj_describe_ref(clone).unwrap().cow_shared, 0);
        release(A, src_cap).expect("source released");
        assert_eq!(unsafe { *(crate::addr::phys_to_virt(memobj_page_phys_ref(clone, 1).unwrap().unwrap()) as *const u8) }, 0x22);
        release(A, clone_cap).expect("clone released");
        assert_eq!(azos_mm::shim_pages_in_use(), 0, "every frame went back exactly once");
        assert_eq!(azos_sched::shim_charged(A), 0);
    }

    #[test]
    fn the_last_sharer_of_a_frame_breaks_without_a_copy() {
        let _g = setup();
        azos_sched::shim_set_current(A, 0x1000);
        let src_cap = memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
        let clone_cap = memobj_clone_cap(A, src_cap, MemPerms::ReadWrite, 0).unwrap();
        let clone = cap_store::get(A, clone_cap, CapPerms::READ).unwrap();
        let p = memobj_page_phys_ref(clone, 0).unwrap().unwrap();
        release(A, src_cap).expect("the source goes");
        assert_eq!(azos_mm::cow::page_getref(p), 1, "the clone is the frame's only holder");
        let before = azos_mm::shim_pages_in_use();
        assert_eq!(memobj_cow_break_all(clone), Ok(()));
        assert_eq!(memobj_page_phys_ref(clone, 0), Ok(Some(p)), "no new frame");
        assert_eq!(azos_mm::shim_pages_in_use(), before, "and none taken");
        assert_eq!(azos_mm::cow::page_getref(p), 0, "back to a private page");
        assert_eq!(memobj_describe_ref(clone).unwrap().cow_shared, 0);
        release(A, clone_cap).expect("the clone goes");
        assert_eq!(azos_mm::shim_pages_in_use(), 0);
    }

    #[test]
    fn a_clone_of_a_writable_mapping_copies_and_a_budget_can_refuse_it() {
        let _g = setup();
        azos_sched::shim_set_current(A, 0x1000);
        let src_cap = memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
        let src = cap_store::get(A, src_cap, CapPerms::READ).unwrap();
        let p = memobj_page_phys_ref(src, 0).unwrap().unwrap();
        unsafe { *(crate::addr::phys_to_virt(p) as *mut u8) = 0x5a };
        assert_eq!(memobj_note_mapping_ref(A, src, sp(ROOT_A), VA, 1, MapAccess::RW), Ok(true));
        let c = memobj_clone_cap(A, src_cap, MemPerms::ReadOnly, 1).expect("clone");
        let cr = cap_store::get(A, c, CapPerms::READ).unwrap();
        assert_ne!(memobj_page_phys_ref(cr, 0).unwrap().unwrap(), p, "a writable source is copied, not shared");
        assert_eq!(unsafe { *(crate::addr::phys_to_virt(memobj_page_phys_ref(cr, 0).unwrap().unwrap()) as *const u8) }, 0x5a);
        assert_eq!(memobj_describe_ref(cr).unwrap().cow_shared, 0);
        assert_eq!(memobj_clone_cap(A, src_cap, MemPerms::ReadOnly, 7).err(), Some(MemObjError::BadArg), "a wrong size");
        azos_sched::shim_set_limit(A, 2);
        let in_use = azos_mm::shim_pages_in_use();
        assert_eq!(memobj_clone_cap(A, src_cap, MemPerms::ReadOnly, 0).err(), Some(MemObjError::NoMem));
        assert_eq!(azos_mm::shim_pages_in_use(), in_use);
        azos_sched::shim_set_limit(A, 0);
    }

    /// **Canaries.** `memobj-move-keeps-map-canary`: the record and the PTEs
    /// stay, "MOVE dropped the sender's mapping" fails. `memobj-charge-stays-canary`:
    /// the sender is never discharged, "the charge follows the holder" fails.
    #[test]
    fn a_move_drops_the_senders_mapping_and_the_charge_follows_the_holder() {
        let _g = setup();
        let _h = Hooks::install();
        azos_sched::shim_set_current(A, 0x1000);
        let cap_a = memobj_create_cap(A, 4, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
        let r = cap_store::get(A, cap_a, CapPerms::READ).unwrap();
        assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 4, MapAccess::RW), Ok(true));
        assert_eq!((azos_sched::shim_charged(A), azos_sched::shim_charged(B)), (4, 0));

        let epoch = memobj_stale_epoch();
        assert!(memobj_books_ref(r, ROOT_A, VA), "the mapping is booked before the MOVE");
        let cap_b = transfer(A, B, cap_a, false, None).expect("the capability moves");
        assert!(cap_store::get(A, cap_a, CapPerms::READ).is_err(), "the sender holds no capability");
        assert_eq!(UNMAPS.lock().unwrap().as_slice(), &[(ROOT_A, VA, 4)], "MOVE dropped the sender's mapping");
        assert_eq!(memobj_has_mapping_ref(A, r), Ok(false), "and its record");
        assert_eq!(memobj_owner(LAYOUT.idx(r)), holder_key(B), "ownership went with it");
        assert_eq!(
            (azos_sched::shim_charged(A), azos_sched::shim_charged(B)),
            (0, 4),
            "the charge follows the holder"
        );
        assert!(memobj_stale_epoch() > epoch, "the sender's record is stale for its space to find");
        assert!(!memobj_books_ref(r, ROOT_A, VA), "the object no longer books it");
        release(B, cap_b).expect("the receiver releases");
        assert_eq!(memobj_info(LAYOUT.idx(r)), None, "the sender's references moved: nothing keeps it");
        assert_eq!(azos_sched::shim_charged(B), 0);
        assert_eq!(azos_mm::shim_pages_in_use(), 0);
    }

    /// **Canary** `budget-exec-zeroes-canary` (`sched-wake-tests`): the exec keeps none.
    #[test]
    fn the_pages_an_exec_keeps_are_the_pages_the_objects_were_charged() {
        let _g = setup();
        let _h = Hooks::install();
        let (ka, kb) = (cap_store::domain_key_of(A), cap_store::domain_key_of(B));
        azos_sched::shim_set_current(A, 0x1000);
        let cap_a = memobj_create_cap(A, 4, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
        let cap_a2 = memobj_create_cap(A, 3, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
        assert_eq!(memobj_charged_pages(ka), 7);
        assert_eq!(memobj_charged_pages(ka), azos_sched::shim_charged(A));
        assert_eq!(memobj_charged_pages(kb), 0);
        assert_eq!(memobj_charged_pages(0), 0, "no Domain, nothing");
        {
            // Out and in transit have already left the charge.
            let mut t = MEMOBJS.lock();
            let i = t.regions.iter().position(|r| r.active && r.page_count == 4).unwrap();
            t.regions[i].transit = 0b10;
            t.regions[i].out = 0b01;
        }
        assert_eq!(memobj_charged_pages(ka), 5, "4 - (1 out + 1 transit) + 3");
        {
            let mut t = MEMOBJS.lock();
            let i = t.regions.iter().position(|r| r.active && r.page_count == 4).unwrap();
            t.regions[i].transit = 0;
            t.regions[i].out = 0;
        }
        let cap_b = transfer(A, B, cap_a, false, None).expect("the capability moves");
        assert_eq!((memobj_charged_pages(ka), memobj_charged_pages(kb)), (3, 4), "the charge follows the holder");
        release(B, cap_b).expect("released");
        release(A, cap_a2).expect("released");
        assert_eq!((memobj_charged_pages(ka), memobj_charged_pages(kb)), (0, 0));
    }

    /// **Canaries.** Drop the `kmem_charge` in `charge_region`: "charged at
    /// create" fails. Drop the `kmem_discharge` in the free path: the last row
    /// fails. Let the MOVE rewrite `meta_key`: "stays with the creator" fails.
    #[test]
    fn a_regions_metadata_is_charged_to_its_creator_and_freed_with_the_object() {
        use crate::cap_store::{kmem_fake, KMEM_MEMOBJ_META};
        let _g = setup();
        let _h = Hooks::install();
        kmem_fake::install();
        let (ka, kb) = (cap_store::domain_key_of(A), cap_store::domain_key_of(B));
        kmem_fake::forget(ka);
        kmem_fake::forget(kb);
        azos_sched::shim_set_current(A, 0x1000);
        let (cap_a, r) = create(A);
        assert_eq!(kmem_fake::used(ka, KMEM_MEMOBJ_META), MEMOBJ_KMEM_BYTES, "charged at create");
        assert_eq!(kmem_fake::used(kb, KMEM_MEMOBJ_META), 0);

        let cap_b = transfer(A, B, cap_a, false, None).expect("the capability moves");
        assert_eq!(azos_sched::shim_charged(B), 1, "the frames' charge followed the holder");
        assert_eq!(kmem_fake::used(ka, KMEM_MEMOBJ_META), MEMOBJ_KMEM_BYTES, "the metadata stays with the creator");
        assert_eq!(kmem_fake::used(kb, KMEM_MEMOBJ_META), 0);

        release(B, cap_b).expect("the receiver releases");
        assert_eq!(memobj_info(LAYOUT.idx(r)), None);
        assert_eq!(kmem_fake::used(ka, KMEM_MEMOBJ_META), 0, "freed with the object, to the creator");
        kmem_fake::forget(ka);
        kmem_fake::forget(kb);
    }

    #[test]
    fn a_region_the_creator_cannot_hold_in_kernel_memory_is_refused_and_takes_nothing() {
        use crate::cap_store::kmem_fake;
        let _g = setup();
        let _h = Hooks::install();
        kmem_fake::install();
        let ka = cap_store::domain_key_of(A);
        kmem_fake::forget(ka);
        kmem_fake::set_limit(ka, MEMOBJ_KMEM_BYTES - 1);
        assert_eq!(
            memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite)).err(),
            Some(MemObjError::NoMem),
        );
        assert_eq!((azos_sched::shim_charged(A), azos_mm::shim_pages_in_use()), (0, 0), "no frame, no frame charge");
        assert_eq!(kmem_fake::total(ka), 0, "and no metadata charge");
        kmem_fake::set_limit(ka, 0);
        let _ = memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite)).expect("it fits once the limit is lifted");
        kmem_fake::forget(ka);
    }

    /// The sender's mapping is gone even when the charge stays.
    #[test]
    fn a_move_to_a_receiver_over_budget_charges_nobody() {
        let _g = setup();
        let _h = Hooks::install();
        azos_sched::shim_set_current(A, 0x1000);
        let cap_a = memobj_create_cap(A, 4, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
        let r = cap_store::get(A, cap_a, CapPerms::READ).unwrap();
        assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 4, MapAccess::RW), Ok(true));
        azos_sched::shim_set_limit(B, 3);
        let cap_b = transfer(A, B, cap_a, false, None).expect("the capability still moves");
        assert_eq!(UNMAPS.lock().unwrap().len(), 1, "the sender lost its mapping");
        assert_eq!(memobj_owner(LAYOUT.idx(r)), holder_key(A), "the owner is still the sender");
        assert_eq!((azos_sched::shim_charged(A), azos_sched::shim_charged(B)), (4, 0), "nobody was charged twice");
        assert!(acquire(B, cap_b).is_ok());
    }

    /// **Canary** `memobj-share-no-narrow-canary`: an attenuated copy resolves as
    /// writable; "a READ share maps writable" fails.
    #[test]
    fn a_share_is_attenuated_and_charges_nobody_twice() {
        let _g = setup();
        let _h = Hooks::install();
        azos_sched::shim_set_current(A, 0x1000);
        let cap_a = memobj_create_cap(A, 2, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
        // The share keeps DELEGATE so the refusal below is the rights check,
        // not a missing TRANSFER.
        let view = CapPerms::READ.union(CapPerms::MAP).union(CapPerms::DELEGATE);
        let ro_b = transfer(A, B, cap_a, true, Some(view)).expect("share READ|MAP");
        let grant = cap_store::with_table(B, |t| memobj_resolve_map(t, ro_b, MAP_OP)).unwrap().expect("resolves");
        assert!(!grant.writable, "a READ share maps writable");
        assert_eq!(grant.desc.perms, MemPerms::ReadWrite, "the object is still writable for its owner");
        let own = cap_store::with_table(A, |t| memobj_resolve_map(t, cap_a, MAP_OP)).unwrap().expect("resolves");
        assert!(own.writable);
        assert!(transfer(A, C, cap_a, true, Some(CapPerms::RW)).is_ok(), "equal rights are fine");
        let again = transfer(B, C, ro_b, true, Some(CapPerms::WRITE));
        assert_eq!(again.err(), Some(CapError::MissingPerms), "a share cannot raise rights");
        assert_eq!(azos_sched::shim_charged(A), 2, "the object is charged once, to its holder");
        assert_eq!(azos_sched::shim_charged(B), 0);
        assert!(cap_store::get(A, cap_a, CapPerms::READ).is_ok(), "the sender keeps its capability");
        // Revoking the sender's capability takes the share with it (the warrant tree).
        cap_store::revoke(A, cap_a);
        assert!(cap_store::get(B, ro_b, CapPerms::READ).is_err(), "the share is a child of the sender's warrant");
    }

    /// **Canary.** Resolve the map with `READ` alone (`memobj_resolve_map`): the
    /// `MissingPerms` assertions read `Ok(_)`.
    #[test]
    fn a_map_needs_map_and_read_does_not_give_it() {
        let _g = setup();
        let _h = Hooks::install();
        azos_sched::shim_set_current(A, 0x1000);
        let cap_a = memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
        let held = cap_store::with_table(A, |t| t.peek_raw(cap_a.raw())).unwrap().expect("held").1;
        assert!(held.contains(CapPerms::RW.union(CapPerms::MAP)), "the creator maps its own region");
        assert!(held.contains(CapPerms::DELEGATE), "and may share or gift it");
        let map = |who: u32, cap: Cap<Shm>| cap_store::with_table(who, |t| memobj_resolve_map(t, cap, MAP_OP)).unwrap();

        let no_map = transfer(A, B, cap_a, true, Some(CapPerms::RW)).expect("share RW");
        assert_eq!(map(B, no_map), Err(MemObjError::Cap(CapError::MissingPerms)), "RW is no window");
        assert_eq!(cap_store::get(B, no_map, CapPerms::READ).map(|_| ()), Ok(()), "READ still resolves");
        // The window is how the region is read, so MAP alone is not a map.
        let map_only = transfer(A, C, cap_a, true, Some(CapPerms::MAP)).expect("share MAP");
        assert_eq!(map(C, map_only), Err(MemObjError::Cap(CapError::MissingPerms)), "MAP alone reads nothing");
        let view = transfer(A, B, cap_a, true, Some(CapPerms::READ.union(CapPerms::MAP))).expect("share READ|MAP");
        let g = map(B, view).expect("READ|MAP maps");
        assert!(!g.writable, "without WRITE the window is read-only");
        let rw = transfer(A, C, cap_a, true, Some(CapPerms::RW.union(CapPerms::MAP))).expect("share RW|MAP");
        assert!(map(C, rw).expect("RW|MAP maps").writable);
    }

    /// **Canary** `memobj-protect-max-canary`: "protect raised past the map's
    /// rights" fails.
    #[test]
    fn protect_never_goes_past_what_the_map_was_allowed() {
        let _g = setup();
        let _h = Hooks::install();
        azos_sched::shim_set_current(A, 0x1000);
        let cap = memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
        let r = cap_store::get(A, cap, CapPerms::READ).unwrap();
        assert_eq!(memobj_acquire_ref(B, r).map(|_| ()), Ok(()));
        // B mapped read-only: the access its capability allowed.
        assert_eq!(memobj_note_mapping_ref(B, r, sp(0xB000), VA, 1, MapAccess::RO), Ok(true));
        let raised = memobj_protect_ref(B, r, true);
        assert_eq!(raised, Err(MemObjError::Cap(CapError::MissingPerms)), "protect raised past the map's rights");
        assert!(PROTECTS.lock().unwrap().is_empty(), "and no PTE changed");
        assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA + 0x10_0000, 1, MapAccess::RW), Ok(true));
        assert_eq!(memobj_protect_ref(A, r, false), Ok(()));
        assert_eq!(memobj_protect_ref(A, r, true), Ok(()));
        assert_eq!(PROTECTS.lock().unwrap().len(), 2);
    }

    const ROOT_B: usize = 0xB000;
    const ROOT_C: usize = 0xC000;
    const VA_B: usize = 0x6100_0000;
    const VA_C: usize = 0x6200_0000;

    fn unmaps() -> Vec<(usize, usize, usize)> {
        let mut v = UNMAPS.lock().unwrap().clone();
        v.sort();
        v
    }

    /// Give back every reference of `tids` on `r` the way their exits do.
    fn release_all_holders(tids: &[u32], r: u32) {
        for &tid in tids {
            let _ = memobj_take_mapping_ref(tid, r);
            while memobj_release_ref(tid, r).is_ok() {}
        }
    }

    /// `A` creates an object of `pages` pages and maps it at `(ROOT_A, VA)`;
    /// the capability and the packed reference.
    fn created_and_mapped_by_a(pages: usize) -> (Cap<Shm>, u32) {
        azos_sched::shim_set_current(A, 0x1000);
        let cap = memobj_create_cap(A, pages, &MemSpec::anon(MemPerms::ReadWrite)).expect("create");
        let r = cap_store::get(A, cap, CapPerms::READ).unwrap();
        assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, pages, MapAccess::RW), Ok(true));
        (cap, r)
    }

    /// `from` shares `cap` with `to` (a DUP: the warrant tree gains a child),
    /// `to` takes its reference and maps `n` pages at `(root, va)`; the
    /// receiver's capability.
    fn shared_and_mapped(from: u32, to: u32, cap: Cap<Shm>, root: usize, va: usize, n: usize) -> Cap<Shm> {
        let shared = transfer(from, to, cap, true, None).expect("the share lands");
        acquire(to, shared).expect("the receiver takes a reference");
        let r = cap_store::get(to, shared, CapPerms::READ).unwrap();
        assert_eq!(memobj_note_mapping_ref(to, r, sp(root), va, n, MapAccess::RW), Ok(true));
        shared
    }

    /// **Canary** `memobj-sweep-no-hook-canary`: the sweep does not call the
    /// hook (boot had not registered it); the unmaps row fails and B and C still
    /// map the object.
    #[test]
    fn a_revoked_share_loses_its_mapping_and_its_references() {
        let _g = setup();
        let _h = Hooks::install();
        let (cap_a, r) = created_and_mapped_by_a(3);
        let cap_b = shared_and_mapped(A, B, cap_a, ROOT_B, VA_B, 2);
        let cap_c = shared_and_mapped(A, C, cap_a, ROOT_C, VA_C, 1);
        assert_eq!(refs(LAYOUT.idx(r)), Some(3), "A, B and C each hold one");

        let epoch = memobj_stale_epoch();
        let kept = cap_store::revoke_derived(A, cap_a.raw()).expect("A revokes what it derived");
        assert!(memobj_stale_epoch() > epoch, "the revoked mappings are stale for their spaces to find");
        assert_eq!(unmaps(), vec![(ROOT_B, VA_B, 2), (ROOT_C, VA_C, 1)], "B's and C's spaces, nothing of A's");
        for tid in [B, C] {
            assert_eq!(memobj_has_mapping_ref(tid, r), Ok(false), "the record of {tid} is gone");
        }
        assert_eq!(refs(LAYOUT.idx(r)), Some(1), "only A's reference is left");
        assert!(cap_store::get(B, cap_b, CapPerms::READ).is_err() && cap_store::get(C, cap_c, CapPerms::READ).is_err());
        assert_eq!(memobj_has_mapping_ref(A, r), Ok(true), "the revoker keeps its mapping");
        assert!(memobj_books_ref(r, ROOT_A, VA), "the revoker's mapping is still booked");
        assert!(!memobj_books_ref(r, ROOT_B, VA_B) && !memobj_books_ref(r, ROOT_C, VA_C));
        assert!(cap_store::get(A, Cap::<Shm>::from_raw(kept), CapPerms::READ).is_ok(), "and a capability that resolves");

        memobj_warrant_swept(r, cap_store::domain_key_of(B));
        assert_eq!(UNMAPS.lock().unwrap().len(), 2, "a second sweep of the same Domain takes nothing");
        release_all_holders(&[A], r);
        assert_eq!(azos_mm::shim_pages_in_use(), 0);
    }

    /// **Canary** `memobj-sweep-every-domain-canary`: `memobj_warrant_swept`
    /// ignores `owner` (takes every holder); D's mapping goes too and "D is not
    /// swept" fails.
    #[test]
    fn the_sweep_reaches_a_share_of_a_share_and_spares_other_objects_and_domains() {
        const D: u32 = 24;
        let _g = setup();
        cap_store::reset(D);
        let _h = Hooks::install();
        let (cap_a, r) = created_and_mapped_by_a(2);
        let other = memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
        let other_r = cap_store::get(A, other, CapPerms::READ).unwrap();
        let other_b = transfer(A, B, other, true, None).expect("the second object is shared too");
        acquire(B, other_b).unwrap();
        assert_eq!(memobj_note_mapping_ref(B, other_r, sp(ROOT_B), VA_B + 0x10_0000, 1, MapAccess::RW), Ok(true));

        let cap_b = shared_and_mapped(A, B, cap_a, ROOT_B, VA_B, 2);
        let cap_c = shared_and_mapped(B, C, cap_b, ROOT_C, VA_C, 2);
        // D holds a reference to `r` with no capability from this warrant tree.
        memobj_acquire_ref(D, r).expect("D takes a reference");
        assert_eq!(memobj_note_mapping_ref(D, r, sp(0xD000), VA_C + 0x10_0000, 2, MapAccess::RW), Ok(true));
        UNMAPS.lock().unwrap().clear();

        cap_store::revoke_derived(A, cap_a.raw()).expect("A revokes");
        assert_eq!(unmaps(), vec![(ROOT_B, VA_B, 2), (ROOT_C, VA_C, 2)], "B's and its pass-on C's");
        assert!(cap_store::get(C, cap_c, CapPerms::READ).is_err(), "the share of a share is revoked");
        assert_eq!(memobj_has_mapping_ref(B, other_r), Ok(true), "B's other object is left alone");
        assert_eq!(memobj_has_mapping_ref(D, r), Ok(true), "D is not swept");
        assert_eq!(memobj_has_mapping_ref(A, r), Ok(true));
        release_all_holders(&[A, D], r);
        release_all_holders(&[A, B], other_r);
        assert_eq!(azos_mm::shim_pages_in_use(), 0);
    }

    /// **Canary** `memobj-sweep-no-retain-canary`: the sweep skips
    /// `retain_unheld`; B's mapping goes and "B keeps its mapping" fails.
    #[test]
    fn a_domain_that_still_holds_the_object_by_another_capability_keeps_its_mapping() {
        let _g = setup();
        let _h = Hooks::install();
        let (cap_a, r) = created_and_mapped_by_a(2);
        let shared = shared_and_mapped(A, B, cap_a, ROOT_B, VA_B, 2);
        let own = mint(B, r);
        UNMAPS.lock().unwrap().clear();

        cap_store::revoke_derived(A, cap_a.raw()).expect("A revokes");
        assert!(cap_store::get(B, shared, CapPerms::READ).is_err(), "the share is swept");
        assert!(cap_store::get(B, own, CapPerms::READ).is_ok(), "B's other capability resolves");
        assert!(UNMAPS.lock().unwrap().is_empty(), "nothing of B's is unmapped");
        assert_eq!(memobj_has_mapping_ref(B, r), Ok(true), "B keeps its mapping");
        assert_eq!(refs(LAYOUT.idx(r)), Some(2), "and its reference");
        release_all_holders(&[A, B], r);
        assert_eq!(azos_mm::shim_pages_in_use(), 0);
    }

    /// **Canary (by hand):** drop the `h.pinned` test from
    /// `memobj_revoke_holder_ref`; B's pinned reference goes and the "still
    /// pinned" row fails.
    #[test]
    fn a_pinned_holder_keeps_its_pinned_reference_when_its_share_is_revoked() {
        let _g = setup();
        let _h = Hooks::install();
        let (cap_a, r) = created_and_mapped_by_a(2);
        let cap_b = shared_and_mapped(A, B, cap_a, ROOT_B, VA_B, 2);
        assert_eq!(memobj_pin_ref(B, r), Ok(true));
        assert_eq!(refs(LAYOUT.idx(r)), Some(2), "A's one, and B's, which the pin marks");

        cap_store::revoke_derived(A, cap_a.raw()).expect("A revokes");
        assert_eq!(unmaps(), vec![(ROOT_B, VA_B, 2)], "the mapping the record names is unmapped");
        assert_eq!(memobj_has_mapping_ref(B, r), Ok(false));
        assert_eq!(refs(LAYOUT.idx(r)), Some(2), "A's, and B's pinned one: no frame goes back under B's stranded PTEs");
        assert!(cap_store::get(B, cap_b, CapPerms::READ).is_err());
        memobj_release_all(B);
        assert_eq!(refs(LAYOUT.idx(r)), Some(1), "the exit gives the pinned one back");
        release_all_holders(&[A], r);
        assert_eq!(azos_mm::shim_pages_in_use(), 0);
    }

    /// **Canary** `memobj-sweep-no-hook-canary` does not apply (the hook is not
    /// reached); by hand: make `clear_all` revoke what it forwards
    /// (`clear_all` owing a revocation): B's capability is swept, its
    /// mapping unmapped, and every row below fails.
    #[test]
    fn a_sharers_exit_leaves_the_share_and_its_mapping() {
        let _g = setup();
        let _h = Hooks::install();
        let (cap_a, r) = created_and_mapped_by_a(2);
        let cap_b = shared_and_mapped(A, B, cap_a, ROOT_B, VA_B, 2);
        UNMAPS.lock().unwrap().clear();

        cap_store::reset(A);
        memobj_release_all(A);
        assert!(unmaps().is_empty(), "no unmap was shot at B's mapping (A's own goes with its address space)");
        assert!(cap_store::get(B, cap_b, CapPerms::READ).is_ok(), "B's capability still resolves");
        assert_eq!(memobj_has_mapping_ref(B, r), Ok(true), "B keeps its mapping");
        assert_eq!(refs(LAYOUT.idx(r)), Some(1), "and its reference, alone now");
        let grant = cap_store::with_table(B, |t| memobj_resolve_map(t, cap_b, MAP_OP)).unwrap();
        assert!(grant.is_ok(), "B can still map it");
        assert!(azos_mm::shim_pages_in_use() > 0, "the object lives on");
        release_all_holders(&[B], r);
        assert_eq!(azos_mm::shim_pages_in_use(), 0);
    }

    /// **Canary** (by hand): re-parent to 0 in `sweep_dead` (`Fate::Reparent(0)`
    /// always): the revoke finds nothing and "C loses the object" fails.
    #[test]
    fn a_revoke_reaches_the_share_of_a_share_whose_middle_link_was_closed() {
        let _g = setup();
        let _h = Hooks::install();
        let (cap_a, r) = created_and_mapped_by_a(2);
        let cap_b = shared_and_mapped(A, B, cap_a, ROOT_B, VA_B, 2);
        let cap_c = shared_and_mapped(B, C, cap_b, ROOT_C, VA_C, 1);
        memobj_take_mapping_ref(B, r).expect("B unmaps");
        UNMAPS.lock().unwrap().clear();
        cap_store::with_table(B, |t| memobj_release_cap(B, t, cap_b)).unwrap().expect("B closes");
        assert!(cap_store::get(B, cap_b, CapPerms::READ).is_err(), "B's handle is gone");
        assert!(cap_store::get(C, cap_c, CapPerms::READ).is_ok(), "C's share stays");
        assert_eq!(memobj_has_mapping_ref(C, r), Ok(true), "C keeps its mapping");
        assert!(UNMAPS.lock().unwrap().is_empty(), "nothing of C's was unmapped");

        cap_store::revoke_derived(A, cap_a.raw()).expect("A revokes what it derived");
        assert!(cap_store::get(C, cap_c, CapPerms::READ).is_err(), "C loses the object");
        assert_eq!(unmaps(), vec![(ROOT_C, VA_C, 1)], "and its mapping");
        assert_eq!(memobj_has_mapping_ref(C, r), Ok(false));
        assert_eq!(refs(LAYOUT.idx(r)), Some(1), "only A's reference is left");
        release_all_holders(&[A], r);
        assert_eq!(azos_mm::shim_pages_in_use(), 0);
    }

    #[test]
    fn the_holder_table_is_bounded_and_the_next_mapper_is_refused() {
        let _g = setup();
        let _h = Hooks::install();
        azos_sched::shim_set_current(A, 0x1000);
        let cap = memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
        let r = cap_store::get(A, cap, CapPerms::READ).unwrap();
        // Live tasks of Domains of their own: TIDs below the shim's MAX_TASKS.
        let tids: Vec<u32> = (0..MAX_MEMOBJ_HOLDERS as u32).map(|k| if k == 0 { A } else { 30 + k }).collect();
        assert!(tids.iter().all(|&t| azos_sched::idx_for_tid(t).is_some()));
        for (k, &tid) in tids.iter().enumerate() {
            if tid != A {
                memobj_acquire_ref(tid, r).expect("a holder slot is free");
            }
            let root = 0x1_0000 + k * 0x1000;
            assert_eq!(memobj_note_mapping_ref(tid, r, sp(root), VA + k * 0x10_0000, 1, MapAccess::RW), Ok(true));
        }
        assert_eq!(memobj_acquire_ref(30 + MAX_MEMOBJ_HOLDERS as u32, r), Err(MemObjError::Closed), "the list is full");
        release_all_holders(&tids, r);
    }

    #[test]
    fn a_cow_clone_shares_frames_until_the_break_and_the_last_release_frees_them() {
        let _g = setup();
        let _h = Hooks::install();
        azos_sched::shim_set_current(A, 0x1000);
        let cap = memobj_create_cap(A, 2, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
        let src = cap_store::get(A, cap, CapPerms::READ).unwrap();
        let shared: Vec<usize> = (0..2).map(|i| memobj_page_phys_ref(src, i).unwrap().unwrap()).collect();
        let clone = memobj_clone(A, src, B, MemPerms::ReadWrite).expect("clone");
        assert_eq!(memobj_page_phys_ref(clone, 0), Ok(Some(shared[0])), "the clone shares the frame");
        assert_eq!(memobj_cow_break(clone, 0), Ok(()));
        let own = memobj_page_phys_ref(clone, 0).unwrap().unwrap();
        assert_ne!(own, shared[0]);
        release_all_holders(&[A], src);
        assert_eq!(memobj_info(LAYOUT.idx(src)), None);
        assert_eq!(azos_mm::shim_free_count(shared[1]), 0, "still held by the clone");
        assert_eq!(azos_mm::shim_free_count(shared[0]), 1, "page 0 had one sharer left: the source");
        release_all_holders(&[B], clone);
        assert_eq!(azos_mm::shim_pages_in_use(), 0);
    }

    // A file stands in as a byte vector. The file layer's side is `tests/host/fs-tests`.

    use core::sync::atomic::AtomicBool;
    use azos_mm::pager::{PageIoError, PAGE_KEY_LEN};

    struct FileBacking {
        data: StdMutex<Vec<u8>>,
        reads: AtomicUsize,
        /// `(byte offset, length)` of every write-back.
        writes: StdMutex<Vec<(u64, usize)>>,
        fail_reads: AtomicBool,
        fail_writes: AtomicBool,
        /// Run (with no lock of ours held) inside every write-back.
        in_write: StdMutex<Option<fn(u32)>>,
        /// Run (with no lock of ours held) after the page was copied out, before the write-back returns.
        after_write: StdMutex<Option<fn(u32)>>,
        cur: AtomicU32,
        /// Pins and unpins the regions made (`PageBacking::pin`).
        pins: AtomicU32,
        unpins: AtomicU32,
    }

    impl PageBacking for FileBacking {
        fn pin(&self, _k: &PageKey) {
            self.pins.fetch_add(1, Ordering::SeqCst);
        }

        fn unpin(&self, _k: &PageKey) {
            self.unpins.fetch_add(1, Ordering::SeqCst);
        }

        fn read_page(&self, _k: &PageKey, off: u64, dst: &mut [u8]) -> Result<usize, PageIoError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if self.fail_reads.load(Ordering::SeqCst) {
                return Err(PageIoError::Io);
            }
            let d = self.data.lock().unwrap();
            let off = off as usize;
            if off >= d.len() {
                return Ok(0);
            }
            let n = dst.len().min(d.len() - off);
            dst[..n].copy_from_slice(&d[off..off + n]);
            Ok(n)
        }

        fn write_page(&self, _k: &PageKey, off: u64, src: &[u8]) -> Result<(), PageIoError> {
            let hook = *self.in_write.lock().unwrap();
            if let Some(f) = hook {
                f(self.cur.load(Ordering::SeqCst));
            }
            if self.fail_writes.load(Ordering::SeqCst) {
                return Err(PageIoError::Io);
            }
            self.writes.lock().unwrap().push((off, src.len()));
            let mut d = self.data.lock().unwrap();
            let off = off as usize;
            assert!(off + src.len() <= d.len(), "a write-back lengthened the file");
            d[off..off + src.len()].copy_from_slice(src);
            drop(d);
            let hook = *self.after_write.lock().unwrap();
            if let Some(f) = hook {
                f(self.cur.load(Ordering::SeqCst));
            }
            Ok(())
        }
    }

    /// A file of `len` bytes, byte `p` being `p % 251 + 1` (never 0, so a zero
    /// is the cache's, not the file's).
    fn file(len: usize) -> &'static FileBacking {
        Box::leak(Box::new(FileBacking {
            data: StdMutex::new((0..len).map(|p| (p % 251 + 1) as u8).collect()),
            reads: AtomicUsize::new(0),
            writes: StdMutex::new(Vec::new()),
            fail_reads: AtomicBool::new(false),
            fail_writes: AtomicBool::new(false),
            in_write: StdMutex::new(None),
            after_write: StdMutex::new(None),
            cur: AtomicU32::new(0),
            pins: AtomicU32::new(0),
            unpins: AtomicU32::new(0),
        }))
    }

    const FKEY: PageKey = PageKey([7; PAGE_KEY_LEN]);
    const PAGE: usize = azos_arch::PAGE_SIZE;

    /// The cache's frame of page `i`, which must be in the cache.
    fn cached(r: u32, i: usize) -> &'static mut [u8] {
        let p = memobj_page_phys_ref(r, i).unwrap().expect("page is in the cache");
        // SAFETY: a frame of a live object, in a single-threaded test.
        unsafe { frame_bytes(p) }
    }

    fn fbyte(p: usize) -> u8 {
        (p % 251 + 1) as u8
    }

    /// **Canary.** The pager taking its region users with
    /// `memobj_paged_users_add_ref`: no pin, and the file can be destroyed
    /// under a mapping.
    #[test]
    fn file_regions_pin_the_file_and_transient_users_do_not() {
        let _g = setup();
        let (f, r, _) = window();
        let pins = || (f.pins.load(Ordering::SeqCst), f.unpins.load(Ordering::SeqCst));
        memobj_paged_users_add_ref(r);
        memobj_paged_users_drop_ref(r);
        assert_eq!(pins(), (0, 0), "a cache read or write is not a mapping");
        memobj_paged_region_add_ref(r);
        memobj_paged_region_add_ref(r);
        assert_eq!(pins(), (1, 0), "two regions, one pin");
        assert_eq!(memobj_paged_users_ref(r), 2);
        memobj_paged_region_drop_ref(r);
        assert_eq!(pins(), (1, 0), "one region left");
        memobj_paged_region_drop_ref(r);
        assert_eq!(pins(), (1, 1), "the last region's end lets the file go");
        assert_eq!(memobj_paged_users_ref(r), 0);
    }

    /// `release_range` runs under a group's mm_lock and an unpin may sleep in
    /// the filesystem, so the last region's unpin waits for the drain.
    #[test]
    fn locked_region_drop_defers_unpin() {
        let _g = setup();
        let (f, r, _) = window();
        let pins = || (f.pins.load(Ordering::SeqCst), f.unpins.load(Ordering::SeqCst));
        memobj_paged_region_add_ref(r);
        memobj_paged_region_drop_later_ref(r);
        assert_eq!(pins(), (1, 0), "no unpin under the lock");
        assert_eq!(memobj_paged_users_ref(r), 0);
        assert_eq!(memobj_paged_close_ref(r), Err(PagedError::Obj(MemObjError::Busy)), "a due unpin keeps the object");
        memobj_paged_region_add_ref(r);
        assert_eq!(pins(), (1, 0), "a region made before the drain keeps the pin it finds");
        memobj_paged_region_drop_later_ref(r);
        memobj_paged_unpins_due();
        assert_eq!(pins(), (1, 1), "the drain lets the file go once");
        memobj_paged_unpins_due();
        assert_eq!(pins(), (1, 1));
        assert_eq!(memobj_paged_close_ref(r), Ok(()));
    }

    /// A 3-page window at file page 5, ending 100 bytes into the third page.
    fn window() -> (&'static FileBacking, u32, usize) {
        let page = azos_arch::PAGE_SIZE;
        let size = 7 * page + 100;
        let f = file(size);
        let r = memobj_create_paged(f, FKEY, 5, 3, size as u64, MemPerms::ReadWrite).expect("create");
        f.cur.store(r, Ordering::SeqCst);
        (f, r, 5 * page)
    }

    /// **Canary (by hand).** `paged_page_in` filling without the
    /// resident-slot early return: "a hit read the file again" red.
    #[test]
    fn a_paged_object_reads_through_the_cache_and_fills_each_page_once() {
        let _g = setup();
        let page = azos_arch::PAGE_SIZE;
        let (f, r, base) = window();
        assert_eq!(memobj_paged_info_ref(r).unwrap().resident, 0, "no frame before the first use");
        assert_eq!(azos_mm::shim_pages_in_use(), 0);

        let len = 2 * page + 100;
        let mut buf = vec![0u8; len];
        assert_eq!(memobj_paged_read_ref(r, 0, &mut buf), Ok(len));
        assert!(buf.iter().enumerate().all(|(p, &b)| b == fbyte(base + p)), "the window's bytes are the file's");
        assert_eq!(f.reads.load(Ordering::SeqCst), 3, "one backing call per page");
        assert_eq!(memobj_paged_info_ref(r).unwrap().resident, 0b111);
        assert_eq!(azos_mm::shim_pages_in_use(), 3);
        assert!(cached(r, 2)[100..].iter().all(|&b| b == 0), "zeros after the file's end");
        assert_eq!(cached(r, 2)[99], fbyte(base + 2 * page + 99));

        assert_eq!(memobj_paged_read_ref(r, 10, &mut buf[..20]), Ok(20));
        memobj_paged_frame_ref(r, 1, false).expect("a hit");
        assert_eq!(f.reads.load(Ordering::SeqCst), 3, "a hit read the file again");

        let mut tail = [0u8; 50];
        assert_eq!(memobj_paged_read_ref(r, 2 * page + 90, &mut tail), Ok(10), "the file ends there");
        assert_eq!(memobj_paged_read_ref(r, 3 * page, &mut tail), Ok(0), "past the window");
        assert_eq!(memobj_page_phys_ref(r, 3), Ok(None));

        assert_eq!(memobj_paged_drop_clean(8), 3);
        assert_eq!(azos_mm::shim_pages_in_use(), 0);
        f.fail_reads.store(true, Ordering::SeqCst);
        assert_eq!(memobj_paged_read_ref(r, 0, &mut tail), Err(PagedError::Io(PageIoError::Io)));
        assert_eq!(azos_mm::shim_pages_in_use(), 0, "a failed fill leaked its frame");
        assert_eq!(memobj_page_phys_ref(r, 0), Ok(None));
        f.fail_reads.store(false, Ordering::SeqCst);
        assert_eq!(memobj_paged_read_ref(r, 0, &mut tail), Ok(50));

        assert_eq!(memobj_paged_close_ref(r), Ok(()));
        assert_eq!(azos_mm::shim_pages_in_use(), 0);
        assert_eq!(memobj_paged_info_ref(r), Err(STALE), "the object ended with its last reference");
    }

    /// **Canary (by hand).** `write_back_page` writing all of
    /// `src`: the fake file's "lengthened the file" assert fires.
    #[test]
    fn a_dirty_page_is_written_back_once_and_only_its_valid_part() {
        let _g = setup();
        let page = azos_arch::PAGE_SIZE;
        let (f, r, base) = window();

        assert_eq!(memobj_paged_write_ref(r, 2 * page + 90, &[0xEE; 50]), Ok((10, 1)), "stops at the end of the file");
        assert_eq!(memobj_paged_info_ref(r).unwrap().dirty, 0b100);
        assert_eq!(f.data.lock().unwrap()[base + 2 * page + 90], fbyte(base + 2 * page + 90), "not in the file yet");
        assert_eq!(memobj_paged_writeback_ref(r), Ok(1));
        assert_eq!(f.writes.lock().unwrap().as_slice(), &[((base + 2 * page) as u64, 100)], "the valid part only");
        let d = f.data.lock().unwrap();
        assert_eq!(d.len(), base + 2 * page + 100, "the file did not grow");
        assert!(d[base + 2 * page + 90..].iter().all(|&b| b == 0xEE));
        drop(d);
        assert_eq!(memobj_paged_info_ref(r).unwrap().dirty, 0);
        assert_eq!(memobj_paged_writeback_ref(r), Ok(0), "nothing to write twice");

        assert_eq!(memobj_paged_write_ref(r, 3, &[0xAB]), Ok((1, 1)));
        f.fail_writes.store(true, Ordering::SeqCst);
        assert_eq!(memobj_paged_writeback_ref(r), Err(PagedError::Io(PageIoError::Io)));
        assert_eq!(memobj_paged_info_ref(r).unwrap().dirty, 0b001, "still dirty");
        f.fail_writes.store(false, Ordering::SeqCst);
        assert_eq!(memobj_paged_writeback_ref(r), Ok(1));
        assert_eq!(f.data.lock().unwrap()[base + 3], 0xAB);

        assert_eq!(memobj_paged_write_ref(r, page + 1, &[0xCD]), Ok((1, 1)));
        assert_eq!(memobj_paged_close_ref(r), Ok(()));
        assert_eq!(f.data.lock().unwrap()[base + page + 1], 0xCD, "close wrote the dirty page");
        assert_eq!(azos_mm::shim_pages_in_use(), 0);

        let ro = memobj_create_paged(f, FKEY, 5, 1, 6 * page as u64, MemPerms::ReadOnly).unwrap();
        let denied = PagedError::Obj(MemObjError::Cap(CapError::MissingPerms));
        assert_eq!(memobj_paged_write_ref(ro, 0, &[1]), Err(denied));
        assert_eq!(memobj_paged_frame_ref(ro, 0, true), Err(denied));
        assert_eq!(memobj_paged_close_ref(ro), Ok(()));
    }

    /// **Canary (by hand).** `memobj_paged_drop_clean` without the
    /// `must_flush` test: "dropped a dirty page" red.
    #[test]
    fn a_clean_page_is_dropped_under_pressure_and_a_dirty_one_is_not() {
        let _g = setup();
        let page = azos_arch::PAGE_SIZE;
        let (f, r, base) = window();
        let mut b = [0u8; 4];
        assert_eq!(memobj_paged_read_ref(r, 0, &mut b), Ok(4));
        assert_eq!(memobj_paged_read_ref(r, page, &mut b), Ok(4));
        assert_eq!(memobj_paged_write_ref(r, page + 8, &[0x55]), Ok((1, 1)));
        assert_eq!(azos_mm::shim_pages_in_use(), 2);

        assert_eq!(memobj_paged_drop_clean(8), 1, "dropped a dirty page");
        assert_eq!(azos_mm::shim_pages_in_use(), 1, "the clean frame went back to the allocator");
        assert_eq!(memobj_paged_info_ref(r).unwrap().resident, 0b010);
        assert_eq!(memobj_paged_drop_clean(8), 0, "the dirty page stays");

        let reads = f.reads.load(Ordering::SeqCst);
        assert_eq!(memobj_paged_read_ref(r, 0, &mut b), Ok(4));
        assert_eq!(f.reads.load(Ordering::SeqCst), reads + 1);
        assert_eq!(b, [fbyte(base), fbyte(base + 1), fbyte(base + 2), fbyte(base + 3)]);
        assert_eq!(memobj_paged_writeback_ref(r), Ok(1));
        assert_eq!(memobj_paged_drop_clean(1), 1, "bounded by the budget");
        assert_eq!(memobj_paged_drop_clean(8), 1);
        assert_eq!(azos_mm::shim_pages_in_use(), 0);
        assert_eq!(memobj_paged_close_ref(r), Ok(()));
    }

    /// **Canary (by hand).** `memobj_paged_reclaim` dropping before
    /// it writes back: "the dirty page was not dropped in the same pass" red.
    #[test]
    fn the_reclaim_pass_writes_back_before_it_drops() {
        let _g = setup();
        let page = azos_arch::PAGE_SIZE;
        let (f, r, _base) = window();
        let mut b = [0u8; 4];
        assert_eq!(memobj_paged_read_ref(r, 0, &mut b), Ok(4));
        assert_eq!(memobj_paged_write_ref(r, page + 8, &[0x55]), Ok((1, 1)));
        assert_eq!(azos_mm::shim_pages_in_use(), 2);

        let got = memobj_paged_reclaim(8);
        assert_eq!(got, PagedReclaim { written: 1, dropped: 2, failed: 0 }, "the dirty page was not dropped in the same pass");
        assert_eq!(azos_mm::shim_pages_in_use(), 0);

        assert_eq!(memobj_paged_read_ref(r, 0, &mut b), Ok(4));
        assert_eq!(memobj_paged_write_ref(r, page + 8, &[0x66]), Ok((1, 1)));
        f.fail_writes.store(true, Ordering::SeqCst);
        let got = memobj_paged_reclaim(8);
        assert_eq!(got, PagedReclaim { written: 0, dropped: 1, failed: 1 });
        assert_eq!(memobj_paged_info_ref(r).unwrap().resident, 0b010, "only the dirty page is left");
        f.fail_writes.store(false, Ordering::SeqCst);
        assert_eq!(memobj_paged_close_ref(r), Ok(()));
        assert_eq!(azos_mm::shim_pages_in_use(), 0);
    }

    /// **Canary (by hand).** `writable_mapped` returning false:
    /// "dropped a page under a writable mapping" red.
    #[test]
    fn a_mapping_shares_the_cache_frame_and_a_drop_unmaps_it() {
        let _g = setup();
        let _h = Hooks::install();
        let page = azos_arch::PAGE_SIZE;
        let (f, r, base) = window();
        memobj_acquire_ref(A, r).expect("acquire");
        assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 3, MapAccess::RO), Ok(true));

        let p1 = memobj_paged_frame_ref(r, 1, false).expect("fill");
        assert_eq!(memobj_page_phys_ref(r, 1), Ok(Some(p1)), "the object's page is the frame the mapper got");
        assert_eq!(memobj_resolve_mapped(A, VA + page + 16), Some((r, page + 16)));
        assert_eq!(
            memobj_with_mapped_word(A, VA + page + 16, false, |_, _, w| w as *const AtomicU32 as usize),
            Ok(Some(azos_mm::addr::phys_to_virt(p1 + 16))),
            "the mapping resolves to the same frame"
        );
        assert!(cached(r, 1).iter().enumerate().all(|(p, &b)| b == fbyte(base + page + p)));
        assert_eq!(memobj_paged_write_ref(r, page, &[0x77]), Ok((1, 1)));
        assert_eq!(cached(r, 1)[0], 0x77, "a kernel write shows through the mapped frame");
        assert_eq!(memobj_paged_frame_ref(r, 1, false), Ok(p1), "a second ask is the same frame");

        assert_eq!(memobj_paged_drop_clean(8), 0, "dirty");
        assert_eq!(memobj_paged_writeback_ref(r), Ok(1));
        assert!(UNMAPS.lock().unwrap().is_empty());
        assert_eq!(memobj_paged_drop_clean(8), 1);
        assert_eq!(unmaps(), vec![(ROOT_A, VA + page, 1)], "the rmap unmapped the page from the holder's space");
        assert_eq!(memobj_page_phys_ref(r, 1), Ok(None));
        assert_eq!(memobj_resolve_mapped(A, VA + page), None, "the mapping names no word of a page that is out");
        assert_eq!(f.data.lock().unwrap()[base + page], 0x77, "and the file has the write");

        let again = memobj_paged_frame_ref(r, 1, false).unwrap();
        assert_eq!(cached(r, 1)[0], 0x77);
        assert_eq!(memobj_page_phys_ref(r, 1), Ok(Some(again)));

        assert_eq!(memobj_take_mapping_ref(A, r), Ok(Some((VA, 3))));
        assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 3, MapAccess::RW), Ok(true));
        memobj_paged_frame_ref(r, 2, true).unwrap();
        UNMAPS.lock().unwrap().clear();
        assert_eq!(memobj_paged_info_ref(r).unwrap().dirty, 0b110, "resident pages under a writable mapping");
        assert_eq!(memobj_paged_drop_clean(8), 0, "dropped a page under a writable mapping");
        assert_eq!(memobj_paged_writeback_ref(r), Ok(2));
        assert_eq!(memobj_paged_writeback_ref(r), Ok(2), "a writable mapping is written again on every pass");
        assert_eq!(memobj_paged_drop_clean(8), 0);
        assert!(UNMAPS.lock().unwrap().is_empty());
        assert_eq!(memobj_take_mapping_ref(A, r), Ok(Some((VA, 3))));
        assert_eq!(memobj_paged_drop_clean(8), 0, "the ended writable mapping leaves its pages to one more flush");
        assert_eq!(memobj_paged_writeback_ref(r), Ok(2));
        assert_eq!(memobj_paged_drop_clean(8), 2, "clean once flushed");
        assert_eq!(azos_mm::shim_pages_in_use(), 0);

        // The holder's reference keeps the object, so the kernel's close waits.
        assert_eq!(memobj_paged_close_ref(r), Err(PagedError::Obj(MemObjError::Busy)));
        assert_eq!(memobj_release_ref(A, r), Ok(()));
        assert_eq!(memobj_paged_close_ref(r), Ok(()));
    }

    /// **Canary (by hand).** Take the `installing` test out of
    /// `memobj_paged_drop_clean`: the first `drop_clean` takes the pinned page.
    #[test]
    fn a_pinned_install_is_not_dropped_until_it_ends() {
        let _g = setup();
        let _h = Hooks::install();
        let (_f, r, _base) = window();
        let p = memobj_paged_frame_pinned_ref(r, 1, false).expect("fill");
        assert_eq!(memobj_paged_drop_clean(8), 0, "dropped a frame whose install was in flight");
        assert_eq!(memobj_paged_forget_ref(r, 0), Err(PagedError::Obj(MemObjError::Busy)), "a truncate waits for the install");
        assert_eq!(memobj_page_phys_ref(r, 1), Ok(Some(p)), "the frame is still the cache's");
        memobj_install_done_ref(r, 1);
        assert_eq!(memobj_paged_drop_clean(8), 1, "dropped once the install ended");
        assert_eq!(memobj_page_phys_ref(r, 1), Ok(None));
        assert_eq!(memobj_paged_close_ref(r), Ok(()));
    }

    #[test]
    fn generic_operations_refuse_a_paged_object() {
        let _g = setup();
        let page = azos_arch::PAGE_SIZE;
        let (_f, r, _) = window();
        let mut b = [0u8; 1];
        for i in 0..3 {
            memobj_paged_read_ref(r, i * page, &mut b).unwrap();
        }
        let anon = memobj_create_ref(A, 2, MemPerms::ReadWrite).unwrap();

        memobj_acquire_ref(A, r).unwrap();
        assert_eq!(memobj_clone(A, r, B, MemPerms::ReadWrite), Err(MemObjError::BadArg));
        assert_eq!(memobj_move(A, B, r), Err(MemObjError::BadArg));
        assert_eq!(memobj_create_spec(A, 1, &MemSpec { kind: MemKind::Paged, ..MemSpec::anon(MemPerms::ReadWrite) }), Err(MemObjError::BadArg));
        assert_eq!(memobj_paged_info_ref(anon), Err(MemObjError::BadArg), "an Anon object is not a cache");
        assert_eq!(memobj_paged_read_ref(anon, 0, &mut b), Err(PagedError::Obj(MemObjError::BadArg)));
        assert_eq!(memobj_release_ref(A, r), Ok(()));
        assert_eq!(memobj_paged_close_ref(r), Ok(()));
        assert!(memobj_release_ref(A, anon).is_ok());
        assert_eq!(azos_mm::shim_pages_in_use(), 0);
    }

    /// **Canary (by hand).** `memobj_paged_drop_clean` without its
    /// `flushing` test: "dropped a page that is being written back" red.
    #[test]
    fn a_page_being_written_back_is_neither_dropped_nor_written() {
        static DROPPED: AtomicUsize = AtomicUsize::new(usize::MAX);
        static WRITE: StdMutex<Option<Result<(usize, usize), PagedError>>> = StdMutex::new(None);
        static LOCK_FREE: AtomicBool = AtomicBool::new(false);
        fn inside(r: u32) {
            LOCK_FREE.store(__memobj_table_unlocked_for_tests(), Ordering::SeqCst);
            DROPPED.store(memobj_paged_drop_clean(8), Ordering::SeqCst);
            *WRITE.lock().unwrap() = Some(memobj_paged_write_ref(r, 0, &[1]));
        }
        let _g = setup();
        let (f, r, _) = window();
        assert_eq!(memobj_paged_write_ref(r, 0, &[0x42]), Ok((1, 1)));
        *f.in_write.lock().unwrap() = Some(inside);
        assert_eq!(memobj_paged_writeback_ref(r), Ok(1));
        *f.in_write.lock().unwrap() = None;
        assert!(LOCK_FREE.load(Ordering::SeqCst), "the backing was called with the table locked");
        assert_eq!(DROPPED.load(Ordering::SeqCst), 0, "dropped a page that is being written back");
        assert_eq!(WRITE.lock().unwrap().take(), Some(Err(PagedError::Obj(MemObjError::Busy))));
        assert_eq!(memobj_paged_write_ref(r, 0, &[1]), Ok((1, 1)), "writable again");
        assert_eq!(memobj_paged_close_ref(r), Ok(()));
    }

    fn grow_file(f: &FileBacking, by: usize) {
        let mut d = f.data.lock().unwrap();
        let n = d.len();
        d.extend((n..n + by).map(fbyte));
    }

    /// **Canaries (by hand).** `memobj_paged_set_size_ref` keeping
    /// the old-end page: the "zeros that are bytes now" read red. Dropping
    /// every page on growth: "a growth refilled the whole file" red. Skipping
    /// the write-back: "dirty bytes reached the file" red. Not clearing on
    /// shrink: the shrink row red.
    #[test]
    fn a_longer_file_keeps_its_pages_but_the_old_end_and_a_shorter_one_loses_them() {
        let _g = setup();
        let page = azos_arch::PAGE_SIZE;
        let (f, r, base) = window();
        let old = 7 * page + 100;
        let mut all = vec![0u8; 2 * page + 100];
        assert_eq!(memobj_paged_read_ref(r, 0, &mut all), Ok(2 * page + 100));
        assert_eq!(memobj_paged_info_ref(r).unwrap().resident, 0b111);
        assert_eq!(f.reads.load(Ordering::SeqCst), 3);

        assert_eq!(memobj_paged_write_ref(r, 5, &[0xDD; 4]), Ok((4, 1)));
        grow_file(f, 200);
        assert_eq!(memobj_paged_set_size_ref(r, old as u64 + 200), Ok(()));
        assert_eq!(f.data.lock().unwrap()[base + 5], 0xDD, "dirty bytes reached the file");
        assert_eq!(f.writes.lock().unwrap().as_slice(), &[(base as u64, page)], "page 0 at the old size, whole page");
        let info = memobj_paged_info_ref(r).unwrap();
        assert_eq!((info.size, info.resident, info.dirty), (old as u64 + 200, 0b011, 0), "all but the old-end page");
        assert_eq!(f.reads.load(Ordering::SeqCst), 3, "a growth refilled the whole file");
        let mut tail = vec![0u8; 300];
        assert_eq!(memobj_paged_read_ref(r, 2 * page, &mut tail), Ok(300));
        assert!(tail.iter().enumerate().all(|(p, &b)| b == fbyte(base + 2 * page + p)), "the zeros are bytes now");
        assert_eq!(f.reads.load(Ordering::SeqCst), 4, "the old-end page alone was filled again");

        // The same size: nothing, not even a write-back.
        f.writes.lock().unwrap().clear();
        assert_eq!(memobj_paged_write_ref(r, page, &[1]), Ok((1, 1)));
        assert_eq!(memobj_paged_set_size_ref(r, old as u64 + 200), Ok(()));
        assert!(f.writes.lock().unwrap().is_empty(), "the same size wrote back");
        assert_eq!(memobj_paged_info_ref(r).unwrap().dirty, 0b010);

        // A shorter file is another object: dirt written at the old size, then nothing is left.
        assert_eq!(memobj_paged_set_size_ref(r, 3 * page as u64), Ok(()));
        assert_eq!(f.data.lock().unwrap()[base + page], 1, "dirty bytes reached the file before the cut");
        let info = memobj_paged_info_ref(r).unwrap();
        assert_eq!((info.size, info.resident, info.dirty), (3 * page as u64, 0, 0));
        assert_eq!(azos_mm::shim_pages_in_use(), 0, "the frames went back");
        let mut b = [0u8; 8];
        assert_eq!(memobj_paged_read_ref(r, 2 * page - 4, &mut b), Ok(0), "the cache serves nothing past the new end");
        assert_eq!(memobj_paged_close_ref(r), Ok(()));
    }

    #[test]
    fn a_page_aligned_old_end_drops_the_page_after_it_and_a_failed_write_back_changes_nothing() {
        let _g = setup();
        let page = azos_arch::PAGE_SIZE;
        let size = 7 * page;
        let f = file(size);
        let r = memobj_create_paged(f, FKEY, 5, 3, size as u64, MemPerms::ReadWrite).unwrap();
        memobj_paged_frame_ref(r, 1, false).unwrap();
        memobj_paged_frame_ref(r, 2, false).unwrap();
        assert_eq!(memobj_paged_info_ref(r).unwrap().resident, 0b110, "page 2 is past the end: zeros");
        grow_file(f, 10);
        assert_eq!(memobj_paged_set_size_ref(r, size as u64 + 10), Ok(()));
        assert_eq!(memobj_paged_info_ref(r).unwrap().resident, 0b010, "only the page past the old end went");

        assert_eq!(memobj_paged_write_ref(r, page + 3, &[0xEE]), Ok((1, 1)));
        f.fail_writes.store(true, Ordering::SeqCst);
        grow_file(f, 10);
        assert_eq!(memobj_paged_set_size_ref(r, size as u64 + 20), Err(PagedError::Io(PageIoError::Io)));
        let info = memobj_paged_info_ref(r).unwrap();
        assert_eq!((info.size, info.resident, info.dirty), (size as u64 + 10, 0b010, 0b010), "nothing changed");
        f.fail_writes.store(false, Ordering::SeqCst);
        assert_eq!(memobj_paged_set_size_ref(r, size as u64 + 20), Ok(()));
        assert_eq!(memobj_paged_close_ref(r), Ok(()));
        assert_eq!(azos_mm::shim_pages_in_use(), 0);
    }

    /// **Canary (by hand).** `memobj_paged_forget_ref` writing back
    /// first: "a forgotten page was written" red. Not clearing the dirty bit:
    /// the info row red.
    #[test]
    fn forgetting_drops_dirty_pages_unwritten_and_unmaps_them() {
        let _g = setup();
        let _h = Hooks::install();
        let page = azos_arch::PAGE_SIZE;
        let (f, r, base) = window();
        let mut all = vec![0u8; 2 * page + 100];
        assert_eq!(memobj_paged_read_ref(r, 0, &mut all), Ok(2 * page + 100));
        assert_eq!(memobj_paged_write_ref(r, 3, &[0x11]), Ok((1, 1)));
        assert_eq!(memobj_paged_write_ref(r, page + 3, &[0x22]), Ok((1, 1)));
        assert_eq!(memobj_paged_write_ref(r, 2 * page + 3, &[0x33]), Ok((1, 1)));
        assert_eq!(memobj_paged_info_ref(r).unwrap().dirty, 0b111);

        assert_eq!(memobj_paged_forget_ref(r, (5 + 1) as u64 * page as u64 + 17), Ok(()));
        let info = memobj_paged_info_ref(r).unwrap();
        assert_eq!((info.resident, info.dirty), (0b001, 0b001));
        assert!(f.writes.lock().unwrap().is_empty(), "a forgotten page was written");
        assert_ne!(f.data.lock().unwrap()[base + page + 3], 0x22);
        assert_eq!(memobj_paged_forget_ref(r, 100 * page as u64), Ok(()));
        assert_eq!(memobj_paged_info_ref(r).unwrap().resident, 0b001);
        assert_eq!(memobj_paged_forget_ref(r, 0), Ok(()));
        assert_eq!(memobj_paged_info_ref(r).unwrap().resident, 0);
        assert_eq!(azos_mm::shim_pages_in_use(), 0);
        assert_eq!(memobj_paged_close_ref(r), Ok(()));
        assert!(f.writes.lock().unwrap().is_empty(), "the dirt was gone: close wrote nothing");

        let (_f2, r2, _) = window();
        memobj_acquire_ref(A, r2).expect("acquire");
        assert_eq!(memobj_note_mapping_ref(A, r2, sp(ROOT_A), VA, 3, MapAccess::RO), Ok(true));
        memobj_paged_frame_ref(r2, 1, false).unwrap();
        UNMAPS.lock().unwrap().clear();
        assert_eq!(memobj_paged_forget_ref(r2, 6 * page as u64), Ok(()));
        assert_eq!(unmaps(), vec![(ROOT_A, VA + page, 1)], "the mapper lost the page before the frame went");
        assert_eq!(memobj_paged_info_ref(r2).unwrap().resident, 0);
        memobj_paged_frame_ref(r2, 1, false).unwrap();
        assert_eq!(memobj_pin_ref(A, r2), Ok(true));
        assert_eq!(memobj_paged_forget_ref(r2, 0), Err(PagedError::Obj(MemObjError::Busy)));
        assert_eq!(memobj_paged_info_ref(r2).unwrap().resident, 0b010, "a refused forget dropped nothing");
        memobj_release_all(A);
        UNMAPS.lock().unwrap().clear();
        assert_eq!(memobj_paged_close_ref(r2), Ok(()));
    }

    #[test]
    fn a_page_being_written_back_refuses_a_forget_and_a_set_size() {
        use std::sync::Mutex as M;
        static SEEN: M<Vec<Result<(), PagedError>>> = M::new(Vec::new());
        fn inside(r: u32) {
            let mut seen = SEEN.lock().unwrap();
            seen.push(memobj_paged_forget_ref(r, 0));
            seen.push(memobj_paged_set_size_ref(r, 1));
        }
        let _g = setup();
        let (f, r, _) = window();
        assert_eq!(memobj_paged_write_ref(r, 0, &[0x42]), Ok((1, 1)));
        *f.in_write.lock().unwrap() = Some(inside);
        assert_eq!(memobj_paged_writeback_ref(r), Ok(1));
        *f.in_write.lock().unwrap() = None;
        let seen = SEEN.lock().unwrap();
        let busy = Err(PagedError::Obj(MemObjError::Busy));
        assert_eq!(seen[0], busy, "forgot the page that is being written");
        assert_eq!(seen[1], busy, "cut the file under the write");
        drop(seen);
        assert_eq!(memobj_paged_info_ref(r).unwrap().resident, 0b001);
        assert_eq!(memobj_paged_close_ref(r), Ok(()));
    }

    /// **Canary (by hand).** Counting every page a write touches:
    /// the second and third asserts red.
    #[test]
    fn a_write_counts_the_pages_it_made_dirty() {
        let _g = setup();
        let page = azos_arch::PAGE_SIZE;
        let (_f, r, _) = window();
        assert_eq!(memobj_paged_write_ref(r, 1, &[1; 8]), Ok((8, 1)));
        assert_eq!(memobj_paged_write_ref(r, 9, &[1; 8]), Ok((8, 0)), "the page was already dirty");
        assert_eq!(memobj_paged_write_ref(r, page - 4, &[1; 8]), Ok((8, 1)), "page 0 dirty, page 1 clean");
        assert_eq!(memobj_paged_writeback_ref(r), Ok(2));
        assert_eq!(memobj_paged_write_ref(r, 1, &[1; 8]), Ok((8, 1)), "clean again after the write-back");
        assert_eq!(memobj_paged_close_ref(r), Ok(()));
    }
    fn create_volatile(tid: u32, pages: usize) -> (Cap<Shm>, u32) {
        let spec = MemSpec::anon(MemPerms::ReadWrite).with_attrs(ATTR_VOLATILE);
        let cap = memobj_create_cap(tid, pages, &spec).expect("create volatile");
        (cap, cap_store::get(tid, cap, CapPerms::READ).expect("resolves"))
    }

    static LOCKED_ASKED: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

    fn nobody_is_locked(_key: u32) -> bool {
        LOCKED_ASKED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        false
    }

    /// The Domain of task `A` is on a `mem = "locked"` row.
    fn a_is_locked(key: u32) -> bool {
        key == azos_sched::task_domain(A as usize)
    }

    /// `(subject, [what, bytes, reason])` of the `Rule::Purge` records written
    /// after record `base`.
    fn purge_records_since(base: u64) -> Vec<(u32, [u64; 3])> {
        let mut v = Vec::new();
        azos_decision::for_each(|r| {
            if r.seq > base && r.rule == azos_decision::Rule::Purge as u8 {
                v.push((r.subject, r.n));
            }
        });
        v
    }

    /// **Canary (by hand).** Dropping the `owner_key` test in
    /// `memobj_set_volatile_ref`: the sharer's refusal goes red.
    #[test]
    fn a_volatile_object_is_toggled_by_its_owner_only() {
        let _g = setup();
        let (cap, r) = create_volatile(A, 1);
        assert_eq!(memobj_describe_ref(r).unwrap().purge, PurgeState::Held, "a new object is in use");
        let (plain, rp) = create(A);
        assert_eq!(memobj_set_volatile_ref(A, rp, true), Err(MemObjError::BadArg), "created without the attribute");

        let theirs = mint(B, r);
        acquire(B, theirs).expect("B shares it");
        assert_eq!(memobj_set_volatile_ref(B, r, true), Err(MemObjError::Cap(CapError::MissingPerms)), "a sharer made it droppable");
        assert_eq!(memobj_describe_ref(r).unwrap().purge, PurgeState::Held);

        assert_eq!(memobj_set_volatile_ref(A, r, true), Ok(false));
        assert_eq!(memobj_describe_ref(r).unwrap().purge, PurgeState::Volatile);
        assert_eq!(memobj_set_volatile_ref(A, r, false), Ok(false));
        assert_eq!(memobj_describe_ref(r).unwrap().purge, PurgeState::Held);
        let _ = (cap, plain);
    }

    /// **Canary (by hand).** `purge_locked` not clearing
    /// `charge_key`: "the charge went back twice" red. Not unmapping: the
    /// unmap assertions red.
    #[test]
    fn reclaim_drops_a_volatile_object_and_the_next_map_says_purged() {
        let _g = setup();
        let _h = Hooks::install();
        let page = azos_arch::PAGE_SIZE;
        azos_sched::shim_set_limit(A, 0);
        // Another object of the Domain, so a charge given back twice shows
        // (the shim's ledger stops at zero).
        let (keep, _) = create(A);
        let (cap, r) = create_volatile(A, 4);
        let theirs = mint(B, r);
        acquire(B, theirs).expect("B shares it");
        assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 4, MapAccess::RW), Ok(true));
        assert_eq!(memobj_note_mapping_ref(B, r, sp(ROOT_B), VA + 0x10_0000, 4, MapAccess::RO), Ok(true));
        assert_eq!(azos_sched::shim_charged(A), 5);
        let in_use = azos_mm::shim_pages_in_use();

        assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 0, "an object in use was purged");
        assert_eq!(memobj_set_volatile_ref(A, r, true), Ok(false));
        assert_eq!(memobj_purge_volatile(0, nobody_is_locked), 0, "asked for nothing");

        let base = azos_decision::total();
        let epoch = memobj_stale_epoch();
        assert_eq!(memobj_purge_volatile(2, nobody_is_locked), 4, "an object goes whole");
        assert_eq!(azos_mm::shim_pages_in_use(), in_use - 4, "the frames went back");
        assert_eq!(azos_sched::shim_charged(A), 1, "and the charge");
        assert_eq!(unmaps(), vec![(ROOT_A, VA, 4), (ROOT_B, VA + 0x10_0000, 4)], "every holder lost its mapping");
        assert_eq!(memobj_has_mapping_ref(A, r), Ok(false));
        assert_eq!(memobj_has_mapping_ref(B, r), Ok(false));
        assert!(memobj_stale_epoch() > epoch, "the holders' records are stale for their spaces to find");
        assert_eq!(memobj_page_phys_ref(r, 0), Ok(None));
        if azos_decision::ON {
            assert_eq!(
                purge_records_since(base),
                vec![(azos_sched::task_domain(A as usize), [2, (4 * page) as u64, 0])],
                "one record: anonymous pages, the bytes, purged"
            );
        }

        assert_eq!(memobj_describe_ref(r).unwrap().purge, PurgeState::Purged);
        assert_eq!(cap_store::with_table(A, |t| memobj_resolve_map(t, cap, MAP_OP)).unwrap().map(|g| g.r), Err(MemObjError::Purged));
        assert_eq!(memobj_clone(A, r, A, MemPerms::ReadWrite), Err(MemObjError::Purged));
        assert_eq!(memobj_set_volatile_ref(A, r, false), Ok(true), "the owner is told");
        assert_eq!(memobj_set_volatile_ref(A, r, true), Ok(true));
        assert_eq!(memobj_describe_ref(r).unwrap().purge, PurgeState::Purged, "it does not come back");
        assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 0, "nothing left to take");
        assert_eq!(memobj_with_span_ref(r, 1, |_| ()), Ok(None), "the kernel has no frame to touch");
        let mut out = [0usize; 4];
        assert_eq!(memobj_frames_pin(r, &mut out), Err(MemObjError::Purged));

        release(B, theirs).expect("B lets go");
        release(A, cap).expect("A lets go");
        assert_eq!(azos_mm::shim_pages_in_use(), in_use - 4);
        assert_eq!(azos_sched::shim_charged(A), 1, "the charge went back twice");
        assert_eq!(memobj_info(LAYOUT.idx(r)), None, "the object is gone");
        release(A, keep).expect("A lets go of the other one");
        assert_eq!(azos_sched::shim_charged(A), 0);
    }

    /// **Canaries** (`--features`, by hand; each must fail this
    /// test): `memobj-purge-held-canary` (the in-use object is taken),
    /// `memobj-purge-kernel-held-canary` (the pinned one), and
    /// `memobj-purge-locked-canary` (the locked Domain's).
    #[test]
    fn reclaim_never_takes_an_object_in_use_pinned_shared_or_locked() {
        let _g = setup();
        let _h = Hooks::install();

        let (cap, r) = create_volatile(A, 1);
        LOCKED_ASKED.store(0, core::sync::atomic::Ordering::Relaxed);
        assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 0, "an object in use was purged");
        assert_eq!(LOCKED_ASKED.load(core::sync::atomic::Ordering::Relaxed), 0, "the locked scan ran for an object in use");

        assert_eq!(memobj_set_volatile_ref(A, r, true), Ok(false));
        let mut out = [0usize; 2];
        assert_eq!(memobj_frames_pin(r, &mut out), Ok(1));
        assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 0, "an object the kernel pinned was purged");
        memobj_frames_unpin(r);

        let copy = memobj_clone_cap(A, cap, MemPerms::ReadWrite, 0).expect("clone");
        assert_ne!(memobj_describe_ref(r).unwrap().cow_shared, 0, "precondition: the frames are shared");
        assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 0, "an object a clone shares was purged");
        release(A, copy).expect("the clone goes");
        assert_ne!(memobj_describe_ref(r).unwrap().cow_shared, 0, "the mark outlives the clone");

        assert_eq!(memobj_pin_ref(A, r), Ok(true));
        assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 0, "an object with a pinned holder was purged");
        {
            let mut regions = MEMOBJS.lock();
            let i = live_index(&regions, r).unwrap();
            for h in regions[i].holders.iter_mut() {
                h.pinned = false;
            }
        }

        assert_eq!(memobj_purge_volatile(8, a_is_locked), 0, "a mem=locked Domain's object was purged");
        assert_eq!(azos_sched::shim_charged(A), 1);

        assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 1);
        assert_eq!(azos_sched::shim_charged(A), 0);
    }

    /// **Canary (by hand).** `memobj_pin_for_map` answering `Ok(false)`
    /// for a volatile object: the purge assertion red.
    #[test]
    fn a_mapping_in_flight_keeps_a_volatile_object_from_being_purged() {
        let _g = setup();
        let (_plain, rp) = create(A);
        assert_eq!(memobj_pin_for_map(rp), Ok(false), "nothing to give back for an object that is not volatile");

        let (_cap, r) = create_volatile(A, 2);
        assert_eq!(memobj_set_volatile_ref(A, r, true), Ok(false));
        assert_eq!(memobj_pin_for_map(r), Ok(true));
        assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 0, "purged under a mapping being built");
        memobj_frames_unpin(r);
        assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 2);
        assert_eq!(memobj_pin_for_map(r), Err(MemObjError::Purged));
        assert_eq!(memobj_pin_for_map(0), Err(STALE), "a name that is no object");
    }

    /// **Canary (by hand).** Removing `record_purge` from
    /// `memobj_paged_drop_clean`: red.
    #[test]
    fn dropping_clean_cache_pages_writes_a_purge_record() {
        let _g = setup();
        let page = azos_arch::PAGE_SIZE;
        let (_f, r, _) = window();
        let mut b = [0u8; 1];
        for i in 0..2 {
            memobj_paged_read_ref(r, i * page, &mut b).unwrap();
        }
        let base = azos_decision::total();
        assert_eq!(memobj_paged_drop_clean(8), 2);
        assert_eq!(memobj_paged_drop_clean(8), 0);
        if azos_decision::ON {
            assert_eq!(purge_records_since(base), vec![(0, [1, (2 * page) as u64, 0])]);
        }
        assert_eq!(memobj_paged_close_ref(r), Ok(()));
    }

    /// B joins A's Domain, with its own space, until dropped.
    struct TwoSpaces;
    impl TwoSpaces {
        fn new() -> Self {
            azos_sched::shim_join_domain(B, A);
            azos_sched::shim_set_space(A, ROOT_A);
            azos_sched::shim_set_space(B, ROOT_B);
            TwoSpaces
        }
    }
    impl Drop for TwoSpaces {
        fn drop(&mut self) {
            for t in [A, B] {
                azos_sched::shim_set_space(t, 0);
                azos_sched::shim_set_shared(t, None);
            }
            azos_sched::shim_join_domain(B, 0);
        }
    }

    /// **Canary.** `memobj-mapping-by-domain-canary`: the record is the
    /// Domain's wherever it is, and B's unmap takes A's.
    #[test]
    fn one_process_of_a_domain_never_takes_another_spaces_record() {
        let _g = setup();
        let _h = Hooks::install();
        let _d = TwoSpaces::new();
        let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
        assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 1, MapAccess::RW), Ok(true));
        assert_eq!(memobj_has_mapping_ref(B, r), Ok(false), "B maps nothing of its own");
        assert_eq!(memobj_resolve_mapped(B, VA), None, "A's address names nothing in B's space");
        assert_eq!(memobj_take_mapping_ref(B, r), Ok(None), "B's unmap takes nothing");
        assert_eq!(memobj_has_mapping_ref(A, r), Ok(true), "A's record is still there");
        assert_eq!(memobj_resolve_mapped(A, VA).map(|(_, off)| off), Some(0));
        assert_eq!(memobj_take_mapping_ref(A, r), Ok(Some((VA, 1))));
        azos_sched::shim_set_shared(A, Some(false));
        memobj_release_all(A);
        assert_eq!(refs(LAYOUT.idx(r)), None);
    }

    /// **Canary.** `memobj-space-kept-at-exit-canary`: A's record stays naming
    /// its freed root, and B's map is refused.
    #[test]
    fn a_members_exit_takes_its_spaces_records_and_the_successor_maps() {
        let _g = setup();
        let _h = Hooks::install();
        let _d = TwoSpaces::new();
        let cap = memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
        let r = cap_store::get(A, cap, CapPerms::READ).unwrap();
        assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 1, MapAccess::RW), Ok(true));
        azos_sched::shim_set_shared(A, Some(true));
        memobj_release_all(A);
        assert_eq!(refs(LAYOUT.idx(r)), Some(1), "the Domain's reference outlives A");
        assert!(!memobj_books_ref(r, ROOT_A, VA), "the record of A's space went with it");
        assert_eq!(memobj_note_mapping_ref(B, r, sp(ROOT_B), VA, 1, MapAccess::RW), Ok(true), "the successor maps it");
        assert!(transfer(A, C, cap, false, None).is_ok(), "the capability leaves the Domain");
        azos_sched::shim_set_shared(B, Some(false));
        memobj_release_all(B);
        memobj_release_all(C);
        let unmaps = UNMAPS.lock().unwrap().clone();
        assert!(unmaps.iter().all(|&(root, _, _)| root != ROOT_A), "nothing went through A's freed root: {unmaps:?}");
        assert!(unmaps.contains(&(ROOT_B, VA, 1)), "B's mapping was taken through B's root");
        assert_eq!(refs(LAYOUT.idx(r)), None);
    }

    /// **Canary.** `memobj-last-release-no-unmap-canary`: the record is
    /// forgotten and A's leaves outlive the frames.
    #[test]
    fn the_last_member_unmaps_a_live_members_mapping_before_the_frames_go() {
        let _g = setup();
        let _h = Hooks::install();
        let _d = TwoSpaces::new();
        let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
        assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 1, MapAccess::RW), Ok(true));
        azos_sched::shim_set_shared(A, Some(true));
        azos_sched::shim_set_shared(B, Some(false));
        memobj_release_all(B);
        assert_eq!(UNMAPS.lock().unwrap().as_slice(), &[(ROOT_A, VA, 1)], "unmapped through A's live root");
        assert_eq!(refs(LAYOUT.idx(r)), None, "then the reference went");
        memobj_release_all(A);
        assert_eq!(UNMAPS.lock().unwrap().len(), 1);
    }

    /// **Canary.** `memobj-mapping-by-domain-canary`: B's exec forgets A's
    /// record too, and A's leaves are named by nothing.
    #[test]
    fn an_exec_forgets_the_records_of_the_space_it_leaves_and_no_other() {
        let _g = setup();
        let _h = Hooks::install();
        let _d = TwoSpaces::new();
        let r = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
        assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 1, MapAccess::RW), Ok(true));
        memobj_exec(B, ROOT_B);
        assert!(memobj_books_ref(r, ROOT_A, VA), "B's exec leaves A's record alone");
        memobj_exec(A, ROOT_A);
        assert!(!memobj_books_ref(r, ROOT_A, VA), "A's exec forgets it");
        assert!(UNMAPS.lock().unwrap().is_empty(), "an exec unmaps nothing");
        azos_sched::shim_set_shared(A, Some(false));
        memobj_release_all(A);
        assert_eq!(refs(LAYOUT.idx(r)), None);
    }

    /// **Canary.** `memobj-pin-not-asked-canary`: no Domain is asked, and the
    /// real-time Domain's object is taken.
    #[test]
    fn a_pin_is_the_domains_and_outlives_the_thread_that_took_the_reference() {
        let _g = setup();
        let key = holder_key(A).unwrap();
        let r = memobj_create_spec(A, 1, &MemSpec { attrs: ATTR_SWAPPABLE, ..MemSpec::anon(MemPerms::ReadWrite) }).expect("create");
        let t = Thread::of(B, A);
        memobj_acquire_ref(B, r).expect("the thread takes a reference");
        drop(t);
        azos_sched::shim_pin_domain(key, A);
        let candidate = || {
            let mut regions = MEMOBJS.lock();
            let i = live_index(&regions, r).unwrap();
            let key = regions[i].charge_key;
            swap_candidate(&mut regions[i], key)
        };
        assert!(!candidate(), "the Domain pins it after the acquiring thread is gone");
        azos_sched::shim_pin_domain(key, 0);
        assert!(candidate(), "nothing of the Domain pins: the storm's");
        memobj_release_all(A);
        assert_eq!(refs(LAYOUT.idx(r)), None);
    }

    /// **Canary.** `memobj-rekey-skipped-canary`: the rows keep the ended
    /// Domain's key, B no longer finds its mapping and the last member's exit
    /// leaves the object behind.
    #[test]
    #[cfg(feature = "driver-swap")]
    fn a_swap_successors_objects_become_the_joined_domains() {
        let _g = setup();
        let _h = Hooks::install();
        azos_sched::shim_set_space(B, ROOT_B);
        let (from, to) = (holder_key(B).unwrap(), holder_key(A).unwrap());
        let r = memobj_create_ref(B, 1, MemPerms::ReadWrite).expect("create");
        assert_eq!(memobj_note_mapping_ref(B, r, sp(ROOT_B), VA, 1, MapAccess::RW), Ok(true));
        let shared = memobj_create_ref(A, 1, MemPerms::ReadWrite).expect("create");
        assert!(!memobj_domains_share(from, to), "nothing both hold yet");
        memobj_acquire_ref(B, shared).expect("acquire");
        assert!(memobj_domains_share(from, to), "an object both hold");
        while memobj_release_ref(B, shared).is_ok() {}
        memobj_rekey(from, to);
        let _d = TwoSpaces::new();
        assert_eq!(memobj_owner(LAYOUT.idx(r)), Some(to), "the joined Domain owns it");
        assert_eq!(memobj_has_mapping_ref(B, r), Ok(true), "B's record, in B's space, is the Domain's");
        azos_sched::shim_set_shared(A, Some(true));
        memobj_release_all(A);
        azos_sched::shim_set_shared(B, Some(false));
        memobj_release_all(B);
        assert_eq!((refs(LAYOUT.idx(r)), refs(LAYOUT.idx(shared))), (None, None), "the last member released both");
    }

    /// **Canaries (by hand).** Without the kernel reference `clone_begin` takes
    /// for a copy, "purged under the copy" and "taken under the copy" go red.
    #[test]
    fn clone_copy_pins_its_source() {
        let _g = setup();
        let _h = Hooks::install();
        let holder = holder_key(A).unwrap();
        let mut pages = [0usize; 2];

        let (_cap, vol) = create_volatile(A, 2);
        assert_eq!(memobj_set_volatile_ref(A, vol, true), Ok(false));
        assert_eq!(memobj_note_mapping_ref(A, vol, sp(ROOT_A), VA, 2, MapAccess::RW), Ok(true));
        assert_eq!(clone_begin(vol, holder, &mut pages), Ok(false), "a writable mapping: the clone copies");
        assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 0, "purged under the copy");
        clone_end(vol, holder, true, false);
        assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 2, "the copy ended: reclaim may take it");

        let swappable = MemSpec { attrs: ATTR_SWAPPABLE, ..MemSpec::anon(MemPerms::ReadWrite) };
        let sw = memobj_create_spec(A, 2, &swappable).expect("create");
        let key = memobj_describe_ref(sw).unwrap().charge_key;
        assert_eq!(memobj_note_mapping_ref(A, sw, sp(ROOT_A), VA + 0x10_0000, 2, MapAccess::RW), Ok(true));
        assert_eq!(clone_begin(sw, holder, &mut pages), Ok(false));
        assert_eq!(memobj_swap_take(sw, 0, key), Take::Not, "taken under the copy");
        clone_end(sw, holder, true, false);
        let Take::Frame(f) = memobj_swap_take(sw, 0, key) else { panic!("the copy ended: the storm may take it") };
        assert!(memobj_swap_put_back(sw, 0, f));
    }

    /// **Canaries (by hand).** Dropping `is_pipe` from `clone_begin`: the frames
    /// of the pipe are shared. Dropping the `cow_shared` test in `pipe_header`: the
    /// count of the shared page changes.
    #[test]
    fn clone_copies_a_pipe_region() {
        const READERS: usize = 16;
        let _g = setup();
        azos_sched::shim_set_current(A, 0x1000);
        let cap = memobj_create_cap(A, 1, &MemSpec::anon(MemPerms::ReadWrite)).unwrap();
        let r = cap_store::get(A, cap, CapPerms::READ).unwrap();
        let p = memobj_page_phys_ref(r, 0).unwrap().unwrap();
        let header = crate::addr::phys_to_virt(p);
        // SAFETY: the first page of a live region of this test, page aligned.
        unsafe { azos_bytepipe::BytePipe::init(header, azos_arch::PAGE_SIZE as u32) }.expect("a pipe header");

        let copy = memobj_clone_cap(A, cap, MemPerms::ReadWrite, 0).expect("clone");
        let c = cap_store::get(A, copy, CapPerms::READ).unwrap();
        assert_ne!(memobj_page_phys_ref(c, 0).unwrap().unwrap(), p, "a pipe's page is copied, not shared");
        assert_eq!((memobj_describe_ref(r).unwrap().cow_shared, memobj_describe_ref(c).unwrap().cow_shared), (0, 0));

        let set_shared = |bits| {
            let mut regions = MEMOBJS.lock();
            let i = live_index(&regions, r).unwrap();
            regions[i].cow_shared = bits;
        };
        // SAFETY: a word of the header page, read.
        let readers = || unsafe { *((header + READERS) as *const u32) };
        assert_eq!(readers(), 1);
        set_shared(1);
        assert_eq!(memobj_pipe_drop(A, r, PIPE_END_READ), Ok(()));
        assert_eq!(readers(), 1, "a header on a page a clone shares was written");
        set_shared(0);
    }

    /// **Canaries (by hand).** Dropping the `cow_shared` test in
    /// `memobj_frames_pin`: the `Busy` row goes red. Dropping the kind test: the
    /// page cache's row. Back to `unwrap_or(0)`: the hole row.
    #[test]
    fn frames_pin_refuses_unowned_frames() {
        let _g = setup();
        let mut out = [0usize; 4];
        let r = memobj_create_ref(A, 2, MemPerms::ReadWrite).expect("create");
        let clone = memobj_clone(A, r, A, MemPerms::ReadOnly).expect("clone");
        assert_ne!(memobj_describe_ref(r).unwrap().cow_shared, 0, "precondition: shared");
        assert_eq!(memobj_frames_pin(r, &mut out), Err(MemObjError::Busy), "addresses the kernel may write");
        assert_eq!(memobj_release_ref(A, clone), Ok(()));
        assert_eq!(memobj_frames_pin(r, &mut out), Ok(2), "the sharer went");
        memobj_frames_unpin(r);

        let (_, paged, _) = window();
        assert_eq!(memobj_frames_pin(paged, &mut out), Err(MemObjError::BadArg), "a page cache with no page in");
        for idx in 0..3 {
            memobj_paged_frame_ref(paged, idx, false).unwrap();
        }
        assert_eq!(memobj_frames_pin(paged, &mut out), Err(MemObjError::BadArg), "a page cache's frames are the cache's");

        let hole = |r, idx: usize, frame: Option<usize>| {
            let mut regions = MEMOBJS.lock();
            let i = live_index(&regions, r).unwrap();
            let old = regions[i].frame(idx);
            match frame {
                Some(f) => regions[i].set_frame(idx, f),
                None => regions[i].clear_frame(idx),
            }
            old
        };
        let kept = hole(r, 1, None);
        assert_eq!(memobj_frames_pin(r, &mut out), Err(MemObjError::BadArg), "physical page 0 is no buffer");
        assert_eq!(memobj_info(LAYOUT.idx(r)).map(|i| i.1), Some(1), "a refusal took no reference");
        hole(r, 1, kept);
    }

    /// **Canary (by hand).** Dropping the `reclaim_sole_frames` calls in
    /// `swap_eligible` and `purgeable`: the sections after the clone's release go red.
    #[test]
    fn freed_clone_unpins_source() {
        let _g = setup();
        let _h = Hooks::install();
        let swappable = MemSpec { attrs: ATTR_SWAPPABLE, ..MemSpec::anon(MemPerms::ReadWrite) };
        let cap = memobj_create_cap(A, 1, &swappable).expect("create");
        let r = cap_store::get(A, cap, CapPerms::READ).unwrap();
        let key = memobj_describe_ref(r).unwrap().charge_key;
        let copy = memobj_clone_cap(A, cap, MemPerms::ReadWrite, 0).expect("clone");
        assert_eq!(memobj_swap_take(r, 0, key), Take::Not, "a clone shares the frame");
        release(A, copy).expect("the clone goes");
        assert_ne!(memobj_describe_ref(r).unwrap().cow_shared, 0, "the mark outlives the clone");
        let Take::Frame(f) = memobj_swap_take(r, 0, key) else { panic!("the frame is the source's alone again") };
        assert_eq!(memobj_describe_ref(r).unwrap().cow_shared, 0);
        assert!(memobj_swap_put_back(r, 0, f));

        let (vcap, v) = create_volatile(A, 1);
        assert_eq!(memobj_set_volatile_ref(A, v, true), Ok(false));
        let vcopy = memobj_clone_cap(A, vcap, MemPerms::ReadWrite, 0).expect("clone");
        assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 0, "a clone shares the frame");
        release(A, vcopy).expect("the clone goes");
        assert_eq!(memobj_purge_volatile(8, nobody_is_locked), 1);
    }

    /// **Canaries (by hand).** The view freeing its frames: the first count goes
    /// red. Dropping the view's reference on its parent: the last one.
    #[test]
    fn kernel_view_owns_no_frames() {
        let _g = setup();
        let (kr, _) = memobj_create_kernel(2, &MemSpec::contig(MemPerms::ReadWrite, false)).expect("kernel object");
        let in_use = azos_mm::shim_pages_in_use();
        let v = memobj_create_kernel_view(kr, 0, 1, MemPerms::ReadOnly).expect("a view");
        memobj_frames_unpin(v);
        assert_eq!(azos_mm::shim_pages_in_use(), in_use, "the view's last reference freed the parent's frame");
        assert_eq!(memobj_info(LAYOUT.idx(v)), None);
        assert_eq!(memobj_info(LAYOUT.idx(kr)).map(|i| i.1), Some(1), "the view's hold on the parent is gone with it");

        let v = memobj_create_kernel_view(kr, 1, 1, MemPerms::ReadOnly).expect("a view");
        memobj_frames_unpin(kr);
        assert_eq!(azos_mm::shim_pages_in_use(), in_use, "the parent was freed under a live view");
        assert!(memobj_page_phys_ref(v, 0).unwrap().is_some());
        memobj_frames_unpin(v);
        assert_eq!(azos_mm::shim_pages_in_use(), in_use - 2, "the last of the two frees both frames");
    }

    /// **Canary.** `memobj-rekey-skipped-canary`, and by hand: leaving `meta_key`
    /// out of the rekey: the joined Domain keeps a record's bytes after the object ends.
    #[test]
    #[cfg(feature = "driver-swap")]
    fn rekey_gives_back_meta_charge() {
        use crate::cap_store::{kmem_fake, KMEM_MEMOBJ_META};
        let _g = setup();
        let _h = Hooks::install();
        kmem_fake::install();
        let (from, to) = (holder_key(B).unwrap(), holder_key(A).unwrap());
        kmem_fake::forget(from);
        kmem_fake::forget(to);
        azos_sched::shim_set_current(B, 0x1000);
        let r = memobj_create_ref(B, 1, MemPerms::ReadWrite).expect("create");
        assert_eq!(kmem_fake::used(from, KMEM_MEMOBJ_META), MEMOBJ_KMEM_BYTES);
        memobj_rekey(from, to);
        assert_eq!(kmem_fake::used(to, KMEM_MEMOBJ_META), MEMOBJ_KMEM_BYTES, "the record is the joined Domain's");
        azos_sched::shim_set_shared(A, Some(false));
        memobj_release_all(A);
        assert_eq!(memobj_info(LAYOUT.idx(r)), None);
        assert_eq!(kmem_fake::used(to, KMEM_MEMOBJ_META), 0, "given back to the Domain that was charged");
        kmem_fake::forget(from);
        kmem_fake::forget(to);
    }

    /// **Canary (by hand).** Dropping the revoke in `memobj_paged_set_size_ref`:
    /// no unmap before the first write-back.
    #[test]
    fn resize_revokes_dropped_maps() {
        use std::sync::Mutex as M;
        static AT_WRITE: M<Vec<usize>> = M::new(Vec::new());
        fn inside(_r: u32) {
            AT_WRITE.lock().unwrap().push(UNMAPS.lock().unwrap().len());
        }
        let _g = setup();
        let _h = Hooks::install();
        let page = azos_arch::PAGE_SIZE;
        let (f, r, _) = window();
        memobj_acquire_ref(A, r).expect("acquire");
        assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 3, MapAccess::RW), Ok(true));
        for idx in 0..3 {
            memobj_paged_frame_ref(r, idx, false).unwrap();
        }
        grow_file(f, 200);
        for (new_size, gone) in [(7 * page as u64 + 300, 1), (6 * page as u64 + 50, 3)] {
            UNMAPS.lock().unwrap().clear();
            AT_WRITE.lock().unwrap().clear();
            for idx in 0..3 {
                memobj_paged_frame_ref(r, idx, false).unwrap();
            }
            *f.in_write.lock().unwrap() = Some(inside);
            assert_eq!(memobj_paged_set_size_ref(r, new_size), Ok(()));
            *f.in_write.lock().unwrap() = None;
            let seen = AT_WRITE.lock().unwrap().clone();
            assert_eq!(seen.first(), Some(&gone), "the pages that go were not revoked before the first write-back");
        }
        memobj_release_all(A);
        UNMAPS.lock().unwrap().clear();
        assert_eq!(memobj_paged_close_ref(r), Ok(()));
    }

    /// **Canary (by hand).** Back to `o.frame(k)` and offset 0 in `inherit_commit`: `Closed`.
    #[test]
    fn an_inherited_window_keeps_offset() {
        let _g = setup();
        const VA: usize = 0x4000_0000;
        const CHILD_ROOT: usize = 0xB000;
        let r = memobj_create_ref(A, 3, MemPerms::ReadWrite).expect("create");
        assert_eq!(memobj_note_mapping_at_ref(A, r, sp(0x1000), VA, 1, 2, MapAccess::RW), Ok(true));
        assert!(memobj_acquire_ref(B, r).is_ok());
        let mut leaves = ModelLeaves::of(r, 3);
        leaves.frames.remove(0);
        leaves.leaves.truncate(2);
        assert_eq!(memobj_inherit_ref(A, B, r, sp(CHILD_ROOT), VA, 2, &mut leaves), Ok(MapAccess::RW));
        let off = |tid| {
            let regions = MEMOBJS.lock();
            let i = live_index(&regions, r).unwrap();
            regions[i].holders.iter().find(|h| h.refs > 0 && h.key == holder_key(tid).unwrap()).map(|h| h.map_off)
        };
        assert_eq!((off(A), off(B)), (Some(1), Some(1)), "the child maps what the parent maps");
    }

    #[test]
    fn a_misaligned_record_is_refused() {
        let _g = setup();
        let r = memobj_create_ref(A, 2, MemPerms::ReadWrite).expect("create");
        let page = azos_arch::PAGE_SIZE;
        assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA + 8, 2, MapAccess::RW), Ok(false), "an unaligned address");
        assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 3, MapAccess::RW), Ok(false), "past the object");
        assert_eq!(memobj_note_mapping_at_ref(A, r, sp(ROOT_A), VA, 2, 1, MapAccess::RW), Ok(false), "a window past the end");
        assert_eq!(memobj_note_mapping_at_ref(A, r, sp(ROOT_A), VA, usize::MAX, 2, MapAccess::RW), Ok(false), "an offset that wraps");
        assert_eq!(memobj_note_mapping_at_ref(A, r, sp(ROOT_A), VA + page, 1, 1, MapAccess::RW), Ok(true));
    }

    #[test]
    fn far_page_index_is_refused() {
        let _g = setup();
        let swappable = MemSpec { attrs: ATTR_SWAPPABLE, ..MemSpec::anon(MemPerms::ReadWrite) };
        let r = memobj_create_spec(A, 1, &swappable).expect("create");
        let key = memobj_describe_ref(r).unwrap().charge_key;
        assert_eq!(memobj_swap_take(r, 64, key), Take::Not);
        assert!(!memobj_swap_publish(r, 70));
        assert!(!memobj_swap_put_back(r, 64, 0x1000));
        assert!(!memobj_restore_install(r, 100, 0x1000));
        assert_eq!(all_pages(64), u64::MAX);
        assert_eq!((all_pages(0), all_pages(1), all_pages(5)), (0, 1, 31));
    }

    include!("memobj_file_tests.rs");
}
