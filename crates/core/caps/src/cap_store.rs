// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Indexed by domain slot, not TID. A TID-indexed table would exhaust at `MAX_TASKS`, and exec changes the TID without moving the table. A recycled slot is wiped when [`OWNER`] does not match.
//! Delete frees one slot and re-hangs its copies. Only [`revoke`] frees the subtree. A full re-parent table revokes the copies instead.
//! Weak resolves as `READ|MAP` and never gains `DUP` or `TRANSFER`. Caveats only grow. A derive holds both table locks, so a sweep cannot free its source underneath it.

use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

use azos_sched::task::MAX_TASKS;
use azos_sync::spinlock::SpinLock;

use azos_abi::cap::caveat::QUOTA;
use azos_decision::{numbers, warrant_ref, Rule, Verdict};

use crate::cap::{
    derive_warrant, narrow_warrant, Cap, CapError, CapExt, CapHandle, CapPerms, CapTable, CapTarget, DeriveSpec, DirRights,
    Caveats, Fate, Stamp, Warrant, WARRANT_DEPTH_MAX,
};
use crate::cap::chunk::Place;

/// A domain slot's table and the lock its writers take.
///
/// The lock sits beside the table: slots are atomic words, so a lock-free
/// reader ([`read_table`], RCU_QSBR) and a writer never alias a `&mut`.
pub struct TableCell {
    lock: SpinLock<()>,
    table: CapTable,
    /// The re-parent rows of slots deleted here ([`crate::cap::rows`]), of
    /// this owner or an earlier one.
    rows: OwnRows,
}

type OwnRows = crate::cap::rows::Rows<{ crate::cap::rows::OWN_ROWS }>;

/// A locked table: writes through it are serialised with every other
/// writer of that table.
struct Locked {
    _g: azos_sync::SpinLockGuard<'static, ()>,
    t: &'static CapTable,
}

impl core::ops::Deref for Locked {
    type Target = CapTable;
    #[inline(always)]
    fn deref(&self) -> &CapTable {
        self.t
    }
}

impl TableCell {
    #[inline(always)]
    fn lock(&'static self) -> Locked {
        Locked { _g: self.lock.lock(), t: &self.table }
    }
}

/// Tables made when a slot is first claimed. Never freed or moved, so a
/// stale reference can only meet another table; the chunks a table grows by
/// are ([`crate::cap::chunk`]). All-zero is empty.
struct CapTables {
    p: [AtomicPtr<TableCell>; MAX_TASKS],
}

static CAP_TABLES: CapTables = CapTables { p: [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_TASKS] };

/// The cells' cache: its pages are never returned to the page allocator.
/// Canary `cap-table-cross-type-canary`: cells come from a cache of another
/// type.
#[cfg(target_os = "none")]
pub static CELL_CACHE: azos_mm::cache::Cache<TableCell> = azos_mm::cache::Cache::retained();

#[cfg(all(target_os = "none", feature = "cap-table-cross-type-canary"))]
static UNTYPED_CELLS: azos_mm::cache::Cache<[u64; core::mem::size_of::<TableCell>().div_ceil(8)]> =
    azos_mm::cache::Cache::retained();

#[cfg(all(target_os = "none", not(feature = "cap-table-cross-type-canary")))]
use CELL_CACHE as CELLS;
#[cfg(all(target_os = "none", feature = "cap-table-cross-type-canary"))]
use UNTYPED_CELLS as CELLS;

#[cfg(target_os = "none")]
fn cell_source() -> *mut TableCell { CELLS.alloc_zeroed().cast() }

/// A cell that loses the race to install stays allocated.
#[cfg(not(target_os = "none"))]
fn cell_source() -> *mut TableCell {
    extern crate std;
    std::boxed::Box::into_raw(std::boxed::Box::<TableCell>::new_zeroed()).cast()
}

#[cfg(target_os = "none")]
fn cell_return(c: *mut TableCell) {
    // SAFETY: `c` came from `cell_source` and was never published.
    unsafe { CELLS.free(c.cast()) };
}

#[cfg(not(target_os = "none"))]
fn cell_return(_: *mut TableCell) {}

impl CapTables {
    #[inline]
    fn get(&self, i: usize) -> Option<&TableCell> {
        let p = self.p.get(i)?.load(Ordering::Acquire);
        // SAFETY: a published cell is never freed.
        if p.is_null() { None } else { Some(unsafe { &*p }) }
    }

    /// Slot `i` has a table, made now if it had none. False when the memory
    /// is refused: the claim then fails like one for a task with no Domain.
    fn make(&self, i: usize) -> bool {
        if self.get(i).is_some() { return true; }
        let c = cell_source();
        if c.is_null() { return false; }
        // SAFETY: `c` is a whole, zeroed, unpublished cell; the locks get their lockdep class here.
        unsafe {
            core::ptr::addr_of_mut!((*c).lock).write(SpinLock::new(()));
            core::ptr::addr_of_mut!((*c).rows).write(OwnRows::EMPTY);
        }
        if self.p[i].compare_exchange(core::ptr::null_mut(), c, Ordering::AcqRel, Ordering::Acquire).is_err() {
            cell_return(c);
        }
        true
    }

    /// The tables made so far, with their slot.
    fn made(&'static self) -> impl Iterator<Item = (usize, &'static TableCell)> {
        (0..MAX_TASKS).filter_map(|i| self.get(i).map(|c| (i, c)))
    }
}

/// A slot reached through its owner has a table. Any other index is a bug.
impl core::ops::Index<usize> for CapTables {
    type Output = TableCell;
    #[inline(always)]
    fn index(&self, i: usize) -> &TableCell {
        match self.get(i) {
            Some(c) => c,
            None => panic!("capability table: slot has no table"),
        }
    }
}

/// Fill the cell cache to `MAX_TASKS` and seal it (`MM_PRELOAD_CACHES`). Boot.
#[cfg(target_os = "none")]
pub fn preload_cells() -> bool {
    if azos_mm::cache::PRELOAD { CELL_CACHE.preload(MAX_TASKS) } else { true }
}

/// The table `tid`'s domain owns, as an address (claims it). For the kernel tests.
#[cfg(target_os = "none")]
pub fn table_addr(tid: u32) -> Option<usize> {
    slot_for(tid).map(|i| &CAP_TABLES[i] as *const TableCell as usize)
}

/// Domain key owning each table. `0` names no domain, so it is the vacant marker.
const NO_OWNER: u32 = 0;
const FRESH_OWNER: AtomicU32 = AtomicU32::new(NO_OWNER);
static OWNER: [AtomicU32; MAX_TASKS] = [FRESH_OWNER; MAX_TASKS];

// Kernel memory charged to the Domain, against the row's `kmem_kib`. The
// ledger lives in `azos_sched`, so this file reaches it through hooks a
// harness may leave unset (then nothing is charged). A class byte equals
// `azos_mm::budget::KmemClass`.

/// [`kmem_charge`] class: the Domain's capability table.
pub const KMEM_CAP_TABLE: u8 = 0;
/// [`kmem_charge`] class: one endpoint's slot and call queue.
pub const KMEM_EP_QUEUE: u8 = 1;
/// [`kmem_charge`] class: one MemObj region's metadata.
pub const KMEM_MEMOBJ_META: u8 = 2;
/// [`kmem_charge`] class: one io_ring's table entry.
pub const KMEM_IO_RING: u8 = 4;
/// [`kmem_charge`] class: one event port.
pub const KMEM_PORT: u8 = 5;
/// [`kmem_charge`] class: a block call's bounce buffer.
pub const KMEM_BOUNCE: u8 = 6;
/// [`kmem_charge`] class: one ring-3 interrupt binding.
pub const KMEM_IRQ_BINDING: u8 = 8;

/// Charge `bytes` of `class` to Domain `key`, all or nothing. A key that
/// names no Domain is not billed.
pub type KmemChargeHook = fn(key: u32, class: u8, bytes: u64) -> bool;
/// Give `bytes` of `class` back to the Domain `key` names.
pub type KmemDischargeHook = fn(key: u32, class: u8, bytes: u64);

azos_common::ro_hook! {
    static KMEM_CHARGE_HOOK: KmemChargeHook;
}
azos_common::ro_hook! {
    static KMEM_DISCHARGE_HOOK: KmemDischargeHook;
}

azos_common::ro_hook! {
    static KMEM_CHARGE_ATOMIC_HOOK: KmemChargeHook;
}

/// Charge for a context that may hold a spinlock or run with interrupts off.
/// A refusal is recorded in the lock-free ring only. Boot, once.
pub fn set_kmem_atomic_hook(charge: KmemChargeHook) {
    KMEM_CHARGE_ATOMIC_HOOK.set(charge);
}

/// [`kmem_charge`] for such a context. Without the atomic hook registered it is
/// the plain charge.
#[inline]
pub fn kmem_charge_atomic(key: u32, class: u8, bytes: u64) -> bool {
    match KMEM_CHARGE_ATOMIC_HOOK.get() {
        Some(f) => counted(key, f(key, class, bytes)),
        None => kmem_charge(key, class, bytes),
    }
}

/// Charges refused since boot, by the table index of the Domain charged.
static KMEM_REFUSED: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(0) }; MAX_TASKS];

#[inline]
fn counted(key: u32, granted: bool) -> bool {
    if !granted {
        if let Some(n) = KMEM_REFUSED.get(azos_sched::domain::index(key)) {
            n.fetch_add(1, Ordering::Relaxed);
        }
    }
    granted
}

/// The count of refused charges ([`kmem_charge`], [`kmem_charge_atomic`]) of the Domain `key`. A caller that must tell a refusal for
/// want of memory from a decline reads it before and after; what another Domain is refused meanwhile does not show.
pub fn kmem_refusals(key: u32) -> u32 {
    KMEM_REFUSED.get(azos_sched::domain::index(key)).map_or(0, |n| n.load(Ordering::Relaxed))
}

/// Register the kernel-memory hooks. Boot, once.
pub fn set_kmem_hooks(charge: KmemChargeHook, discharge: KmemDischargeHook) {
    KMEM_DISCHARGE_HOOK.set(discharge);
    KMEM_CHARGE_HOOK.set(charge);
}

/// Charge `bytes` of `class` to Domain `key`. A refusal may flush a decision
/// record: call this before taking a spinlock, never under one. `true` with
/// no hook registered.
#[inline]
pub fn kmem_charge(key: u32, class: u8, bytes: u64) -> bool {
    match KMEM_CHARGE_HOOK.get() {
        Some(f) => counted(key, f(key, class, bytes)),
        None => true,
    }
}

/// Give `bytes` of `class` back. Atomic subtractions only: safe under any lock.
pub fn kmem_discharge(key: u32, class: u8, bytes: u64) {
    if let Some(f) = KMEM_DISCHARGE_HOOK.get() {
        f(key, class, bytes);
    }
}

/// Domain key of `tid`. `0` (nothing billed) when no live task.
#[inline]
pub fn domain_key_of(tid: u32) -> u32 {
    azos_sched::domain_of_tid(tid)
}

#[path = "net_scope.rs"]
pub mod net_scope;

#[path = "handle_mask.rs"]
mod handle_mask;
#[cfg(target_os = "none")]
pub use handle_mask::set_isa_code;
pub use handle_mask::{forget_handle_mask, found, inherit_handle_mask, mask_of, open_handle, seal_handle};
use handle_mask::forget_mask_of;

/// Host ledger: bytes per `(key, class)`, a limit per key. Nothing is
/// charged until [`install`](kmem_fake::install).
#[cfg(test)]
pub mod kmem_fake {
    use std::sync::Mutex;

    static LEDGER: Mutex<Vec<(u32, u8, u64)>> = Mutex::new(Vec::new());
    static LIMITS: Mutex<Vec<(u32, u64)>> = Mutex::new(Vec::new());

    fn lock<T>(m: &'static Mutex<T>) -> std::sync::MutexGuard<'static, T> {
        m.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn charge(key: u32, class: u8, bytes: u64) -> bool {
        let mut l = lock(&LEDGER);
        let used: u64 = l.iter().filter(|e| e.0 == key).map(|e| e.2).sum();
        let limit = lock(&LIMITS).iter().find(|e| e.0 == key).map_or(0, |e| e.1);
        if limit != 0 && used + bytes > limit {
            return false;
        }
        match l.iter_mut().find(|e| e.0 == key && e.1 == class) {
            Some(e) => e.2 += bytes,
            None => l.push((key, class, bytes)),
        }
        true
    }

    fn discharge(key: u32, class: u8, bytes: u64) {
        if let Some(e) = lock(&LEDGER).iter_mut().find(|e| e.0 == key && e.1 == class) {
            e.2 = e.2.saturating_sub(bytes);
        }
    }

    /// Register the fake hooks (idempotent).
    pub fn install() {
        super::set_kmem_hooks(charge, discharge);
    }

    /// Bytes of `class` charged to `key`.
    pub fn used(key: u32, class: u8) -> u64 {
        lock(&LEDGER).iter().find(|e| e.0 == key && e.1 == class).map_or(0, |e| e.2)
    }

    /// Bytes charged to `key`, all classes.
    pub fn total(key: u32) -> u64 {
        lock(&LEDGER).iter().filter(|e| e.0 == key).map(|e| e.2).sum()
    }

    /// Declare `key`'s limit in bytes (0 = none).
    pub fn set_limit(key: u32, bytes: u64) {
        let mut l = lock(&LIMITS);
        l.retain(|e| e.0 != key);
        l.push((key, bytes));
    }

    /// Forget `key`'s charges and limit (the domain the key named is gone).
    pub fn forget(key: u32) {
        lock(&LEDGER).retain(|e| e.0 != key);
        lock(&LIMITS).retain(|e| e.0 != key);
    }

    /// Bytes a capability table costs its Domain.
    pub const TABLE_BYTES: u64 = super::KMEM_TABLE_BYTES;
}

/// Bytes a Domain is charged for owning a capability table.
const KMEM_TABLE_BYTES: u64 = core::mem::size_of::<TableCell>() as u64;

/// What happened to a capability. `slot` is the domain's table index;
/// `resource` is the packed resource as stored.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CapEvent {
    /// The capability left `slot`'s table without moving anywhere: a
    /// [`revoke`] or a [`delete_moved`].
    Revoked { slot: usize, kind: crate::cap::CapType, perms: crate::cap::CapPerms, resource: u32 },
    /// The capability moved from `from`'s table into `to`'s ([`move_cap`]).
    /// `perms` are the ones it has in `to`'s table.
    Moved { from: usize, to: usize, kind: crate::cap::CapType, perms: crate::cap::CapPerms, resource: u32 },
    /// Every capability in `slot`'s table went: the exit [`reset`], or the
    /// lazy wipe of a reused slot.
    Wiped { slot: usize },
}

/// Told of every [`CapEvent`] with the table lock(s) still held. May take a
/// pool lock (table then pool), must not take a cap-table lock, must not block.
pub type CapEventHook = fn(CapEvent);

/// Transfer the object references of a batch of MOVE entries, all or none.
/// Called with both capability tables locked for a batch. May take the object
/// lock, then the compressed pool's, but must not take a capability-table lock.
/// `asked`: the receiver asked for them ([`CapXfer::asked`]).
pub type MoveHook = fn(entries: &[(crate::cap::CapType, u32)], from_tid: u32, to_tid: u32, asked: bool) -> Result<(), CapError>;

azos_common::ro_hook! {
    static MOVE_HOOK: MoveHook;
}

/// Register the [`MoveHook`]. Boot, once.
pub fn set_move_hook(f: MoveHook) {
    MOVE_HOOK.set(f);
}

/// Forget the registered [`MoveHook`]: host-test hygiene, the hook is process-wide.
#[cfg(not(target_os = "none"))]
pub fn __clear_move_hook_for_tests() {
    MOVE_HOOK.clear_for_tests();
}

/// What a [`MoveClaimHook`] is asked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MoveClaim {
    /// A task's transfer: the object may refuse to go to this receiver.
    Task,
    /// The kernel's own move (an undo puts a capability back): it goes.
    Kernel,
    /// Undo a claim that answered `Ok(true)`: the move did not land.
    Release,
    /// A task's transfer of an object whose label changes under a lock that sleeps: asked with no
    /// capability table locked, before the move; see [`LabelSet`].
    Reserve,
    /// [`MoveClaim::Reserve`] for the kernel's own move.
    ReserveKernel,
}

/// The object half of a MOVE that must land with the capability or not at
/// all: asked for every MOVE entry with both tables locked, after every other
/// check passed and before anything changes. `Ok(true)`: the object went to
/// `to_tid` and is given back by a [`MoveClaim::Release`] if the move does not
/// land; `Ok(false)`: nothing to move. A refusal is the receiver's and moves
/// nothing. It may take a pool lock, must not take a cap-table lock, and must
/// not block. The kernel registers `handlers::move_claim`: a socket's
/// owner goes with its capability, a file's label by [`MoveClaim::Reserve`].
pub type MoveClaimHook =
    fn(kind: crate::cap::CapType, resource: u32, from_tid: u32, to_tid: u32, claim: MoveClaim) -> Result<bool, CapError>;

azos_common::ro_hook! {
    static MOVE_CLAIM_HOOK: MoveClaimHook;
}

/// Register the [`MoveClaimHook`]. Boot, once.
pub fn set_move_claim_hook(f: MoveClaimHook) {
    MOVE_CLAIM_HOOK.set(f);
}

/// Forget the registered [`MoveClaimHook`]: host-test hygiene, the hook is process-wide.
#[cfg(not(target_os = "none"))]
pub fn __clear_move_claim_hook_for_tests() {
    MOVE_CLAIM_HOOK.clear_for_tests();
}

fn claim_move(kind: crate::cap::CapType, resource: u32, from_tid: u32, to_tid: u32, c: MoveClaim) -> Result<bool, CapError> {
    MOVE_CLAIM_HOOK.get().map_or(Ok(false), |f| f(kind, resource, from_tid, to_tid, c))
}

/// A `Cap<File>` that is not a directory tree: the descriptor it names has an owner label that moves with it.
fn carries_label(kind: crate::cap::CapType, resource: u32) -> bool {
    kind == crate::cap::ty::FILE && !crate::file_cap::is_tree_resource(resource)
}

/// The label halves of a transfer's MOVE entries, reserved before any capability table is locked: the
/// lock the descriptor table sits under sleeps, so it cannot be taken under a table's spin lock. The
/// reservation already changes the label (whose exit closes the file, whose quota it counts in) and the
/// transfer then either lands with it or hands it back ([`LabelSet::release`]) once the tables are free
/// again. A transfer of an entry that is not in the set is refused.
struct LabelSet {
    e: [Option<(crate::cap::CapType, u32, bool)>; MSG_MAX_CAPS],
}

impl LabelSet {
    const NONE: Self = Self { e: [None; MSG_MAX_CAPS] };

    /// Reserve every MOVE entry of `from_tid`'s table that carries a label. Nothing is reserved on a refusal.
    fn reserve(from_tid: u32, to_tid: u32, xs: &[CapXfer], how: MoveClaim) -> Result<Self, CapError> {
        let mut set = Self::NONE;
        // Canary `file-move-no-reserve-canary`: the label is claimed under the table locks like any object's.
        if cfg!(feature = "file-move-no-reserve-canary") {
            return Ok(set);
        }
        for (i, x) in xs.iter().enumerate().filter(|(_, x)| !x.dup) {
            let Some((kind, _, resource)) = with_table(from_tid, |t| t.peek_raw(x.handle)).flatten() else { continue };
            if !carries_label(kind, resource) {
                continue;
            }
            match claim_move(kind, resource, from_tid, to_tid, how) {
                Ok(moved) => set.e[i] = Some((kind, resource, moved)),
                Err(e) => {
                    set.release(from_tid, to_tid);
                    return Err(e);
                }
            }
        }
        Ok(set)
    }

    fn covers(&self, kind: crate::cap::CapType, resource: u32) -> bool {
        self.e.iter().flatten().any(|&(k, r, _)| k == kind && r == resource)
    }

    /// Give back the labels this set moved. Not under a table lock. Canary `file-move-no-release-canary`: they stay.
    fn release(&self, from_tid: u32, to_tid: u32) {
        if cfg!(feature = "file-move-no-release-canary") {
            return;
        }
        for &(kind, resource, _) in self.e.iter().flatten().filter(|e| e.2) {
            let _ = claim_move(kind, resource, from_tid, to_tid, MoveClaim::Release);
        }
    }
}

/// The claims one transfer made, given back for the entries that did not land.
struct ClaimSet {
    e: [Option<(crate::cap::CapType, u32)>; MSG_MAX_CAPS],
}

impl ClaimSet {
    fn release(&self, from_tid: u32, to_tid: u32) {
        for &(kind, resource) in self.e.iter().flatten() {
            let _ = claim_move(kind, resource, from_tid, to_tid, MoveClaim::Release);
        }
    }
}

fn run_move_hook(entries: &[(crate::cap::CapType, u32)], from_tid: u32, to_tid: u32, asked: bool) -> Result<(), CapError> {
    MOVE_HOOK.get().map_or(Ok(()), |f| f(entries, from_tid, to_tid, asked))
}

/// The object half of a swept warrant: called once for every `Cap<Shm>` slot
/// a [`sweep`] revoked (the descendants of a warrant that was revoked, or of a
/// capability that went), after the table's lock is released, with the
/// packed reference the slot named and the key of the Domain whose table it was
/// in. A MemObj takes the Domain's holders out of the object: their mappings
/// are unmapped on every hart and their references given back
/// (`memobj::memobj_warrant_swept`), so a revoked share leaves nothing the
/// holder can still read. `kept` is what the table still holds over the object
/// by other capabilities: a mapping or reference it covers stays, one it does
/// not is taken. Registered once at boot; a harness that does not register
/// one revokes capabilities only.
pub type SweptHook = fn(resource: u32, owner: u32, kept: CapPerms);

azos_common::ro_hook! {
    static SWEPT_HOOK: SweptHook;
}

/// Register the [`SweptHook`]. Boot, once.
pub fn set_swept_hook(f: SweptHook) {
    SWEPT_HOOK.set(f);
}

/// Forget the registered [`SweptHook`]: host-test hygiene, the hook is process-wide.
#[cfg(not(target_os = "none"))]
pub fn __clear_swept_hook_for_tests() {
    SWEPT_HOOK.clear_for_tests();
}

/// The lease half of a swept warrant: called once for every `ty::FILE_MAP` slot a
/// [`sweep`] revoked, after the table's lock is released, with the mapping group
/// the lease named and the key of the Domain whose table it was in. The group's
/// mappings are unmapped on every hart (`file_map`). Registered once at boot.
pub type LeaseHook = fn(group: u32, owner: u32);

azos_common::ro_hook! {
    static LEASE_HOOK: LeaseHook;
}

/// Register the [`LeaseHook`]. Boot, once.
pub fn set_lease_hook(f: LeaseHook) {
    LEASE_HOOK.set(f);
}

/// Forget the registered [`LeaseHook`]: host-test hygiene, the hook is process-wide.
#[cfg(not(target_os = "none"))]
pub fn __clear_lease_hook_for_tests() {
    LEASE_HOOK.clear_for_tests();
}

/// Hooks a sweep or a delete has collected under a table lock and not finished
/// running: a sweep confirms nothing while one is in flight, since the slot is
/// already gone and the unmap it stands for may not have happened.
static HOOKS_INFLIGHT: AtomicU32 = AtomicU32::new(0);

/// The `Cap<Shm>` and `ty::FILE_MAP` slots one pass of the sweep revoked in one
/// table, collected under its lock and handed to the [`SweptHook`] and the
/// [`LeaseHook`] after it. `N` is the most slots the pass clears, so none is
/// dropped.
struct SweptSet<const N: usize> {
    n: usize,
    armed: u32,
    e: [u32; N],
    m: [u8; N],
}

/// In [`SweptSet::m`]: the entry is a lease. Else the byte is the rights the
/// table still holds over the object ([`CapTable::held_rights`]).
const LEASE: u8 = 0x80;

impl<const N: usize> SweptSet<N> {
    const fn new() -> Self {
        SweptSet { n: 0, armed: 0, e: [0; N], m: [0; N] }
    }
    fn is_lease(&self, k: usize) -> bool {
        self.m[k] & LEASE != 0
    }
    fn push(&mut self, kind: crate::cap::CapType, resource: u32) {
        let lease = kind == crate::cap::ty::FILE_MAP && !cfg!(feature = "file-lease-not-swept-canary");
        if (kind == crate::cap::ty::SHM || lease) && self.n < self.e.len() {
            self.e[self.n] = resource;
            self.m[self.n] = if lease { LEASE } else { 0 };
            self.n += 1;
        }
    }
    /// Note, for every swept object, the rights the table still holds over it
    /// by capabilities of its own: a Domain can hold two `Cap<Shm>` slots to
    /// one object from warrant trees that have nothing to do with each other,
    /// and the sweep took only one of them. The hook cuts what those rights do
    /// not cover. Asked with the table locked, after the sweep cleared its
    /// slots: the answer is the table's own at the moment the slot went, not a
    /// look taken after the unlock. A lease is never held twice. Then the hooks
    /// are counted in flight, still under the lock.
    ///
    /// Canary `memobj-sweep-no-retain-canary`: the answer is not asked, every
    /// swept object loses its holder.
    fn note_held(&mut self, t: &CapTable) {
        if !cfg!(feature = "memobj-sweep-no-retain-canary") {
            for k in 0..self.n {
                if !self.is_lease(k) {
                    self.m[k] = t.held_rights(crate::cap::ty::SHM, self.e[k]).bits();
                }
            }
        }
        let hooks = self.n as u32;
        self.armed += hooks;
        HOOKS_INFLIGHT.fetch_add(hooks, Ordering::AcqRel);
    }
    /// Count this pass in flight before it clears its first slot, under the
    /// table lock. A sweeper skips a table whose `derived` count reads 0
    /// without taking the lock, so the clear that emptied it must already be
    /// visible as in flight when that count is seen.
    ///
    /// Canary `hooks-inflight-armed-late-canary`: the count starts after the clears.
    fn open(&mut self) {
        if self.armed == 0 && !cfg!(feature = "hooks-inflight-armed-late-canary") {
            self.armed = 1;
            HOOKS_INFLIGHT.fetch_add(1, Ordering::AcqRel);
        }
    }
    /// Canary `memobj-sweep-no-hook-canary`: the hooks are not called, as if boot
    /// had not registered them.
    fn run(&self, owner: u32) {
        if cfg!(feature = "memobj-sweep-no-hook-canary") {
            return;
        }
        for k in 0..self.n {
            if self.is_lease(k) {
                if let Some(f) = LEASE_HOOK.get() {
                    f(self.e[k], owner);
                }
            } else if let Some(f) = SWEPT_HOOK.get() {
                f(self.e[k], owner, CapPerms::from_bits_truncate(self.m[k]));
            }
        }
    }
}

impl<const N: usize> Drop for SweptSet<N> {
    fn drop(&mut self) {
        if self.armed != 0 && HOOKS_INFLIGHT.fetch_sub(self.armed, Ordering::AcqRel) == self.armed {
            hooks_ended();
        }
    }
}

azos_common::ro_hook! {
    static CAP_EVENT_HOOK: CapEventHook;
}

/// Register the [`CapEventHook`]. Boot, once (host suites per test).
pub fn set_cap_event_hook(f: CapEventHook) {
    CAP_EVENT_HOOK.set(f);
}

#[inline]
fn cap_event(e: CapEvent) {
    if let Some(f) = CAP_EVENT_HOOK.get() {
        f(e);
    }
}

/// The index of the table `tid`'s domain owns: the binder identity a
/// [`CapEvent`] names. `None` for a TID with no live task.
pub fn table_slot(tid: u32) -> Option<usize> {
    slot_for(tid)
}

/// Index of `tid`'s domain table, wiping it first if a previous domain still
/// owns it. `None` for a TID with no live task, including 0.
///
/// The key is confirmed to be `tid`'s (`azos_sched::domain_of_tid`): the checks
/// after it ask whose the table is, and a table of the next task in the slot
/// passes them.
fn slot_for(tid: u32) -> Option<usize> {
    slot_owner(tid).map(|(table, _)| table)
}

/// [`slot_for`] plus the owning domain key. Callers that write another
/// task's table re-check with [`still_owned`]. One caller
/// wipes a stale owner ([`claim_table`]).
#[inline]
fn slot_owner(tid: u32) -> Option<(usize, u32)> {
    slot_owner_at(tid, &mut |_| {})
}

/// Where another CPU can come between the steps that open a task's table: a host test acts there.
#[doc(hidden)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TableStep {
    /// The task's domain is read; nothing is held.
    Named,
    /// The claim is charged and about to lock; nothing is held.
    Charged,
    /// The claim is decided and the table not yet wiped, in the hold.
    Wiping,
    /// The table is this domain's, and the caller is about to lock it; nothing is held.
    Claimed,
}

/// [`slot_owner`], calling `at` in each step it passes.
#[inline(always)]
fn slot_owner_at(tid: u32, at: &mut impl FnMut(TableStep)) -> Option<(usize, u32)> {
    if tid == NO_OWNER {
        return None;
    }
    let key = azos_sched::domain_of_tid(tid);
    let table = azos_sched::domain::index(key);
    if key == azos_sched::domain::NONE || table >= MAX_TASKS {
        return None;
    }
    at(TableStep::Named);
    (OWNER[table].load(Ordering::Acquire) == key || claim_table(table, key, at)).then_some((table, key))
}

/// Make `key` the owner, wiping what the previous owner left, all in one hold of the table's lock: nobody reads the new owner before
/// the table is clean. Charged before the lock, and given back when another caller claimed it first. `false` (nothing claimed) when
/// the ledger refuses. The charge is not returned at the Domain's end: the ledger dies with it.
///
/// Refused too while the owner lives: two domains never share an index, so `key` is then a domain that ended since the caller read it
/// (a kernel task that acts for another process), and the table is its successor's.
///
/// And refused when `key` closed its table ([`reset`]): its exit gives back what it held after that, once, and what came later would
/// be nobody's to give back.
#[inline(never)]
fn claim_table(table: usize, key: u32, at: &mut impl FnMut(TableStep)) -> bool {
    if !CAP_TABLES.make(table) || !kmem_charge(key, KMEM_CAP_TABLE, KMEM_TABLE_BYTES) {
        return false;
    }
    at(TableStep::Charged);
    let t = CAP_TABLES[table].lock();
    let prev = OWNER[table].load(Ordering::Acquire);
    let lives = prev != NO_OWNER && azos_sched::domain::live(prev) != 0 && !cfg!(feature = "claim-from-live-canary");
    if prev == key || lives || !azos_sched::domain::keeps_table(key) {
        drop(t);
        kmem_discharge(key, KMEM_CAP_TABLE, KMEM_TABLE_BYTES);
        return prev == key;
    }
    if cfg!(feature = "claim-owner-first-canary") {
        OWNER[table].store(key, Ordering::Release);
    }
    at(TableStep::Wiping);
    t.clear_all();
    MSI_BOUND[table].store(false, Ordering::Release);
    t.set_owner(key);
    if prev != NO_OWNER {
        cap_event(CapEvent::Wiped { slot: table });
    }
    OWNER[table].store(key, Ordering::Release);
    drop(t);
    notices();
    true
}

/// After locking, is `table` still `owner`'s? `false` means do not write.
#[inline]
fn still_owned(table: usize, owner: u32) -> bool {
    OWNER[table].load(Ordering::Acquire) == owner
}

/// Deliver pending notices, and see that an owed [`sweep`] is made
/// ([`sweep_soon`]), with no table lock held.
#[inline(always)]
fn notices() {
    crate::cap::senders::flush();
    crate::cap::serving::flush();
    crate::cap::message_refs::flush();
    if crate::cap::sweep_pending() {
        sweep_soon();
    }
}

/// `warrant_ref` of the capability `h` names in the table of domain `key`.
#[inline(always)]
fn wref(key: u32, h: CapHandle) -> u64 {
    warrant_ref(key, u16::try_from(h.slot()).expect("receipt slot fits"), u16::try_from(h.generation()).expect("receipt generation fits"))
}

/// One link of a warrant chain. `Some(next)` when the slot is still the one
/// named (`next` is its parent, 0 at a root). A deleted slot stays a link
/// while a re-parent row holds its children. Lock-free, plus the row table's
/// leaf lock for a dead reference.
pub(crate) fn warrant_step(r: u64) -> Option<u64> {
    match step_slot(r) {
        Some(next) => Some(next),
        None => step_deleted(r),
    }
}

/// [`warrant_step`] for a reference that names a live slot, else `None`.
fn step_slot(r: u64) -> Option<u64> {
    let key = (r >> 32) as u32;
    if key == NO_OWNER {
        return Some(0);
    }
    let _rd = crate::cap::chunk::read_section();
    let table = azos_sched::domain::index(key);
    if table < MAX_TASKS && OWNER[table].load(Ordering::Acquire) == key {
        CAP_TABLES[table].table.parent_of((r >> 16) as u16, r as u16)
    } else {
        None
    }
}

/// Depth of the live slot `r` names (0 for a root). `None` when it names none.
pub(crate) fn ref_depth(r: u64) -> Option<u8> {
    let key = (r >> 32) as u32;
    if key == NO_OWNER {
        return Some(0);
    }
    let _rd = crate::cap::chunk::read_section();
    let table = azos_sched::domain::index(key);
    if table < MAX_TASKS && OWNER[table].load(Ordering::Acquire) == key {
        CAP_TABLES[table].table.depth_of((r >> 16) as u16, r as u16)
    } else {
        None
    }
}

/// The re-parent rows of the table the reference `r` names a slot of, whoever
/// owns that table now.
pub(crate) fn rows_of(r: u64) -> Option<&'static OwnRows> {
    CAP_TABLES.get(azos_sched::domain::index((r >> 32) as u32)).map(|c| &c.rows)
}

pub(crate) fn each_rows(mut f: impl FnMut(&OwnRows)) {
    CAP_TABLES.made().for_each(|(_, c)| f(&c.rows));
}

/// The links a chain of deleted slots can have: one per derivation level.
const DELETED_HOPS: usize = WARRANT_DEPTH_MAX + 1;

/// [`warrant_step`] for a reference whose slot is gone: follow the re-parent
/// rows to the first slot still alive and answer its parent; `Some(0)` when
/// the rows lead to a root, `None` when a link is revoked (no row names it).
fn step_deleted(r: u64) -> Option<u64> {
    let mut p = r;
    for _ in 0..DELETED_HOPS {
        let to = crate::cap::forward_lookup(p)?;
        if to == 0 {
            return Some(0);
        }
        if let Some(next) = step_slot(to) {
            return Some(next);
        }
        p = to;
    }
    None
}

/// What the sweep does with a slot whose parent reference is `parent`:
/// nothing when it is alive, hang it under the first live ancestor when it was
/// deleted, free it when it was revoked.
fn fate_of(parent: u64) -> Fate {
    if step_slot(parent).is_some() {
        return Fate::Keep;
    }
    let mut p = parent;
    for _ in 0..DELETED_HOPS {
        let Some(to) = crate::cap::forward_lookup(p) else { return Fate::Free };
        if to == 0 || step_slot(to).is_some() {
            return Fate::Reparent(to);
        }
        p = to;
    }
    Fate::Free
}

/// `p` as a new copy of a warrant should name it: the live ancestor a deleted
/// parent's children hang under, else `p` when it is alive, or the revoked link
/// above it: a copy below one is swept like the original.
pub(crate) fn warrant_settle(p: u64) -> u64 {
    match fate_of(p) {
        Fate::Reparent(to) => to,
        Fate::Keep => p,
        Fate::Free => {
            let above = |&link: &u64| crate::cap::forward_lookup(link).filter(|&to| to != 0);
            let revoked = core::iter::successors(Some(p), above).take(DELETED_HOPS).last().unwrap_or(p);
            below::still_named(revoked);
            revoked
        }
    }
}

#[path = "withdraw.rs"]
mod withdraw;
pub use withdraw::{withdraw_at_end, withdrawn, Withdrawn};
#[path = "below.rs"]
pub(crate) mod below;
#[path = "rest.rs"]
mod rest;
#[path = "calls.rs"]
mod calls;
pub use calls::{left as call_left, uses, Call};
#[path = "ending.rs"]
pub(crate) mod ending;
pub use ending::{end_withdrawn, set_end_hook, withdrawn_waits, EndHook};
#[path = "cap_sweep.rs"]
mod sweeper;
pub use sweeper::{last_sweep, set_sweeper_hook, sweep, sweep_ready, Sweep, SweepStats, SweeperHook};
pub use sweeper::wake_sweeper;
use sweeper::{end_soon, hooks_ended, sweep_soon, sweeper_set};
#[cfg(not(target_os = "none"))]
pub use {below::{__set_room_for_tests, __unknown_links_for_tests}, rest::{__rested_for_tests, __set_rests_for_tests}, ending::__clear_end_hook_for_tests, sweeper::__clear_sweeper_hook_for_tests};

/// Look up a capability for the named task.
///
/// Wraps [`CapTable::get`]; returns `Err(CapError::Stale)` if `tid`
/// does not name a live task. Lock-free with Kconfig RCU_QSBR
/// ([`read_table`]): one slot word, read once.
#[inline]
pub fn get<T: CapTarget>(
    tid: u32,
    cap: Cap<T>,
    need: CapPerms,
) -> Result<u32, CapError> {
    match read_table(tid, |t| t.get(cap, need)) {
        Some(r) => r,
        None => Err(CapError::Stale),
    }
}

/// [`get`] for the first resolve of a call to an endpoint ([`CapTable::get_call`]):
/// a `QUOTA` is not charged, and the flag says that there is one.
#[inline]
pub fn get_call<T: CapTarget>(tid: u32, cap: Cap<T>, need: CapPerms) -> Result<(u32, bool), CapError> {
    match read_table(tid, |t| t.get_call(cap, need)) {
        Some(r) => r,
        None => Err(CapError::Stale),
    }
}

/// Give back the use [`charge_call`] took ([`CapTable::refund_use`]).
pub fn refund_call(tid: u32, handle: CapHandle) {
    let _ = call_quota(tid, handle, true);
}

/// Take the pending `QUOTA` use of a call to a task-hosted endpoint
/// ([`CapTable::charge_call`]).
pub fn charge_call(tid: u32, handle: CapHandle) -> Result<(), CapError> {
    call_quota(tid, handle, false)
}

/// The one table access behind [`charge_call`] and [`refund_call`], out of
/// line so it is instantiated once. Under the table's lock: the give-back does
/// not hold the caveat block, and a free that reused it would credit another
/// capability.
#[inline(never)]
fn call_quota(tid: u32, handle: CapHandle, give_back: bool) -> Result<(), CapError> {
    let f = |t: &CapTable| {
        if give_back {
            t.refund_use(handle);
            Ok(())
        } else {
            t.charge_call(handle)
        }
    };
    if cfg!(feature = "quota-charge-lockfree-canary") { read_table(tid, f) } else { with_table(tid, f) }.unwrap_or(Err(CapError::Stale))
}

/// [`CapTable::get_op`] for the I/O path: from one load of the slot word and
/// without the table's lock when the slot has no warrant gate (nothing to
/// charge or to re-read), under the lock when it has one.
#[inline]
pub fn get_op_read<T: CapTarget>(tid: u32, cap: Cap<T>, need: CapPerms, op: u16) -> Option<Result<u32, CapError>> {
    if !cfg!(feature = "io-resolve-quota-lockfree-canary") {
        if let Some(Some(r)) = read_table(tid, |t| t.get_op_ungated(cap, need, op)) {
            return Some(r);
        }
    } else if let Some(r) = read_table(tid, |t| t.get_op(cap, need, op)) {
        return Some(r);
    }
    with_table(tid, |t| t.get_op(cap, need, op))
}

/// [`CapTable::get_op_scoped`]: without the table's lock for a slot with no
/// warrant gate, which limits nothing.
pub fn get_op_scoped<T: CapTarget>(
    tid: u32, cap: Cap<T>, need: CapPerms, op: u16,
) -> Option<Result<(u32, net_scope::Under), CapError>> {
    let look = |t: &CapTable| {
        t.get_op_ungated(cap, need, op).map(|r| r.and_then(|resource| Ok((resource, t.under(cap.raw()).ok_or(CapError::Stale)?))))
    };
    if let Some(Some(r)) = read_table(tid, look) {
        return Some(r);
    }
    with_table(tid, |t| t.get_op_scoped(cap, need, op, true))
}

/// What a thing made through the capability `handle` of `tid` keeps of it, and that it hangs under it; `beside`: that it hangs where
/// `handle` does, and does not fall with it. `Stale` for a handle that names nothing live.
pub fn made_under(tid: u32, handle: CapHandle, beside: bool) -> Result<net_scope::Under, CapError> {
    with_table(tid, |t| if beside { t.beside(handle) } else { t.under(handle) }).flatten().ok_or(CapError::Stale)
}

/// Mint a capability for an object made `under` another one: its child, with the deadline and the caveats. `Stale` when that one, or
/// one above it, went while the object was made, `NoSpace` for a full table, `TooDeep` for a chain at its limit. One that hangs beside it is
/// recorded.
pub fn grant_under<T: CapTarget>(tid: u32, perms: CapPerms, resource: u32, under: &net_scope::Under) -> Result<Cap<T>, CapError> {
    let warrant = under.warrant();
    if usize::from(warrant.depth) > WARRANT_DEPTH_MAX {
        return Err(CapError::TooDeep);
    }
    let gone = core::cell::Cell::new(false);
    let there = |t: &CapTable| {
        gone.set(!t.hang(warrant.parent));
        !gone.get()
    };
    let Some(made) = grant_in_live(tid, T::TYPE, perms, resource, CapExt::NONE, warrant, &there) else {
        return Err(if gone.get() { CapError::Stale } else { CapError::NoSpace });
    };
    if parent_revoked(&warrant) {
        with_table(tid, |t| t.delete_raw(made));
        return Err(CapError::Stale);
    }
    if under.beside {
        let key = domain_key_of(tid);
        azos_decision::record(Rule::CapDerive, Verdict::Admit, key, [wref(key, made), warrant.parent, warrant.expiry_ns]);
    }
    Ok(Cap::from_raw(made))
}

/// Mint the network authority of a row: `classes` the op classes it opens, `scope` the number of its scope (`None`: no limit).
pub fn grant_network(tid: u32, classes: u64, scope: Option<u32>) -> Option<Cap<crate::cap::targets::Net>> {
    use crate::cap::{caveat, Caveat};
    let mut caveats = Caveats::NONE.with(Caveat::new(caveat::OP_MASK, classes)).ok()?;
    if let Some(n) = scope {
        caveats = caveats.with(Caveat::new(caveat::NET, n.into())).ok()?;
    }
    grant_in(tid, crate::cap::ty::NET, CapPerms::RW, 0, CapExt::NONE, Warrant { caveats, ..Warrant::ROOT }).map(Cap::from_raw)
}

/// Has everything that was freed in table `i` said what it left? It does so before it lets the lock go.
fn at_rest(i: usize) -> bool {
    CAP_TABLES.get(i).is_none_or(|c| c.lock.try_lock().is_some())
}

/// Is `tid`'s table lock free right now (a host test's hook asks it from
/// inside a charge)?
#[cfg(test)]
pub fn table_lock_is_free(tid: u32) -> bool {
    slot_for(tid).is_some_and(|i| CAP_TABLES[i].lock.try_lock().is_some())
}

/// Run `f` on `tid`'s table for reading, without its lock when RCU_QSBR is on.
///
/// Each slot is one atomic word and tables are never freed, so `f` sees a
/// slot whole. What a slot names is re-checked by the object's pool. The
/// chunks of another Domain's table can go while `f` reads them, so `f` runs
/// in a read section there and must not sleep; the running task's own do not,
/// and it pays nothing. A table not yet claimed by this domain takes the
/// locked path.
#[inline]
pub fn read_table<R>(tid: u32, f: impl FnOnce(&CapTable) -> R) -> Option<R> {
    if azos_limits::RCU_QSBR {
        if let Some((owned, own)) = read_slot(tid) {
            let _rd = if own { None } else { crate::cap::chunk::read_section() };
            return read_owned(owned, f);
        }
    }
    read_locked(tid, f)
}

/// [`read_table`] for the task running on this CPU (SYS_CAP_INFO): its
/// slot comes from the scheduler with its TID, so no search by TID. Its
/// domain lives while it runs, so the table cannot change hands under `f`.
#[inline]
pub fn read_own_table<R>(f: impl FnOnce(&CapTable) -> R) -> Option<R> {
    let (idx, tid) = azos_sched::current_task_slot()?;
    if azos_limits::RCU_QSBR {
        if let Some((table, _)) = owned_now(azos_sched::task_domain(idx)) {
            return Some(f(&CAP_TABLES[table].table));
        }
    }
    read_locked(tid, f)
}

/// `f` on a table read without its lock, if `owner` still had it when `f` ended. A task of an ended domain can be stopped
/// before `f`: its old handle then names a slot of the next owner, whose generations start again. A word stored by the next
/// owner is a Release store after its claim, so a reader that loaded one finds the new owner here.
#[inline(always)]
fn read_owned<R>((table, owner): (usize, u32), f: impl FnOnce(&CapTable) -> R) -> Option<R> {
    let r = f(&CAP_TABLES[table].table);
    core::sync::atomic::fence(Ordering::Acquire);
    still_owned(table, owner).then_some(r)
}

/// [`with_table`] as the read paths' fallback, out of line so the lock-free
/// path keeps a small frame. With RCU_QSBR off this is the only path.
#[inline(never)]
fn read_locked<R>(tid: u32, f: impl FnOnce(&CapTable) -> R) -> Option<R> {
    if !azos_limits::RCU_QSBR {
        return with_table(tid, |t| f(t));
    }
    let table = lock_for_read(tid)?;
    let r = f(&table);
    unlock_after_read(table);
    Some(r)
}

#[cold]
#[inline(never)]
fn lock_for_read(tid: u32) -> Option<Locked> {
    let (idx, owner) = slot_owner(tid)?;
    let table = CAP_TABLES[idx].lock();
    still_owned(idx, owner).then_some(table)
}

#[cold]
#[inline(never)]
fn unlock_after_read(table: Locked) {
    drop(table);
    notices();
}

/// [`slot_for`] without the claim: the table `tid`'s domain owns right now,
/// or `None` when only the locked path can say (no live task, a table not
/// yet claimed by the domain). Two loads where `slot_for` swaps: a reader
/// writes no shared line. The flag: it is the running task's.
#[inline(always)]
fn read_slot(tid: u32) -> Option<((usize, u32), bool)> {
    if tid == NO_OWNER {
        return None;
    }
    // The caller's own TID names the slot the scheduler already knows.
    let (key, own) = match azos_sched::current_task_slot() {
        Some((i, t)) if t == tid => (azos_sched::task_domain(i), true),
        _ => (azos_sched::domain_of_tid(tid), false),
    };
    owned_now(key).map(|owned| (owned, own))
}

/// The table domain `key` owns and the key, if it is claimed for it. No write
/// to a shared line.
#[inline(always)]
fn owned_now(key: u32) -> Option<(usize, u32)> {
    let table = azos_sched::domain::index(key);
    (key != azos_sched::domain::NONE && table < MAX_TASKS && OWNER[table].load(Ordering::Acquire) == key)
        .then_some((table, key))
}

/// The table slot `tid` reads right now, without the lock and without a
/// claim ([`read_slot`]): `None` when only the locked path can say. For the
/// endpoint resolve cache (`azos_ipc::endpoint::resolve_cache`), which keeps
/// it beside the word it compares.
#[inline]
pub fn table_of(tid: u32) -> Option<usize> {
    read_slot(tid).map(|((table, _), _)| table)
}

/// The stored word of the slot `raw` names in table slot `table`
/// ([`CapTable::slot_word`]), lock-free as [`read_table`] reads; 0 for a
/// table index out of range.
#[inline(always)]
pub fn slot_word(table: usize, raw: CapHandle) -> u64 {
    let far = raw.slot() as usize >= crate::cap::chunk::SLOTS;
    let _rd = if far { crate::cap::chunk::read_section() } else { None };
    match CAP_TABLES.get(table) {
        Some(c) => c.table.slot_word(raw),
        None => 0,
    }
}

/// Mint a new typed capability into `tid`'s table.
///
/// Returns `None` if the slot table is full or `tid` names no live task.
#[inline]
pub fn grant<T: CapTarget>(
    tid: u32,
    perms: CapPerms,
    resource: u32,
) -> Option<Cap<T>> {
    grant_in(tid, T::TYPE, perms, resource, CapExt::NONE, Warrant::ROOT).map(Cap::from_raw)
}

/// Grant the directory `resource` with `rights`, a root of its own. `None` in a build whose slots have no room for the classes it asks.
pub fn grant_dir(tid: u32, rights: DirRights, resource: u32) -> Option<Cap<crate::cap::targets::File>> {
    if !crate::cap::SLOT_EXT && rights.above() != 0 {
        return None;
    }
    grant_in(tid, crate::cap::ty::FILE, rights.perms(), resource, CapExt::of_dir(rights), Warrant::ROOT).map(Cap::from_raw)
}

/// The one body of [`grant`], [`grant_badged`] and [`grant_op_masked`]: the
/// kind is a value, so every kind shares one copy of the claim, lock and
/// notice code.
#[inline(never)]
fn grant_in(
    tid: u32,
    kind: crate::cap::CapType,
    perms: CapPerms,
    resource: u32,
    ext: CapExt,
    warrant: Warrant,
) -> Option<CapHandle> {
    grant_in_live(tid, kind, perms, resource, ext, warrant, &|_| true)
}

/// [`grant_in`] that asks `live` under the table lock, and grants only when it answers `true`.
/// A destroy-and-sweep of the named object runs through this table's lock, so it either
/// follows the grant (and sweeps it) or precedes it (and `live` refuses).
fn grant_in_live(
    tid: u32,
    kind: crate::cap::CapType,
    perms: CapPerms,
    resource: u32,
    ext: CapExt,
    warrant: Warrant,
    live: &dyn Fn(&CapTable) -> bool,
) -> Option<CapHandle> {
    loop {
        let (idx, owner) = slot_owner(tid)?;
        let table = CAP_TABLES[idx].lock();
        if still_owned(idx, owner) {
            let cap = if live(&table) { table.grant_warranted(kind, perms, resource, ext, warrant) } else { None };
            drop(table);
            notices();
            return cap;
        }
    }
}

/// [`grant`] with a badge in the slot's extension word: the capability a
/// server sees as `badge` on every call made through it. `None` when the
/// badge is 0, Kconfig CAP_SLOT_EXT is off (a badge would be silently lost,
/// and a caller that relies on one must not be told it was granted), the
/// table is full or `tid` names no live task.
pub fn grant_badged<T: CapTarget>(
    tid: u32,
    perms: CapPerms,
    resource: u32,
    badge: u32,
) -> Option<Cap<T>> {
    if !crate::cap::SLOT_EXT || badge == 0 {
        return None;
    }
    let warrant = Warrant { flags: Warrant::STAMPED, ..Warrant::ROOT };
    grant_in(tid, T::TYPE, perms, resource, CapExt { badge, ..CapExt::NONE }, warrant).map(Cap::from_raw)
}

/// [`grant_badged`] with a sticky badge ([`CapExt::STICKY`]): every copy
/// derived from it keeps `badge`.
pub fn grant_badged_sticky<T: CapTarget>(tid: u32, perms: CapPerms, resource: u32, badge: u32) -> Option<Cap<T>> {
    if !crate::cap::SLOT_EXT || badge == 0 {
        return None;
    }
    let warrant = Warrant { flags: Warrant::STAMPED, ..Warrant::ROOT };
    grant_in(tid, T::TYPE, perms, resource, CapExt { badge, rights_hi: CapExt::STICKY, ..CapExt::NONE }, warrant)
        .map(Cap::from_raw)
}

/// [`grant`] (a badge of 0 is no badge, `sticky` makes it [`CapExt::STICKY`]) that asks
/// `live` with the table's lock held and refuses when it answers `false`. `live` sees the locked table and may take a
/// pool lock (table lock, then pool lock, as destroy nests them); it must lock no other table.
pub fn grant_live<T: CapTarget>(
    tid: u32,
    perms: CapPerms,
    resource: u32,
    badge: u32,
    sticky: bool,
    live: &dyn Fn(&CapTable) -> bool,
) -> Option<Cap<T>> {
    if badge == 0 {
        return grant_in_live(tid, T::TYPE, perms, resource, CapExt::NONE, Warrant::ROOT, live).map(Cap::from_raw);
    }
    if !crate::cap::SLOT_EXT {
        return None;
    }
    let warrant = Warrant { flags: Warrant::STAMPED, ..Warrant::ROOT };
    let ext = if sticky { CapExt { badge, rights_hi: CapExt::STICKY, ..CapExt::NONE } } else { CapExt { badge, ..CapExt::NONE } };
    grant_in_live(tid, T::TYPE, perms, resource, ext, warrant, live).map(Cap::from_raw)
}

/// [`grant_badged`] (a badge of 0 is no badge) for a capability whose
/// warrant carries an `OP_MASK` caveat of `ops`: the ops of the interface the
/// holder may call (`cap::caveat::OP_MASK`, on an endpoint the kernel hosts).
/// `None` when the table is full or `tid` names no live task, and for a badge
/// the build cannot stamp.
pub fn grant_op_masked<T: CapTarget>(
    tid: u32,
    perms: CapPerms,
    resource: u32,
    badge: u32,
    ops: u64,
) -> Option<Cap<T>> {
    use crate::cap::{caveat, Caveat, Caveats, CapExt, Warrant};
    if badge != 0 && !crate::cap::SLOT_EXT {
        return None;
    }
    let warrant = Warrant {
        caveats: Caveats::NONE.with(Caveat::new(caveat::OP_MASK, ops)).ok()?,
        flags: if badge != 0 { Warrant::STAMPED } else { 0 },
        ..Warrant::ROOT
    };
    grant_in(tid, T::TYPE, perms, resource, CapExt { badge, ..CapExt::NONE }, warrant).map(Cap::from_raw)
}

/// [`grant`] for a Device or Queue capability whose warrant carries an `OP_MASK` of `classes` (bit n is op class n,
/// `azos_abi::cap::registry::op_class`). 0 is no mask: the global classes only, no per-kind class.
pub fn grant_classes<T: CapTarget>(tid: u32, perms: CapPerms, resource: u32, classes: u64) -> Option<Cap<T>> {
    grant_classes_live::<T>(tid, perms, resource, classes, &|_| true)
}

/// [`grant_classes`] that asks `live` under the table lock, as [`grant_live`].
pub fn grant_classes_live<T: CapTarget>(
    tid: u32,
    perms: CapPerms,
    resource: u32,
    classes: u64,
    live: &dyn Fn(&CapTable) -> bool,
) -> Option<Cap<T>> {
    use crate::cap::{caveat, Caveat, Caveats, CapExt, Warrant};
    let caveats = if classes == 0 { Caveats::NONE } else { Caveats::NONE.with(Caveat::new(caveat::OP_MASK, classes)).ok()? };
    grant_in_live(tid, T::TYPE, perms, resource, CapExt::NONE, Warrant { caveats, ..Warrant::ROOT }, live).map(Cap::from_raw)
}

/// Where a fork puts its copy: any free slot, or the source's own handle, which ring 3 keeps in the memory the child
/// copies.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ForkAt {
    FreeSlot,
    SameHandle,
}

/// Kind and resource of what `handle` of `from`'s table gives a fork child; `None` for a dead handle (expired, revoked,
/// closed), which gives it nothing and does not stop the fork.
#[cfg(any(test, feature = "personality-linux"))]
pub fn fork_source(from: u32, handle: CapHandle) -> Option<(crate::cap::CapType, u32)> {
    with_table(from, |t| if t.is_void(handle) { None } else { t.peek_raw(handle).map(|(k, _, r)| (k, r)) }).flatten()
}

/// [`fork_copy`] into any free slot, for a fork whose descriptor table the kernel holds.
#[cfg(any(test, feature = "personality-linux"))]
pub fn grant_like(from: u32, handle: CapHandle, to: u32, resource: u32) -> Option<CapHandle> {
    fork_copy(from, handle, to, resource, ForkAt::FreeSlot, || {}).ok()
}

/// A fork's copy of the capability `handle` of `from`'s table, for `to`'s table, naming
/// `resource` (a duplicated descriptor names another one): the same kind,
/// rights and place in the warrant tree, so the copy is a sibling of
/// the original. A fork duplicates a descriptor and delegates nothing: a revoke
/// of any ancestor still reaches the copy and a deadline is not shed by
/// forking. `NoSpace` for a full table or a taken slot; `Stale` for a handle that is void (expired, revoked, stale), a
/// copy whose parent was revoked while it was being made, an index a wrap sweep is walking, or a packed source gone
/// once the copy is installed. The
/// two locks are never held together, so the parent is looked at again once
/// the copy is installed: a revoke that finished before the install has swept
/// every table without the copy in it, and one that starts after finds it.
///
/// `MissingPerms` for a `QUOTA`: the copy would count on its own beside the parent's, so each fork would multiply it.
/// Recorded against the child, and the fork fails: a child that ran without the descriptor would have its number reused.
///
/// `between` runs after the source is read and before the copy is installed: the window in which a revoke of an
/// ancestor can complete.
pub fn fork_copy(
    from: u32,
    handle: CapHandle,
    to: u32,
    resource: u32,
    at: ForkAt,
    between: impl FnOnce(),
) -> Result<CapHandle, CapError> {
    // As stored: a weak copy stays weak by its warrant, and a pipe end is counted by the right it was granted with.
    let (kind, perms, held, warrant, ext) = with_table(from, |t| {
        if t.is_void(handle) {
            return None;
        }
        let (kind, perms, held) = t.peek_stored(handle)?;
        let warrant = t.warrant_of(handle)?;
        t.child_leaves(warrant.parent);
        Some((kind, perms, held, warrant, t.ext_of(handle)?))
    })
    .flatten()
    .ok_or(CapError::Stale)?;
    if warrant.caveats.as_slice().iter().any(|c| c.kind == crate::cap::caveat::QUOTA)
        && !cfg!(feature = "quota-fork-copies-canary")
    {
        azos_decision::record(
            Rule::CapDenial,
            Verdict::Refuse,
            to,
            [kind.denial_code() as u64, numbers::DenialWhy::QuotaCopied.code(), 0],
        );
        return Err(CapError::MissingPerms);
    }
    between();
    // Under the receiver's lock, as a move: a wrap sweep that passed `to` already marked the index.
    let copy = with_table(to, |t| {
        if crate::cap::objref::being_swept(kind, resource) {
            return Err(CapError::Stale);
        }
        let copy = match at {
            ForkAt::FreeSlot => t.grant_warranted(kind, perms, resource, ext, warrant),
            ForkAt::SameHandle => t.install_at(handle, perms, resource, &warrant).then_some(handle),
        };
        copy.ok_or(CapError::NoSpace)
    })
    .unwrap_or(Err(CapError::NoSpace))?;
    let revoked = parent_revoked(&warrant);
    // A whole wrap sweep can run between the read and the insert: then the source is gone.
    let swept = crate::cap::objref::sweep_slot(kind, held).is_some()
        && with_table(from, |t| t.peek_raw(handle).map(|(k, _, r)| (k, r))).flatten() != Some((kind, held));
    if revoked || swept {
        with_table(to, |t| t.delete_raw(copy));
        return Err(CapError::Stale);
    }
    Ok(copy)
}

/// The link above `warrant` is gone: an ancestor was revoked since the warrant was read.
/// Canary `fork-revoke-canary`: it never is.
fn parent_revoked(warrant: &Warrant) -> bool {
    !cfg!(feature = "fork-revoke-canary") && warrant.parent != 0 && warrant_step(warrant.parent).is_none()
}

/// Mark `tid`'s table weak (`shadow = true`): every capability in it, held
/// now or granted later, resolves as `READ|MAP`. Lasts until the table is
/// wiped. `false` for a TID with no live task.
pub fn mark_weak(tid: u32) -> bool {
    loop {
        let Some((idx, owner)) = slot_owner(tid) else { return false };
        let table = CAP_TABLES[idx].lock();
        if still_owned(idx, owner) {
            return table.mark_weak(tid);
        }
    }
}

/// Revoke `cap` and every capability derived from it, in any domain.
/// A handle that names nothing live is a no-op.
pub fn revoke<T: CapTarget>(tid: u32, cap: Cap<T>) {
    let (idx, owner, table) = loop {
        let Some((idx, owner)) = slot_owner(tid) else { return };
        let table = CAP_TABLES[idx].lock();
        if still_owned(idx, owner) {
            break (idx, owner, table);
        }
    };
    let held = table.peek_stored(cap.raw());
    let parent = table.warrant_of(cap.raw()).map_or(0, |w| w.parent);
    table.revoke(cap);
    if let Some((kind, perms, resource)) = held {
        cap_event(CapEvent::Revoked { slot: idx, kind, perms, resource });
        azos_decision::record(Rule::CapRevoke, Verdict::Deny, owner, [wref(owner, cap.raw()), parent, numbers::Revoked::Asked.code()]);
    }
    drop(table);
    // The one who revokes pays for the subtree.
    sweep();
    notices();
}

/// Why [`revoke_confirmed`] did not confirm.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RevokeError {
    Cap(CapError),
    /// The revoke is done and the replacement minted; a sweep another hart runs has not finished its hooks. Ask again.
    Unconfirmed(CapHandle),
}

/// How long [`revoke_confirmed`] helps and waits for the hooks of another hart
/// (an unmap and its shootdown) before it gives up.
const CONFIRM_WAIT_NS: u64 = 20_000_000;

/// Sweeps [`revoke_confirmed`] makes at most: the bound when the clock is
/// unset or does not move.
const CONFIRM_PASSES: u32 = 1 << 16;

/// Can something of a copy of a capability of type `kind` with rights `perms`
/// go on after the copy is refused: a mapping, a lease, an open file or socket and
/// a step under way on it, ports open in a thread, a port bound to the object it names? Its end is the sweep's. Of any type not
/// known to have none the answer is yes.
fn outlives_refusal(kind: crate::cap::CapType, perms: CapPerms) -> bool {
    use crate::cap::ty;
    match kind {
        // A binding takes `READ`, and a copy has no right its source lacks.
        ty::ENDPOINT | ty::IORING | ty::DOMAIN => perms.contains(CapPerms::READ),
        ty::PORT | ty::LAUNCH | ty::TASK | ty::TRACE | ty::CONSOLE => false,
        _ => true,
    }
}

/// The last revoke of each table's Domain that its budget did not finish, as
/// the epoch that confirms it; 0 none.
static OWED_EPOCH: [core::sync::atomic::AtomicU64; MAX_TASKS] = [const { core::sync::atomic::AtomicU64::new(0) }; MAX_TASKS];

/// Sweep until epoch `target` is confirmed, and wait until nothing acts that was below `name` ([`below::acts`]). The sweep that confirms
/// it may belong to another hart, so this helps (owes and runs a sweep) instead of waiting for it. What another ends, a call, a close or
/// an unmap, it sleeps for. `false` after [`CONFIRM_WAIT_NS`] on the registered clock (without one, after [`CONFIRM_PASSES`] passes,
/// none of them asleep).
fn confirm(target: u64, name: u64) -> bool {
    let start = crate::cap::clock_ns();
    let mut previous = start;
    let mut stagnant = 0;
    while stagnant < CONFIRM_PASSES {
        let seen = ending::overs();
        let swept = crate::cap::swept_epoch() >= target;
        let busy = if swept { below::acts(name) } else { HOOKS_INFLIGHT.load(Ordering::Acquire) != 0 };
        if !busy {
            if swept {
                return true;
            }
            crate::cap::sweep_owed();
        }
        sweep();
        let now = crate::cap::clock_ns();
        let waited = if start == u64::MAX { 0 } else { now.saturating_sub(start) };
        if waited >= CONFIRM_WAIT_NS {
            break;
        }
        if busy && start != u64::MAX {
            ending::wait_past(seen, CONFIRM_WAIT_NS - waited);
        }
        stagnant = if now > previous { 0 } else { stagnant + 1 };
        previous = previous.max(now);
        core::hint::spin_loop();
    }
    crate::cap::swept_epoch() >= target && !below::acts(name)
}

/// [`revoke_derived`] for a task: the copies resolve nothing from here on, and
/// what the kernel holds for them ends before it returns.
///
/// When a copy may have a mapping, a lease, an open file or socket, an open port or a binding
/// ([`outlives_refusal`]) it returns once every hook the revoke owes has run,
/// on any hart, or `Unconfirmed`: the revoke stays done and the new handle
/// comes back inside the error. When it has none, the slots the copies still
/// take are all that is left: the caller frees what `CAP_SWEEP_BUDGET` slots
/// hold and the sweeping task the rest. A Domain whose last revoke left such a
/// rest pays for it before it starts another, so no Domain keeps the others'
/// uses walking their chains by revoking in a loop.
///
/// Canaries: `sweep-mapped-deferred-canary`: no wait.
pub fn revoke_confirmed(tid: u32, handle: CapHandle) -> Result<CapHandle, RevokeError> {
    revoke_within(tid, handle, azos_limits::CAP_SWEEP_BUDGET as u32)
}

/// [`revoke_confirmed`] with its budget.
#[doc(hidden)]
pub fn revoke_within(tid: u32, handle: CapHandle, budget: u32) -> Result<CapHandle, RevokeError> {
    let (idx, key) = slot_owner(tid).ok_or(RevokeError::Cap(CapError::Stale))?;
    let owed = OWED_EPOCH[idx].swap(0, Ordering::Relaxed);
    if owed > crate::cap::swept_epoch() {
        let _ = confirm(owed, 0);
    }
    let named = with_table(tid, |t| t.peek_stored(handle)).flatten();
    let new = revoke_derived(tid, handle).map_err(RevokeError::Cap)?;
    if cfg!(feature = "sweep-mapped-deferred-canary") {
        return Ok(new);
    }
    let target = crate::cap::sweep_epoch();
    if sweeper_set() && named.is_some_and(|(kind, perms, _)| !outlives_refusal(kind, perms)) {
        if let Some(mut s) = Sweep::begin() {
            s.step(budget);
        }
        if crate::cap::swept_epoch() < target {
            OWED_EPOCH[idx].store(target, Ordering::Relaxed);
            notices();
        }
        return Ok(new);
    }
    if confirm(target, wref(key, new)) {
        return Ok(new);
    }
    // Asked again on the new handle, whatever was swept until then: what is below it keeps its name.
    if crate::cap::swept_epoch() < target {
        OWED_EPOCH[idx].store(target, Ordering::Relaxed);
    }
    Err(RevokeError::Unconfirmed(new))
}

/// Does the Domain `key` hold a capability of `kind` over `resource` that `tid`'s `handle` is above, so that its revoke reaches it?
/// Asked before the revoke, to warn only those it takes from. The chains are walked after the table lock: a copy made meanwhile
/// may be missed, and its holder is then not warned.
pub fn held_below(tid: u32, handle: CapHandle, key: u32, kind: crate::cap::CapType, resource: u32) -> bool {
    let Some((_, owner)) = slot_owner(tid) else { return false };
    let top = wref(owner, handle);
    let idx = azos_sched::domain::index(key);
    if idx >= MAX_TASKS || !still_owned(idx, key) {
        return false;
    }
    let mut held = [0u64; 8];
    let mut n = 0;
    {
        let table = CAP_TABLES[idx].lock();
        if !still_owned(idx, key) {
            return false;
        }
        for h in table.handles_where(kind, |r, _, _| r == resource).take(held.len()) {
            held[n] = wref(key, h);
            n += 1;
        }
    }
    held[..n].iter().any(|&c| {
        let mut r = c;
        for _ in 0..=crate::cap::WARRANT_DEPTH_MAX {
            match warrant_step(r) {
                Some(p) if p == top => return true,
                Some(p) if p != 0 => r = p,
                _ => return false,
            }
        }
        false
    })
}

/// Mint, in `tid`'s table, the lease of a shared mapping made from the file capability `handle`
/// (`CapTable::derive_lease`). Runs no sweep, so it may run under a Domain's `mm_lock`.
pub fn derive_lease(tid: u32, handle: CapHandle, group: u32) -> Result<(CapHandle, u64), CapError> {
    loop {
        let Some((idx, owner)) = slot_owner(tid) else { return Err(CapError::Stale) };
        let table = CAP_TABLES[idx].lock();
        if !still_owned(idx, owner) {
            continue;
        }
        return table.derive_lease(owner, handle, group);
    }
}

/// Mint, in `to`'s table, a lease for the group `group` out of the one `from`'s table holds: a sibling
/// that hangs where the original hangs, or, with `file` the capability `from` made the group from,
/// under that capability's parent, so a revoke of an ancestor reaches it after `from` is gone.
/// Runs no sweep. `Revoked` when the warrant it hangs under was revoked meanwhile (nothing is left in `to`).
#[cfg(any(test, feature = "personality-linux", feature = "personality-foreign"))]
pub fn copy_lease(from: u32, to: u32, group: u32, file: Option<CapHandle>) -> Result<(), CapError> {
    let w = loop {
        let Some((idx, owner)) = slot_owner(from) else { return Err(CapError::Stale) };
        let table = CAP_TABLES[idx].lock();
        if still_owned(idx, owner) {
            let w = table.lease_warrant(owner, group, file)?;
            table.child_leaves(w.parent);
            break w;
        }
    };
    let h = loop {
        let Some((idx, owner)) = slot_owner(to) else { return Err(CapError::Stale) };
        let table = CAP_TABLES[idx].lock();
        if still_owned(idx, owner) {
            break table.mint_lease(w, group)?;
        }
    };
    if w.parent != 0 && warrant_step(w.parent).is_none() {
        close_lease(to, h);
        return Err(CapError::Revoked);
    }
    Ok(())
}

/// Free the lease `handle` names, which the caller is giving up: no hook, no sweep.
pub fn close_lease(tid: u32, handle: CapHandle) {
    close_lease_when(tid, handle, |_| true);
}

/// [`close_lease`], if `still` says so of the table under its lock.
pub(crate) fn close_lease_when(tid: u32, handle: CapHandle, still: impl Fn(&CapTable) -> bool) {
    let Some((idx, owner)) = slot_owner(tid) else { return };
    let table = CAP_TABLES[idx].lock();
    let lease = table.peek_stored(handle).is_some_and(|(k, _, _)| k == crate::cap::ty::FILE_MAP);
    if still_owned(idx, owner) && lease && still(&table) {
        table.close_lease_raw(handle);
    }
}

/// Give back an expired group's slot after its translations have been removed.
pub fn close_expired_lease(owner: u32, handle: CapHandle, group: u32) {
    let idx = azos_sched::domain::index(owner);
    let Some(cell) = CAP_TABLES.get(idx) else { return };
    let table = cell.lock();
    if still_owned(idx, owner) && table.peek_stored(handle).is_some_and(|(k, _, r)| k == crate::cap::ty::FILE_MAP && r == group) {
        table.close_lease_raw(handle);
    }
}

/// Wipe the whole table. Called from task exit while the pool slot is still
/// `TASK_VALID`: the exit hook runs before the task is `Zombie`, and
/// `do_schedule` frees the slot. Moved after that, this is a silent no-op
/// and a slot that is never reused keeps a dead task's caps. A thread's
/// exit does not wipe a shared domain table.
///
/// The Domain is closed even if it has no table here: one who hands it a capability later is refused ([`claim_table`]), and one who
/// did before has it wiped with the rest.
pub fn reset(tid: u32) {
    // A domain's table is wiped when its last member exits, never by a
    // thread's exit.
    if azos_sched::domain_shared(tid) {
        #[cfg(feature = "driver-swap")]
        crate::cap::told::close_own(tid);
        return;
    }
    let _ = slot_for(tid);
    let key = domain_key_of(tid);
    // Before the table's lock, which is a leaf to the lock of the Domains.
    let withdraw = azos_sched::domain::close_out(key);
    let idx = azos_sched::domain::index(key);
    if key == azos_sched::domain::NONE || idx >= MAX_TASKS || !CAP_TABLES.make(idx) {
        return;
    }
    let table = CAP_TABLES[idx].lock();
    if !still_owned(idx, key) {
        return;
    }
    withdraw::wipe(key, &table, withdraw);
    MSI_BOUND[idx].store(false, Ordering::Release);
    cap_event(CapEvent::Wiped { slot: idx });
    forget_mask_of(idx);
    // Release the claim so the next domain registers cleanly.
    OWNER[idx].store(NO_OWNER, Ordering::Release);
    drop(table);
    // Send capabilities went with the table: an endpoint left with none tells its server.
    notices();
}

/// Run `f` on `tid`'s table under its lock. A write may leave a notice;
/// it is posted after the lock is released.
pub fn with_table<R>(tid: u32, f: impl FnOnce(&CapTable) -> R) -> Option<R> {
    with_table_at(tid, |_| {}, f)
}

/// [`with_table`], calling `at` in each step it passes.
#[doc(hidden)]
#[inline(always)]
pub fn with_table_at<R>(tid: u32, mut at: impl FnMut(TableStep), f: impl FnOnce(&CapTable) -> R) -> Option<R> {
    let (idx, owner) = slot_owner_at(tid, &mut at)?;
    at(TableStep::Claimed);
    let table = CAP_TABLES[idx].lock();
    // `tid` ended meanwhile, and its table is another process's.
    if !still_owned(idx, owner) && !cfg!(feature = "claim-from-live-canary") {
        return None;
    }
    let r = f(&table);
    drop(table);
    notices();
    Some(r)
}

/// Move one capability from `from_tid` into `to_tid`. The sender's entry is
/// removed in the same step the receiver's is installed.
///
/// `TRANSFER` is required to move to a different task, refused before either
/// table is touched. A fork-minted `Cap<Endpoint>` is `WRITE` only, so the
/// child can reach its parent and nobody further. `DUP` is not asked: a move
/// copies nothing. A self-move (one table slot) is not a transfer.
///
/// `rights`: `None` keeps the sender's; `Some(p)` must be a subset, refused
/// rather than masked. `None` exists so the syscall path need not peek first.
/// The returned handle is a fresh generation in the receiver's table. A
/// [`MoveHook`] refusal puts the capability back under a fresh handle.
///
/// Two table locks, by slot index, lowest first. No pool lock while both are
/// held (the nesting elsewhere is table then pool). The same-slot case is
/// branched before the acquire: one non-reentrant spinlock taken twice hangs
/// the hart. The receiver's free slot is checked before the sender is touched.
pub fn move_cap(
    from_tid: u32,
    to_tid: u32,
    handle: CapHandle,
    rights: Option<CapPerms>,
) -> Result<CapHandle, CapError> {
    loop {
        if let Some(r) = move_cap_once(from_tid, to_tid, handle, rights) {
            // A move that lowered `RW` to `WRITE`, or took `WRITE` away, changed
            // an endpoint's count of send capabilities.
            notices();
            return match r {
                Ok((h, Some((kind, resource)))) => match run_move_hook(&[(kind, resource)], from_tid, to_tid, false) {
                    Ok(()) => Ok(h),
                    Err(e) => {
                        undo_moved(from_tid, to_tid, &[CapXfer::new(handle, false)], &[h], &mut [], false);
                        Err(e)
                    }
                },
                Ok((h, None)) => Ok(h),
                Err(e) => Err(e),
            };
        }
    }
}

/// One attempt of [`move_cap`]: `None` when a table it resolved was handed
/// to another slot before it was locked: resolve again.
fn move_cap_once(
    from_tid: u32,
    to_tid: u32,
    handle: CapHandle,
    rights: Option<CapPerms>,
) -> Option<Result<(CapHandle, Option<(crate::cap::CapType, u32)>), CapError>> {
    let Some((from_idx, from_owner)) = slot_owner(from_tid) else { return Some(Err(CapError::Stale)) };
    let Some((to_idx, to_owner)) = slot_owner(to_tid) else { return Some(Err(CapError::Stale)) };

    // (3) Same table: one lock, or this deadlocks on itself. Taking the
    // capability out and putting it straight back would also churn a
    // generation for nothing, so the whole move is a no-op that still has to
    // validate the handle and the rights — otherwise a self-move would be the
    // one path that accepts a stale handle or a rights escalation.
    if from_idx == to_idx {
        let table = CAP_TABLES[from_idx].lock();
        if !still_owned(from_idx, from_owner) {
            return None;
        }
        let Some((_, perms, _)) = table.peek_raw(handle) else { return Some(Err(CapError::Stale)) };
        if let Some(want) = rights {
            if !perms.contains(want) {
                return Some(Err(CapError::MissingPerms));
            }
        }
        return Some(Ok((handle, None)));
    }

    // (1) Ordered acquire: lowest slot index first, whichever way the
    // capability is travelling.
    let (lo, hi) = if from_idx < to_idx { (from_idx, to_idx) } else { (to_idx, from_idx) };
    let lo_tab = CAP_TABLES[lo].lock();
    let hi_tab = CAP_TABLES[hi].lock();
    if !still_owned(from_idx, from_owner) || !still_owned(to_idx, to_owner) {
        return None;
    }
    let (sender, receiver) = if from_idx == lo {
        (&*lo_tab, &*hi_tab)
    } else {
        (&*hi_tab, &*lo_tab)
    };
    Some(move_locked(sender, receiver, (from_idx, from_owner), (to_idx, to_owner), to_tid, handle, rights))
}

/// Tell the hook a capability moved from `from`'s table into `to`'s, with
/// `perms` there and `granted` here. A move that drops `READ` is, for a port
/// binding, the revoke of the capability the binding was made through (every
/// bind takes `READ`): the arriving capability could not have made it.
fn moved_event(from: usize, to: usize, kind: crate::cap::CapType, perms: CapPerms, granted: CapPerms, resource: u32) {
    if perms.contains(CapPerms::READ) && !granted.contains(CapPerms::READ) {
        cap_event(CapEvent::Revoked { slot: from, kind, perms, resource });
    } else {
        cap_event(CapEvent::Moved { from, to, kind, perms: granted, resource });
    }
}

/// Tables whose domain has a message-signalled binding, by table index: set
/// when a slot is bound ([`note_msi_bound`]), cleared when the table is wiped
/// or the domain execs into another row ([`forget_msi_bound`]). The binding
/// outlives the slot's capability (a task can drop it, or an exec drops every
/// capability), so the capability alone does not say a domain still drives
/// the slot.
static MSI_BOUND: [core::sync::atomic::AtomicBool; MAX_TASKS] = [const { core::sync::atomic::AtomicBool::new(false) }; MAX_TASKS];

/// The domain of `tid` bound a message-signalled slot.
pub fn note_msi_bound(tid: u32) {
    if let Some(i) = slot_for(tid) {
        MSI_BOUND[i].store(true, Ordering::Release);
    }
}

/// The domain of `tid` holds no message-signalled binding any more (they were
/// all released).
pub fn forget_msi_bound(tid: u32) {
    if let Some(i) = slot_for(tid) {
        MSI_BOUND[i].store(false, Ordering::Release);
    }
}

/// A device's registers or ports arriving in a table that holds a
/// message-signalled slot: the slot's kept vector would then serve a device
/// the topology never tied to it. Refused, and recorded (`msi-vector`;
/// the vector word holds the resource, the subject is the receiving task).
fn arrives_beside_msi_slot(receiver: &CapTable, to_idx: usize, to_tid: u32, kind: crate::cap::CapType, resource: u32) -> bool {
    use azos_abi::cap::{retired_resource::IRQ_MSI_LINE, ty};
    if (kind != ty::MMIO && kind != ty::IOPORT) || cfg!(feature = "msi-arrival-canary") {
        return false;
    }
    let beside = receiver.holds_kind_where(ty::IRQ, CapPerms::NONE, |r| r & crate::cap::objref::IRQ_MESSAGE == IRQ_MSI_LINE)
        || (MSI_BOUND[to_idx].load(Ordering::Acquire) && !cfg!(feature = "msi-bound-canary"));
    if beside {
        numbers::record_msi_vector(Verdict::Refuse, to_tid, resource, 0, numbers::MsiWhy::BesideSlot);
    }
    beside
}

/// The move itself, both tables locked and still their owners'.
fn move_locked(
    sender: &CapTable,
    receiver: &CapTable,
    (from_idx, sender_key): (usize, u32),
    (to_idx, receiver_key): (usize, u32),
    to_tid: u32,
    handle: CapHandle,
    rights: Option<CapPerms>,
) -> Result<(CapHandle, Option<(crate::cap::CapType, u32)>), CapError> {
    let (kind, perms, resource) = sender.peek_raw(handle).ok_or(CapError::Stale)?;
    if crate::cap::objref::being_swept(kind, resource) {
        return Err(CapError::Stale);
    }
    // A capability past its deadline, or whose ancestor was revoked, moves no further.
    if sender.is_void(handle) {
        return Err(CapError::Revoked);
    }
    // A mapping stands on this capability: it does not move.
    if sender.has_leases(handle) {
        return Err(CapError::MissingPerms);
    }
    // The badge travels with the capability, and so does its place in the
    // warrant tree: the parent it was derived from stays its parent.
    let ext = sender.ext_of(handle).ok_or(CapError::Stale)?;
    let warrant = sender.warrant_of(handle).ok_or(CapError::Stale)?;
    // `TRANSFER` gates the move to a different task: checked before
    // anything is touched, same as the free-slot check below.
    if !perms.contains(crate::cap::CapPerms::TRANSFER) {
        return Err(CapError::MissingPerms);
    }
    if arrives_beside_msi_slot(receiver, to_idx, to_tid, kind, resource) {
        return Err(CapError::MissingPerms);
    }
    // Kept or lowered, never raised.
    let (granted, mut warrant) = narrow_warrant(perms, &warrant, &DeriveSpec { rights, ..DeriveSpec::SAME })?;
    // Refuse before the sender loses anything: a slot, and a caveat block if
    // the capability carries caveats.
    if !receiver.has_room(&warrant.caveats) {
        return Err(CapError::NoSpace);
    }

    let source = sender.move_source(handle)?;
    let kids = sender.has_children(handle);
    source.refresh(&mut warrant.caveats);
    let Some(moved) = receiver.grant_warranted(kind, granted, resource, ext, warrant) else {
        source.restore(&warrant.caveats);
        return Err(CapError::NoSpace);
    };
    take_out(source, sender_key, kids, receiver_key, receiver, moved);
    // Both locks still held: a revoke of the moved capability in the
    // receiver's table cannot run before its bindings follow it there.
    moved_event(from_idx, to_idx, kind, perms, granted, resource);
    Ok((moved, Some((kind, resource))))
}

/// Take the capability `handle` out of `sender`, where it was just granted at
/// `moved` in `receiver` (the domain `to_key`): a MOVE. What was derived from
/// it (`kids`) follows the capability: it hangs under the new slot, which is
/// marked as having children, so that revoking the capability where it is now
/// still reaches them. The row goes in while the sender's slot is alive and
/// takes effect once it is gone ([`crate::cap::forward_push`]). Both tables are
/// locked from the source check until the move completes.
fn take_out(
    source: crate::cap::MoveSource<'_>,
    from_key: u32,
    kids: bool,
    to_key: u32,
    receiver: &CapTable,
    moved: CapHandle,
) {
    let from = wref(from_key, source.handle);
    let listed = source.lists();
    source.leaves();
    let handed = kids && {
        receiver.note_child(moved);
        let pushed = crate::cap::forward_push(from, wref(to_key, moved));
        if !pushed {
            crate::cap::forward_full_record(from_key, from, wref(to_key, moved));
            if listed {
                below::unhanded(from, wref(to_key, moved));
            }
        }
        pushed
    };
    source.remove();
    if listed {
        below::moved(from, wref(to_key, moved));
    }
    if kids {
        if handed {
            crate::cap::forward_commit(from);
        } else {
            crate::cap::forward_refused();
        }
    }
}

/// Delete by kind-erased handle. Returns whether a slot was cleared.
/// Used when a moved capability will never be delivered and its sender is
/// gone. A copy made from it stays; one that never reached a receiver has none.
/// The open file or socket that moved with it ends too ([`ending`]): it is `tid`'s, which knows no name for it.
pub fn delete_moved(tid: u32, handle: CapHandle) -> bool {
    let (idx, owner) = match slot_owner(tid) {
        Some(i) => i,
        None => return false,
    };
    let table = CAP_TABLES[idx].lock();
    let held = table.peek_stored(handle);
    let parent = table.warrant_of(handle).map_or(0, |w| w.parent);
    let mut swept = SweptSet::<1>::new();
    swept.open();
    let cleared = table.delete_lost(handle);
    if let (true, Some((kind, perms, resource))) = (cleared, held) {
        cap_event(CapEvent::Revoked { slot: idx, kind, perms, resource });
        azos_decision::record(Rule::CapRevoke, Verdict::Deny, owner, [wref(owner, handle), parent, numbers::Revoked::Asked.code()]);
        swept.push(kind, resource);
        swept.note_held(&table);
    }
    drop(table);
    swept.run(owner);
    drop(swept);
    notices();
    end_soon();
    cleared
}

/// What [`close`] let go: the slot's rights and resource, and whether it was
/// the table's last `READ` capability to that object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Closed {
    pub perms: crate::cap::CapPerms,
    pub resource: u32,
    pub last_read: bool,
}

/// Delete `handle` if it is live and of `kind`. A copy stays. The last `READ`
/// on the object is told as [`CapEvent::Revoked`], so a binding through it
/// goes with it. The generation is compared, so a late close of a reused slot
/// is refused. Canary `cap-close-no-event-canary`: no event, the bindings stay.
/// Canary `cap-close-no-gen-canary`: the close names the slot, whoever holds it now.
///
/// A `Cap<Shm>` takes along what the capabilities left do not cover ([`SweptHook`]), counted in flight before its slot
/// goes. So a mapping never outlives the last capability that names its object, and a later revoke, which finds
/// capabilities, owes nothing for a closed one.
/// Canary `cap-close-mapping-kept-canary`: the hook is not told, and the mapping stays where no revoke finds it.
pub fn close(tid: u32, handle: CapHandle, kind: crate::cap::CapType) -> Option<Closed> {
    close_when(tid, handle, kind, |_| true)
}

/// [`close`], if `still` says so of the table under its lock.
pub(crate) fn close_when(tid: u32, handle: CapHandle, kind: crate::cap::CapType, still: impl Fn(&CapTable) -> bool) -> Option<Closed> {
    let (idx, owner, table) = loop {
        let (idx, owner) = slot_owner(tid)?;
        let table = CAP_TABLES[idx].lock();
        if still_owned(idx, owner) {
            break (idx, owner, table);
        }
    };
    let mut swept = SweptSet::<1>::new();
    #[cfg(feature = "cap-close-no-gen-canary")]
    let handle = table.at_current_generation(handle);
    let (k, perms, resource) = table.peek_stored(handle)?;
    if k != kind || !still(&table) {
        return None;
    }
    let object = kind == crate::cap::ty::SHM && !cfg!(feature = "cap-close-mapping-kept-canary");
    if object {
        swept.open();
    }
    if !table.delete_raw(handle) {
        return None;
    }
    if object {
        swept.push(kind, resource);
        swept.note_held(&table);
    }
    let read = crate::cap::CapPerms::READ;
    let last_read = perms.contains(read) && !table.holds_ref(kind, resource, read);
    if last_read && !cfg!(feature = "cap-close-no-event-canary") {
        cap_event(CapEvent::Revoked { slot: idx, kind, perms, resource });
    }
    drop(table);
    swept.run(owner);
    drop(swept);
    notices();
    Some(Closed { perms, resource, last_read })
}

/// Does `names` say so of any table? It is told which one is `tid`'s. One table lock at a time, and the tables are gone through twice: a
/// capability that moves meanwhile to one already asked is met there.
#[cfg(feature = "driver-swap")]
pub(crate) fn named_besides(tid: u32, names: impl Fn(&CapTable, bool) -> bool) -> bool {
    let own = slot_owner(tid).map(|(idx, _)| idx);
    (0..2).any(|_| CAP_TABLES.made().any(|(i, table)| names(&table.lock(), own == Some(i))))
}

/// Revoke every capability of `kind` naming index `idx`, by table index.
/// Returns how many. A TID lookup would wipe a table it does not own, so
/// this touches no [`OWNER`] claim. One table lock at a time; the caller
/// holds no pool lock. Once per generation wrap of one pool slot.
pub fn revoke_index_in_every_table(kind: crate::cap::CapType, idx: u32) -> usize {
    revoke_index_between(kind, idx, |_| {})
}

/// Take back, from every table, every I/O port capability that opens a port of `first..=last`; how many. Its holders' threads lose
/// the ports with it. None is granted meanwhile that [`grant_live`] did not ask about, and none moves.
pub fn revoke_ports(first: u16, last: u16) -> usize {
    revoke_range(crate::cap::ty::IOPORT, |r| azos_abi::cap::ioport_bounds(r).is_some_and(|(f, l)| f <= last && first <= l))
}

/// [`revoke_ports`] of the interrupt line `line`: the seeds of a wired one and what acknowledges a binding of it, or the
/// capabilities of a slot.
pub fn revoke_line(line: u32) -> usize {
    revoke_range(crate::cap::ty::IRQ, |r| crate::cap::objref::names_line(r, line))
}

fn revoke_range(kind: crate::cap::CapType, takes: impl Fn(u32) -> bool) -> usize {
    let walks = crate::cap::objref::range_walks(kind).expect("a kind with range walks");
    // Before the first table lock: a move under a table the walk has released sees it.
    walks.fetch_add(1, Ordering::Relaxed);
    let mut revoked = 0;
    for (_, table) in CAP_TABLES.made() {
        revoked += table.lock().revoke_where(kind, &takes);
    }
    walks.fetch_sub(1, Ordering::Release);
    if revoked != 0 {
        notices();
    }
    revoked
}

/// Tell `held` the resource of every capability of `kind`, in the table of any Domain. One table lock at a time and no other of the
/// caller's: one minted or moved meanwhile can be missed.
pub fn each_resource_held(kind: crate::cap::CapType, mut held: impl FnMut(u32)) {
    for (_, cell) in CAP_TABLES.made() {
        let table = cell.lock();
        table.lookup_where(kind, |resource, _, _| {
            held(resource);
            false
        });
    }
    notices();
}

/// Revoke every binding capability of wired line `line` before one of its generations is issued again.
pub fn sweep_irq_line(line: u32) {
    assert!(line < 1 << crate::cap::objref::IRQ_LINE_BITS);
    revoke_index_in_every_table(crate::cap::ty::IRQ, line);
}

/// [`revoke_index_in_every_table`], calling `between` after each table with no lock held.
#[doc(hidden)]
pub fn revoke_index_between(kind: crate::cap::CapType, idx: u32, mut between: impl FnMut(usize)) -> usize {
    let mark = crate::cap::objref::sweep_mark(kind, idx);
    if let Some((w, bit)) = mark {
        w.fetch_or(bit, Ordering::Relaxed);
    }
    let mut revoked = 0;
    for (i, table) in CAP_TABLES.made() {
        revoked += table.lock().revoke_kind_at_index(kind, idx);
        between(i);
    }
    if let Some((w, bit)) = mark {
        w.fetch_and(!bit, Ordering::Release);
    }
    notices();
    revoked
}

/// Mint, in `tid`'s table, a badged copy of its unbadged endpoint capability
/// `handle`: a derive (`CapTable::mint_badged`'s rules), the copy a child of
/// the source in the warrant tree, so revoking the source revokes it.
pub fn mint_badged(tid: u32, handle: CapHandle, badge: u32, rights: CapPerms) -> Result<CapHandle, CapError> {
    mint_badged_until(tid, handle, badge, rights, 0)
}

/// [`mint_badged`] with a deadline for the copy (`CapTable::mint_badged_until`).
pub fn mint_badged_until(
    tid: u32,
    handle: CapHandle,
    badge: u32,
    rights: CapPerms,
    expiry_ns: u64,
) -> Result<CapHandle, CapError> {
    mint_badged_caveated(tid, handle, badge, rights, expiry_ns, &Caveats::NONE)
}

/// [`mint_badged_until`] with caveats for the copy
/// (`CapTable::mint_badged_caveated`): they follow the source's and can only
/// narrow.
pub fn mint_badged_caveated(
    tid: u32,
    handle: CapHandle,
    badge: u32,
    rights: CapPerms,
    expiry_ns: u64,
    caveats: &Caveats,
) -> Result<CapHandle, CapError> {
    mint_badged_issued(tid, handle, badge, rights, expiry_ns, caveats, Stamp::NONE)
}

/// [`mint_badged_caveated`] with what the issuer stamps on the copy: a
/// declassification warrant for label bits, the server's word that it takes
/// files (`CapTable::mint_badged_issued`). The rule for who may ask is
/// `endpoint::mint_badged_issued`'s.
pub fn mint_badged_issued(
    tid: u32,
    handle: CapHandle,
    badge: u32,
    rights: CapPerms,
    expiry_ns: u64,
    caveats: &Caveats,
    stamp: Stamp,
) -> Result<CapHandle, CapError> {
    loop {
        let Some((idx, owner)) = slot_owner(tid) else { return Err(CapError::Stale) };
        let table = CAP_TABLES[idx].lock();
        if !still_owned(idx, owner) {
            continue;
        }
        let r = table.mint_badged_issued(owner, handle, badge, rights, expiry_ns, caveats, stamp);
        if let Ok(h) = r {
            if let Some(w) = table.warrant_of(h) {
                azos_decision::record(Rule::CapDerive, Verdict::Admit, owner, [wref(owner, h), w.parent, w.expiry_ns]);
            }
        }
        drop(table);
        notices();
        return r;
    }
}

/// Mint, in `tid`'s table, a narrower copy of its capability `handle`
/// (`CapTable::derive_copy`'s rules), recorded as a derive. `names`: of an open file, the copy's descriptor, a duplicate of the source's.
pub fn derive_copy(
    tid: u32, handle: CapHandle, rights: CapPerms, expiry_ns: u64, caveats: &Caveats, names: Option<u32>,
) -> Result<CapHandle, CapError> {
    loop {
        let Some((idx, owner)) = slot_owner(tid) else { return Err(CapError::Stale) };
        let table = CAP_TABLES[idx].lock();
        if !still_owned(idx, owner) {
            continue;
        }
        let r = table.derive_copy(owner, handle, rights, expiry_ns, caveats, names);
        if let Ok(h) = r {
            if let Some(w) = table.warrant_of(h) {
                azos_decision::record(Rule::CapDerive, Verdict::Admit, owner, [wref(owner, h), w.parent, w.expiry_ns]);
            }
        }
        drop(table);
        notices();
        return r;
    }
}

/// Mint, in `tid`'s table, the capability for the subtree `resource` of its
/// tree capability `handle` (`CapTable::mint_subtree`'s rules): a derive, the
/// copy a child of the source in the warrant tree.
pub fn mint_subtree(tid: u32, handle: CapHandle, resource: u32, rights: DirRights) -> Result<CapHandle, CapError> {
    loop {
        let Some((idx, owner)) = slot_owner(tid) else { return Err(CapError::Stale) };
        let table = CAP_TABLES[idx].lock();
        if !still_owned(idx, owner) {
            continue;
        }
        let r = table.mint_subtree(owner, handle, resource, rights);
        if let Ok(h) = r {
            if let Some(w) = table.warrant_of(h) {
                azos_decision::record(Rule::CapDerive, Verdict::Admit, owner, [wref(owner, h), w.parent, w.expiry_ns]);
            }
        }
        drop(table);
        notices();
        return r;
    }
}

/// Does `handle` of `tid` name a directory its topology row granted, not one that was minted or lent? A handle that is gone does not.
pub fn is_granted_tree(tid: u32, handle: CapHandle) -> bool {
    with_table(tid, |t| t.peek_raw(handle))
        .flatten()
        .is_some_and(|(_, _, r)| crate::file_cap::is_tree_resource(r) && !crate::file_cap::is_minted_resource(r))
}

/// Revoke everything derived from `handle` and keep the capability. The slot
/// is cleared and granted again at the next generation, so warrants naming
/// the old one dangle and the sweep revokes them. `NoSpace` when the freed
/// slot is parked and no other is free: nothing is revoked, the capability
/// stays. Canary `revoke-parks-loses-cap-canary`: that check is skipped.
/// It does not wait for another hart's sweep: a caller whose subtree may hold
/// a mapping uses [`revoke_confirmed`].
pub fn revoke_derived(tid: u32, handle: CapHandle) -> Result<CapHandle, CapError> {
    loop {
        let Some((idx, owner)) = slot_owner(tid) else { return Err(CapError::Stale) };
        let table = CAP_TABLES[idx].lock();
        if !still_owned(idx, owner) {
            continue;
        }
        let r = (|| {
            let (kind, perms, resource) = table.peek_stored(handle).ok_or(CapError::Stale)?;
            if kind == crate::cap::ty::FILE_MAP {
                return Err(CapError::WrongKind);
            }
            if table.is_void(handle) {
                return Err(CapError::Revoked);
            }
            let ext = table.ext_of(handle).ok_or(CapError::Stale)?;
            let mut warrant = table.warrant_of(handle).ok_or(CapError::Stale)?;
            // Parked at the last generation, and no other free slot: the grant
            // below would fail and the caller would lose the capability.
            // Canary `revoke-parks-loses-cap-canary`: not asked.
            if handle.generation() == u32::from(CapHandle::MAX_GENERATION)
                && !table.has_free_slot()
                && !cfg!(feature = "revoke-parks-loses-cap-canary")
            {
                return Err(CapError::NoSpace);
            }
            // A folder ends with its last handle, and between these two it can have none.
            // Canary (mutant `revoked-folder-ends`): it is not held meanwhile.
            let folder = (kind == crate::cap::ty::FILE).then_some(resource);
            // Uses that take no lock go on until the slot is cleared: one that comes now finds nothing left.
            table.move_source(handle)?.refresh(&mut warrant.caveats);
            #[cfg(test)]
            crate::cap::between_loads::run_held();
            folder.inspect(|&r| crate::file_cap::tree_delta(r, 1));
            crate::cap::message_refs::delta(kind, resource, 1);
            table.revoke_raw(handle);
            let new = table.grant_warranted(kind, perms, resource, ext, warrant);
            crate::cap::message_refs::delta(kind, resource, -1);
            folder.inspect(|&r| crate::file_cap::tree_delta(r, -1));
            let new = new.ok_or(CapError::NoSpace)?;
            if crate::cap::made::lists(kind) {
                below::renamed(wref(owner, handle), wref(owner, new));
            }
            Ok(new)
        })();
        drop(table);
        notices();
        return r;
    }
}

/// Number of occupied slots for the named task.
pub fn occupied(tid: u32) -> usize {
    match slot_for(tid) {
        Some(idx) => CAP_TABLES[idx].lock().occupied(),
        None => 0,
    }
}

/// Occupied slots at a raw table index, bypassing TID validity. Diagnostics
/// only. `occupied(tid)` reads 0 as soon as the slot is freed, whether or
/// not [`reset`] ran, so it cannot prove the exit hook revoked anything.
pub fn occupied_at_slot(idx: usize) -> usize {
    CAP_TABLES.get(idx).map_or(0, |c| c.lock().occupied())
}

/// Kconfig `IPC_MSG_MAX_CAPS`: capabilities one message may carry.
pub const MSG_MAX_CAPS: usize = azos_limits::IPC_MSG_MAX_CAPS as usize;
const _: () = assert!(
    MSG_MAX_CAPS <= azos_abi::ipc_msg::MSG_CAPS_MAX
        && azos_limits::IPC_MSG_INLINE_WORDS as usize <= azos_abi::ipc_msg::MSG_WORDS_MAX,
    "Kconfig IPC_MSG_MAX_CAPS / IPC_MSG_INLINE_WORDS past the descriptor's ABI ceilings"
);

/// One capability of a message descriptor, as the kernel takes it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CapXfer {
    /// The sender's handle.
    pub handle: CapHandle,
    /// `false`: MOVE (the sender's handle goes stale). `true`: DUP.
    pub dup: bool,
    /// What the receiver gets: `None` the sender's rights, `Some(r)` a
    /// subset of them (never more).
    pub rights: Option<CapPerms>,
    /// Of a directory, the classes the receiver gets, none beyond the sender's; it then says the rights too. `None` keeps them.
    pub dir: Option<DirRights>,
    /// Deadline for the receiver's copy, monotonic ns. `0` keeps the sender's.
    /// Never later than the sender's.
    pub expiry_ns: u64,
    /// Caveats added to the receiver's copy, after the sender's, which it
    /// keeps whole. Passed as `NONE` by the syscall path.
    pub caveats: Caveats,
    /// The receiver asked for it: a reply inside the count its call declared ([`reply_fits`]). A memory object is taken for the
    /// receiver at once, in its accounts.
    pub asked: bool,
}

impl CapXfer {
    /// A transfer of `handle` with the sender's rights, deadline and
    /// caveats, and nothing added.
    pub const fn new(handle: CapHandle, dup: bool) -> Self {
        CapXfer { handle, dup, rights: None, dir: None, expiry_ns: 0, caveats: Caveats::NONE, asked: false }
    }
}

/// Transfer every capability `xs` names from `from_tid` to `to_tid`, or none.
/// Handles land in `out[..xs.len()]`, in order.
///
/// Checked under both locks before the sender loses anything: each handle
/// live, `TRANSFER` on every entry and `DUP` on a DUP entry, rights a subset,
/// no slot named twice, a free receiver slot per entry. The badge travels;
/// the parent link does not (it is table-local).
///
/// A receiver-caused refusal (table or caveat blocks full, a transfer beside
/// an MSI slot) never touches the sender. Any other refusal, without `keep`,
/// consumes the live MOVE entries, so a failed send cannot leave the sender
/// holding authority it meant to give away; with `keep` the sender is
/// untouched. A [`MoveHook`] refusal also leaves every sender slot intact. A
/// consumed `Cap<Shm>` reaches [`SweptHook`]. The same task, or more than
/// [`MSG_MAX_CAPS`] entries, is
/// `MissingPerms` with nothing consumed. A `Cap<File>` that is a descriptor takes its label with it
/// ([`LabelSet`]): the receiver's descriptor quota and liveness refuse the transfer before any table is
/// locked, as a receiver's refusal, and the label comes back when the transfer does not land.
pub fn move_caps(
    from_tid: u32,
    to_tid: u32,
    xs: &[CapXfer],
    keep: bool,
    out: &mut [CapHandle],
) -> Result<usize, CapError> {
    if xs.len() > MSG_MAX_CAPS || out.len() < xs.len() {
        return Err(CapError::MissingPerms);
    }
    if xs.is_empty() {
        return Ok(0);
    }
    let labels = LabelSet::reserve(from_tid, to_tid, xs, MoveClaim::Reserve)?;
    let r = move_caps_tables(from_tid, to_tid, xs, keep, out, &labels);
    if r.is_err() {
        labels.release(from_tid, to_tid);
    }
    r
}

/// [`move_caps`] from the table locks on: the labels are reserved, and a refusal leaves their return to the caller.
fn move_caps_tables(
    from_tid: u32,
    to_tid: u32,
    xs: &[CapXfer],
    keep: bool,
    out: &mut [CapHandle],
    labels: &LabelSet,
) -> Result<usize, CapError> {
    let (r, swept, from_key) = with_both(from_tid, to_tid, |(sender, from), (receiver, to)| {
        let mut receiver_fault = false;
        let r = move_caps_locked(sender, receiver, from, to, (from_tid, to_tid), xs, out, true, Some(labels), &mut receiver_fault);
        let mut swept = SweptSet::<MSG_MAX_CAPS>::new();
        // Canary `cap-refusal-consumes-always-canary`: a receiver's refusal consumes too.
        let spare = receiver_fault && !cfg!(feature = "cap-refusal-consumes-always-canary");
        if r.is_err() && !keep && !spare {
            swept.open();
            for x in xs.iter().filter(|x| !x.dup) {
                if let Some((kind, perms, resource)) = sender.peek_stored(x.handle) {
                    // A socket stays open while a handle names it: its owner keeps both. So does a file.
                    if (kind.names_socket() && !cfg!(feature = "socket-refusal-consumes-canary"))
                        || carries_label(kind, resource)
                    {
                        continue;
                    }
                    // A mapping stands on this capability: a refused move leaves both.
                    if sender.has_leases(x.handle) {
                        continue;
                    }
                    if sender.delete_raw(x.handle) {
                        cap_event(CapEvent::Revoked { slot: from.0, kind, perms, resource });
                        swept.push(kind, resource);
                    }
                }
            }
            swept.note_held(sender);
        }
        (r, swept, from.1)
    })?;
    swept.run(from_key);
    drop(swept);
    notices();
    r
}

/// Refuse a message that names a capability no message may carry, before
/// anything moves. A `Cap<File>` descriptor moves (its owner label goes with it, [`LabelSet`]) only
/// when the receiver took files (`files_ok`: the endpoint a call goes through says so; a reply's caller took them
/// by declaring a count, [`reply_fits`]), and is never
/// copied: one task's exit closes it. A directory tree names no descriptor. A
/// capability that names a socket moves (the [`MoveClaimHook`] re-stamps it) but is not copied: a
/// socket has one owner. Canaries `file-message-transfer-canary` and
/// `socket-dup-message-canary`: each passes.
pub fn check_message_caps(from_tid: u32, xs: &[CapXfer], files_ok: bool) -> Result<(), CapError> {
    with_table(from_tid, |t| {
        let refused = |x: &CapXfer, kind: crate::cap::CapType, resource: u32| match kind {
            k if k == crate::cap::ty::FILE => {
                carries_label(k, resource) && (x.dup || !files_ok) && !cfg!(feature = "file-message-transfer-canary")
            }
            k if k.names_socket() => x.dup && !cfg!(feature = "socket-dup-message-canary"),
            _ => false,
        };
        match xs.iter().any(|x| t.peek_raw(x.handle).is_some_and(|(kind, _, r)| refused(x, kind, r))) {
            true => Err(CapError::MissingPerms),
            false => Ok(()),
        }
    })
    .unwrap_or(Err(CapError::Stale))
}

/// Whether a message sent through the endpoint capability `ep` may carry open files: its server said so when it minted
/// the capability ([`CapExt::FILES`]), or a topology grant did. `TRANSFER` says nothing of it: that right is the
/// holder's to lend the capability. Without Kconfig `CAP_SLOT_EXT` no slot carries the word and no server takes files.
/// Canary `file-push-unsolicited-canary`: every server did.
pub fn endpoint_takes_files(sender_tid: u32, ep: CapHandle) -> bool {
    cfg!(feature = "file-push-unsolicited-canary")
        || with_table(sender_tid, |t| match t.peek_raw(ep) {
            Some((kind, _, _)) if kind == crate::cap::ty::ENDPOINT => t.ext_of(ep).is_some_and(CapExt::takes_files),
            _ => false,
        })
        .unwrap_or(false)
}

/// Whether a reply of `n` capabilities fits what its caller declared taking (`MsgDesc::reply_caps`). Open files travel in a reply
/// only inside that count, so a server cannot fill the descriptors of a caller that asked for none. Canary
/// `reply-count-unchecked-canary`: any count fits.
pub fn reply_fits(declared: u8, n: usize) -> bool {
    n <= usize::from(declared) || cfg!(feature = "reply-count-unchecked-canary")
}

#[derive(Clone, Copy)]
struct Transfer<'a> {
    slot: crate::cap::CapSlot,
    perms: CapPerms,
    ext: CapExt,
    warrant: Warrant,
    source: Option<crate::cap::MoveSource<'a>>,
    dest: CapHandle,
    block: u8,
}

impl Transfer<'_> {
    const EMPTY: Self = Self {
        slot: crate::cap::CapSlot::EMPTY, perms: CapPerms::NONE, ext: CapExt::NONE,
        warrant: Warrant::ROOT, source: None, dest: azos_abi::cap::CAP_NULL, block: 0,
    };
}

/// What the receiver gets for entry `x` of a transfer out of the table of the
/// domain `from_key`: the slot's kind, resource and extension word, the rights
/// it gets and its warrant. A DUP entry derives a new link of the chain
/// ([`derive_warrant`]); a MOVE entry keeps the place it has
/// ([`narrow_warrant`]). Nothing is changed; any refusal is the transfer's.
fn xfer_plan<'a>(
    sender: &'a CapTable,
    from_key: u32,
    x: &CapXfer,
    need_transfer: bool,
) -> Result<Transfer<'a>, CapError> {
    let (kind, perms, resource) = sender.peek_raw(x.handle).ok_or(CapError::Stale)?;
    if kind == crate::cap::CapType::NULL || kind.is_reserved() {
        return Err(CapError::Stale);
    }
    if crate::cap::objref::being_swept(kind, resource) {
        return Err(CapError::Stale);
    }
    if sender.is_void(x.handle) {
        return Err(CapError::Revoked);
    }
    if !x.dup && sender.has_leases(x.handle) {
        return Err(CapError::MissingPerms);
    }
    // A socket and a region have one holder per Domain, and a move takes it along: the sender's other handle would name what it
    // has no more. A region goes in a DUP entry; the last handle on a socket goes in a MOVE.
    if need_transfer && !x.dup && (kind.names_socket() || kind == crate::cap::ty::SHM)
        && sender.held_beside(x.handle.slot() as usize, kind, resource)
    {
        return Err(CapError::MissingPerms);
    }
    // A task's transfer needs `TRANSFER` on every entry, and `DUP` as well on
    // a DUP entry (it makes a copy the sender keeps).
    let transfer = perms.contains(CapPerms::TRANSFER) || cfg!(feature = "move-without-transfer-canary");
    if need_transfer && (!transfer || (x.dup && !perms.contains(CapPerms::DUP))) {
        return Err(CapError::MissingPerms);
    }
    let sw = sender.warrant_of(x.handle).ok_or(CapError::Stale)?;
    let mut ext = sender.ext_of(x.handle).ok_or(CapError::Stale)?;
    let mut rights = x.rights;
    if let Some(held) = sender.dir_rights(x.handle) {
        // A directory goes to a child at its spawn, by the kernel's hand. No message carries one.
        if need_transfer {
            return Err(CapError::MissingPerms);
        }
        if let Some(dir) = x.dir {
            if !held.allows(dir) {
                return Err(CapError::MissingPerms);
            }
            ext.rights_hi = dir.above();
            rights = Some(dir.perms());
        }
    }
    let spec = DeriveSpec { rights, expiry_ns: x.expiry_ns, caveats: x.caveats };
    // A source without a mask holds classes 0..=9 only: a first mask may not name the per-kind ones.
    // Endpoint masks still carry legacy IDL method numbers.
    if kind != crate::cap::ty::ENDPOINT && sw.opens_class(&spec.caveats, false) {
        return Err(CapError::MissingPerms);
    }
    let (granted, w) = if x.dup {
        // A copy shares the quota out (`CapTable::split_quota_for_copy`):
        // refused here, before anything changes, when it cannot.
        sender.quota_copy_check(x.handle)?;
        derive_warrant(wref(from_key, x.handle), perms, &sw, &spec)?
    } else {
        narrow_warrant(perms, &sw, &spec)?
    };
    Ok(Transfer {
        slot: crate::cap::CapSlot { ty: kind, perms: granted, resource, generation: 0 },
        perms, ext, warrant: w,
        source: if x.dup { None } else { Some(sender.move_source(x.handle)?) },
        ..Transfer::EMPTY
    })
}

/// [`move_caps`] with both tables locked and still their owners' (`from` and
/// `to` are each a table index and the domain key that owns it).
/// `need_transfer`: a task's transfer, which needs `TRANSFER` on every entry
/// (and `DUP` on a DUP entry); [`undo_move_caps`] passes `false` (the kernel
/// putting a capability back where it came from is no transfer by a task).
fn move_caps_locked(
    sender: &CapTable,
    receiver: &CapTable,
    (from_idx, from_key): (usize, u32),
    (to_idx, to_key): (usize, u32),
    (from_tid, to_tid): (u32, u32),
    xs: &[CapXfer],
    out: &mut [CapHandle],
    need_transfer: bool,
    labels: Option<&LabelSet>,
    receiver_fault: &mut bool,
) -> Result<usize, CapError> {
    let move_objects = labels.is_some();
    // Check every entry first; nothing changes. `receiver_fault` is set when
    // the refusal is the receiver's doing, not the sender's.
    let mut storage = [Transfer::EMPTY; MSG_MAX_CAPS];
    let plans = &mut storage[..xs.len()];
    for (i, x) in xs.iter().enumerate() {
        let plan = xfer_plan(sender, from_key, x, need_transfer)?;
        // A badge the kernel stamped at seeding says whose row the capability is: it does not
        // travel by message (the spawn handoff refuses it the same way).
        if need_transfer && plan.warrant.flags & Warrant::STAMPED != 0 && !cfg!(feature = "stamped-move-canary") {
            return Err(CapError::MissingPerms);
        }
        if need_transfer && arrives_beside_msi_slot(receiver, to_idx, to_tid, plan.slot.ty, plan.slot.resource) {
            *receiver_fault = true;
            return Err(CapError::MissingPerms);
        }
        // A copy would leave two capabilities on a descriptor that one task's exit closes.
        if x.dup && carries_label(plan.slot.ty, plan.slot.resource) {
            return Err(CapError::MissingPerms);
        }
        plans[i] = plan;
        if xs[..i].iter().any(|y| y.handle.slot() == x.handle.slot()) {
            return Err(CapError::MissingPerms);
        }
    }
    *receiver_fault = true;
    let mut places = [Place::NONE; MSG_MAX_CAPS];
    for (i, plan) in plans.iter_mut().enumerate() {
        let Some(at) = receiver.place(!plan.warrant.caveats.is_empty(), &places[..i]) else {
            receiver.note_no_slot();
            return Err(CapError::NoSpace);
        };
        places[i] = at;
        plan.slot.generation = at.generation;
        plan.dest = CapHandle::pack_checked(plan.slot.ty, u32::from(at.generation), at.slot).ok_or(CapError::Stale)?;
        plan.block = at.block;
    }
    // The objects that go with their capabilities; a refusal undoes the
    // claims already made and is the receiver's.
    let mut claims = ClaimSet { e: [None; MSG_MAX_CAPS] };
    let how = if need_transfer { MoveClaim::Task } else { MoveClaim::Kernel };
    for (i, _) in xs.iter().enumerate().filter(|(_, x)| !x.dup) {
        let crate::cap::CapSlot { ty: kind, resource, .. } = plans[i].slot;
        if carries_label(kind, resource) && !cfg!(feature = "file-move-no-reserve-canary") {
            // The label was reserved outside the locks; what the capability names now must be what was.
            if labels.is_some_and(|l| !l.covers(kind, resource)) {
                claims.release(from_tid, to_tid);
                return Err(CapError::Stale);
            }
            continue;
        }
        match claim_move(kind, resource, from_tid, to_tid, how) {
            Ok(c) => claims.e[i] = c.then_some((kind, resource)),
            Err(e) => {
                claims.release(from_tid, to_tid);
                return Err(e);
            }
        }
    }
    let mut refunds = [[0; crate::cap::CAVEATS_MAX]; MSG_MAX_CAPS];
    let mut entries = [(crate::cap::ty::SHM, 0); MSG_MAX_CAPS];
    let mut moves = 0;
    let prepared = (|| {
        *receiver_fault = false;
        for (k, x) in xs.iter().enumerate() {
            let plan = &mut plans[k];
            let w = &mut plan.warrant;
            if x.dup {
                (w.caveats, refunds[k]) = sender.split_quota_for_copy(x.handle, w.caveats)?;
            } else {
                entries[moves] = (plan.slot.ty, plan.slot.resource);
                moves += 1;
            }
        }
        *receiver_fault = true;
        if move_objects && moves != 0 {
            run_move_hook(&entries[..moves], from_tid, to_tid, xs.iter().any(|x| x.asked))?;
        }
        Ok(())
    })();
    if let Err(e) = prepared {
        for (k, x) in xs.iter().enumerate().filter(|(_, x)| x.dup) {
            sender.refund_quota_copy(x.handle, &refunds[k]);
        }
        claims.release(from_tid, to_tid);
        return Err(e);
    }

    // All fallible work precedes the object hook. Both writer locks still cover
    // the selected slots and caveat blocks when the capabilities are published.
    for ((x, plan), out) in xs.iter().zip(plans).zip(out) {
        let h = plan.dest;
        if let Some(source) = plan.source {
            // Lock-free uses may have spent quota during admission.
            source.refresh(&mut plan.warrant.caveats);
        }
        receiver.publish_grant(h, plan.slot, plan.ext, plan.warrant, plan.block);
        *out = h;
        if let Some(source) = plan.source {
            let kids = sender.has_children(x.handle);
            take_out(source, from_key, kids, to_key, receiver, h);
            moved_event(from_idx, to_idx, plan.slot.ty, plan.perms, plan.slot.perms, plan.slot.resource);
        } else {
            sender.note_child(x.handle);
            azos_decision::record(Rule::CapDerive, Verdict::Admit, to_key, [wref(to_key, h), plan.warrant.parent, plan.warrant.expiry_ns]);
        }
    }
    Ok(xs.len())
}

/// Undo a [`move_caps`] whose message went nowhere. `xs` are what the sender
/// asked; `got[k]` is the handle `xs[k]` took in `holder`.
///
/// A DUP copy is destroyed: the sender kept its own, so giving it back would
/// leave two. What the copy took of a quota goes back ([`quota_back`]). A MOVE
/// goes back without the `TRANSFER` check (the copy may
/// sit below `TRANSFER`; putting it back is the kernel's). If those cannot
/// return (sender gone, or its table, Domain or account of borrowed memory full) they are destroyed, so nothing
/// stays in a table whose task never accepted it, and no open file or socket with a task that has no name for it. `back[k]` is the new handle
/// of `xs[k]` when it returned (the one it left under stays stale), else left
/// alone. Returns how many were lost (0 when every MOVE went back).
pub fn undo_move_caps(sender: u32, holder: u32, xs: &[CapXfer], got: &[CapHandle], back: &mut [CapHandle]) -> usize {
    undo_moved(sender, holder, xs, got, back, true)
}

/// A refused single-cap hook left its object in place, so only its slot goes back.
fn undo_moved(sender: u32, holder: u32, xs: &[CapXfer], got: &[CapHandle], back: &mut [CapHandle], move_objects: bool) -> usize {
    let n = xs.len().min(got.len()).min(MSG_MAX_CAPS);
    let mut moved = [CapXfer::new(azos_abi::cap::CAP_NULL, false); MSG_MAX_CAPS];
    let mut out = [azos_abi::cap::CAP_NULL; MSG_MAX_CAPS];
    let mut nb = 0;
    for (x, h) in xs.iter().zip(got.iter()).take(n) {
        if x.dup {
            quota_back(sender, x.handle, holder, *h);
            delete_moved(holder, *h);
        } else {
            // What the receiver had taken is taken back by the sender.
            moved[nb] = CapXfer { asked: x.asked, ..CapXfer::new(*h, false) };
            nb += 1;
        }
    }
    if nb == 0 {
        return 0;
    }
    if move_kernel_hooks(holder, sender, &moved[..nb], &mut out[..nb], move_objects).is_ok() {
        let slots = xs.iter().zip(back).take(n).filter(|(x, _)| !x.dup);
        for ((_, b), h) in slots.zip(out) {
            *b = h;
        }
        return 0;
    }
    for x in &moved[..nb] {
        delete_moved(holder, x.handle);
    }
    nb
}

/// The uses the copy `h` in `holder`'s table has left go back to the capability `source` of `sender` it was made from, if that is
/// still there ([`CapTable::split_quota_for_copy`]). For a copy about to be destroyed: it has none after this.
pub fn quota_back(sender: u32, source: CapHandle, holder: u32, h: CapHandle) {
    let _ = with_both(sender, holder, |(from, (_, from_key)), (to, _)| {
        let Some(own) = from.warrant_of(source) else { return };
        let Some(mut copy) = to.warrant_of(h).filter(|w| w.parent == wref(from_key, source)) else { return };
        let Ok(taken) = to.move_source(h) else { return };
        taken.refresh(&mut copy.caveats);
        let mut left = [0; crate::cap::CAVEATS_MAX];
        // The copy's list starts with the source's: what a copy was given on top is its own.
        for (n, (had, has)) in left.iter_mut().zip(own.caveats.as_slice().iter().zip(copy.caveats.as_slice())) {
            *n = if had.kind == QUOTA { has.arg } else { 0 };
        }
        from.refund_quota_copy(source, &left);
    });
}

/// Run `f` with the tables of two tasks locked, the lower index first: each with its index and the Domain that has it. Two tasks of
/// one table are refused. The caller delivers the [`notices`].
#[inline]
fn with_both<R>(from_tid: u32, to_tid: u32, f: impl FnOnce(Owned<'_>, Owned<'_>) -> R) -> Result<R, CapError> {
    loop {
        let from = slot_owner(from_tid).ok_or(CapError::Stale)?;
        let to = slot_owner(to_tid).ok_or(CapError::Stale)?;
        if from.0 == to.0 {
            return Err(CapError::MissingPerms);
        }
        let lo_tab = CAP_TABLES[from.0.min(to.0)].lock();
        let hi_tab = CAP_TABLES[from.0.max(to.0)].lock();
        if !still_owned(from.0, from.1) || !still_owned(to.0, to.1) {
            continue;
        }
        let (sender, receiver) = if from.0 < to.0 { (&*lo_tab, &*hi_tab) } else { (&*hi_tab, &*lo_tab) };
        return Ok(f((sender, from), (receiver, to)));
    }
}

/// A locked table, its index and the Domain that has it.
type Owned<'a> = (&'a CapTable, (usize, u32));

/// A kernel move between two tasks' tables: no `TRANSFER` is needed, and a
/// refusal does not consume the sender. Spawn lends a directory this way
/// (`Role::Dir`: the handle is the spawner's by `NODE_SUBDIR` and was never
/// sendable; the move list, checked by `spawn_handoff::plan`, authorises it).
/// Every other rule of [`move_caps`] holds. `out[k]` is the handle `xs[k]`
/// took in `to_tid`.
pub fn move_kernel(from_tid: u32, to_tid: u32, xs: &[CapXfer], out: &mut [CapHandle]) -> Result<usize, CapError> {
    move_kernel_hooks(from_tid, to_tid, xs, out, true)
}

fn move_kernel_hooks(
    from_tid: u32,
    to_tid: u32,
    xs: &[CapXfer],
    out: &mut [CapHandle],
    move_objects: bool,
) -> Result<usize, CapError> {
    if xs.len() > MSG_MAX_CAPS || out.len() < xs.len() {
        return Err(CapError::MissingPerms);
    }
    let labels = if move_objects { LabelSet::reserve(from_tid, to_tid, xs, MoveClaim::ReserveKernel)? } else { LabelSet::NONE };
    let r = move_kernel_tables(from_tid, to_tid, xs, out, move_objects.then_some(&labels));
    if r.is_err() {
        labels.release(from_tid, to_tid);
    }
    r
}

fn move_kernel_tables(
    from_tid: u32,
    to_tid: u32,
    xs: &[CapXfer],
    out: &mut [CapHandle],
    labels: Option<&LabelSet>,
) -> Result<usize, CapError> {
    let r = with_both(from_tid, to_tid, |(sender, from), (receiver, to)| {
        move_caps_locked(sender, receiver, from, to, (from_tid, to_tid), xs, out, false, labels, &mut false)
    })?;
    notices();
    r
}
