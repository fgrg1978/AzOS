// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Indexed by domain slot, not TID. A TID-indexed table would exhaust at `MAX_TASKS`, and exec changes the TID without moving the table. A recycled slot is wiped when [`OWNER`] does not match.
//! Delete frees one slot and re-hangs its copies. Only [`revoke`] frees the subtree. A full re-parent table revokes the copies instead.
//! Weak resolves as `READ|MAP` and never gains `DUP` or `TRANSFER`. Caveats only grow. A derive holds both table locks, so a sweep cannot free its source underneath it.

use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

use azos_sched::task::MAX_TASKS;
use azos_sync::spinlock::SpinLock;

use azos_decision::{warrant_ref, Rule, Verdict};

use crate::cap::{
    derive_warrant, narrow_warrant, Cap, CapError, CapExt, CapHandle, CapPerms, CapTable, CapTarget, DeriveSpec,
    Caveats, Fate, Warrant, MAX_CAPS_PER_TASK, WARRANT_DEPTH_MAX,
};

/// A domain slot's table and the lock its writers take.
///
/// The lock sits beside the table: slots are atomic words, so a lock-free
/// reader ([`read_table`], RCU_QSBR) and a writer never alias a `&mut`.
pub struct TableCell {
    lock: SpinLock<()>,
    table: CapTable,
}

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
/// stale reference can only meet another table. All-zero is empty.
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
fn cell_source() -> *mut TableCell { CELL_CACHE.alloc_zeroed() }

#[cfg(all(target_os = "none", feature = "cap-table-cross-type-canary"))]
fn cell_source() -> *mut TableCell { UNTYPED_CELLS.alloc_zeroed().cast() }

/// Host pool, plus room for the cells that lose a race to install.
#[cfg(not(target_os = "none"))]
fn cell_source() -> *mut TableCell {
    use core::cell::UnsafeCell;
    use core::mem::MaybeUninit;
    use core::sync::atomic::AtomicUsize;
    const POOL: usize = MAX_TASKS + 64;
    struct Host([UnsafeCell<MaybeUninit<TableCell>>; POOL]);
    // SAFETY: each cell is handed out once.
    unsafe impl Sync for Host {}
    static HOST: Host = Host([const { UnsafeCell::new(MaybeUninit::zeroed()) }; POOL]);
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let i = NEXT.fetch_add(1, Ordering::Relaxed);
    if i >= POOL { return core::ptr::null_mut(); }
    HOST.0[i].get().cast()
}

#[cfg(target_os = "none")]
fn cell_return(c: *mut TableCell) {
    #[cfg(not(feature = "cap-table-cross-type-canary"))]
    // SAFETY: `c` came from `cell_source` and was never published.
    unsafe { CELL_CACHE.free(c) };
    #[cfg(feature = "cap-table-cross-type-canary")]
    // SAFETY: as above.
    unsafe { UNTYPED_CELLS.free(c.cast()) };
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
        // SAFETY: `c` is a whole, zeroed, unpublished cell; the lock gets its lockdep class here.
        unsafe { core::ptr::addr_of_mut!((*c).lock).write(SpinLock::new(())) };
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
        Some(f) => f(key, class, bytes),
        None => kmem_charge(key, class, bytes),
    }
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
        Some(f) => f(key, class, bytes),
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
    azos_sched::idx_for_tid(tid).map_or(azos_sched::domain::NONE, azos_sched::task_domain)
}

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

/// Called once per landed MOVE (not a DUP, not a self-move), after both
/// tables are unlocked. A MemObj hands its references to the receiver.
/// Unregistered, capabilities move and objects do not.
pub type MoveHook = fn(kind: crate::cap::CapType, resource: u32, from_tid: u32, to_tid: u32);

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
}

/// The object half of a MOVE that must land with the capability or not at
/// all: asked for every MOVE entry with both tables locked, after every other
/// check passed and before anything changes. `Ok(true)`: the object went to
/// `to_tid` and is given back by a [`MoveClaim::Release`] if the move does not
/// land; `Ok(false)`: nothing to move. A refusal is the receiver's and moves
/// nothing. It may take a pool lock, must not take a cap-table lock, and must
/// not block. The kernel registers `handlers::socket_move_claim`: a socket's
/// owner goes with its capability.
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

/// The claims one transfer made, given back for the entries that did not land.
struct ClaimSet {
    e: [Option<(crate::cap::CapType, u32)>; MSG_MAX_CAPS],
}

impl ClaimSet {
    fn release_from(&self, k: usize, from_tid: u32, to_tid: u32) {
        for &(kind, resource) in self.e.iter().skip(k).flatten() {
            let _ = claim_move(kind, resource, from_tid, to_tid, MoveClaim::Release);
        }
    }
}

fn run_move_hook(kind: crate::cap::CapType, resource: u32, from_tid: u32, to_tid: u32) {
    if let Some(f) = MOVE_HOOK.get() {
        f(kind, resource, from_tid, to_tid);
    }
}

/// The object half of a swept warrant: called once for every `Cap<Shm>` slot
/// a [`sweep`] revoked (the descendants of a warrant that was revoked, or of a
/// capability that went), after the table's lock is released, with the
/// packed reference the slot named and the key of the Domain whose table it was
/// in. A MemObj takes the Domain's holders out of the object: their mappings
/// are unmapped on every hart and their references given back
/// (`memobj::memobj_warrant_swept`), so a revoked share leaves nothing the
/// holder can still read. Registered once at boot; a harness that does not
/// register one revokes capabilities only.
pub type SweptHook = fn(resource: u32, owner: u32);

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
/// [`LeaseHook`] after it. A table has `MAX_CAPS_PER_TASK` slots, so none is
/// dropped.
struct SweptSet {
    n: usize,
    armed: u32,
    e: [u32; MAX_CAPS_PER_TASK],
    lease: [u64; MAX_CAPS_PER_TASK.div_ceil(64)],
}

impl SweptSet {
    const fn new() -> Self {
        SweptSet { n: 0, armed: 0, e: [0; MAX_CAPS_PER_TASK], lease: [0; MAX_CAPS_PER_TASK.div_ceil(64)] }
    }
    fn is_lease(&self, k: usize) -> bool {
        self.lease[k / 64] >> (k % 64) & 1 != 0
    }
    fn push(&mut self, kind: crate::cap::CapType, resource: u32) {
        let lease = kind == crate::cap::ty::FILE_MAP && !cfg!(feature = "file-lease-not-swept-canary");
        if (kind == crate::cap::ty::SHM || lease) && self.n < self.e.len() {
            self.e[self.n] = resource;
            self.lease[self.n / 64] |= (lease as u64) << (self.n % 64);
            self.n += 1;
        }
    }
    /// Forget the objects the table still names by a capability of its own: a
    /// Domain can hold two `Cap<Shm>` slots to one object from warrant trees
    /// that have nothing to do with each other, and the sweep took only one of
    /// them. Asked with the table locked, after the sweep cleared its slots: the
    /// answer is the table's own at the moment the slot went, not a look taken
    /// after the unlock. A lease is never held twice. Then the hooks left are
    /// counted in flight, still under the lock.
    ///
    /// Canary `memobj-sweep-no-retain-canary`: the answer is not asked, every
    /// swept object reaches the hook.
    fn retain_unheld(&mut self, t: &CapTable) {
        if !cfg!(feature = "memobj-sweep-no-retain-canary") {
            let mut kept = 0;
            for k in 0..self.n {
                let r = self.e[k];
                if self.is_lease(k) || !t.holds_packed_ref(crate::cap::ty::SHM, r, CapPerms::NONE) {
                    let lease = self.is_lease(k);
                    self.e[kept] = r;
                    self.lease[kept / 64] = self.lease[kept / 64] & !(1 << (kept % 64)) | (lease as u64) << (kept % 64);
                    kept += 1;
                }
            }
            self.n = kept;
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
                f(self.e[k], owner);
            }
        }
    }
}

impl Drop for SweptSet {
    fn drop(&mut self) {
        if self.armed != 0 {
            HOOKS_INFLIGHT.fetch_sub(self.armed, Ordering::AcqRel);
        }
    }
}

/// The MOVE entries of a transfer, collected under the locks and handed to
/// the [`MoveHook`] after them.
struct MovedSet {
    n: usize,
    e: [(crate::cap::CapType, u32); MSG_MAX_CAPS],
}

impl MovedSet {
    const fn new() -> Self {
        MovedSet { n: 0, e: [(crate::cap::ty::SHM, 0); MSG_MAX_CAPS] }
    }
    fn push(&mut self, kind: crate::cap::CapType, resource: u32) {
        if self.n < MSG_MAX_CAPS {
            self.e[self.n] = (kind, resource);
            self.n += 1;
        }
    }
    fn run(&self, from_tid: u32, to_tid: u32) {
        for &(kind, resource) in &self.e[..self.n] {
            run_move_hook(kind, resource, from_tid, to_tid);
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
/// `idx_for_tid` takes no `PoolGuard`: a slot being allocated or freed reads
/// as TID 0 and never matches (`azos_sched::tid_scan`).
fn slot_for(tid: u32) -> Option<usize> {
    slot_owner(tid).map(|(table, _)| table)
}

/// [`slot_for`] plus the owning domain key. Callers that write another
/// task's table re-check with [`still_owned`]. The claim is one `swap`, so
/// exactly one caller wipes a stale owner.
#[inline]
fn slot_owner(tid: u32) -> Option<(usize, u32)> {
    if tid == NO_OWNER {
        return None;
    }
    let idx = azos_sched::idx_for_tid(tid)?;
    let key = azos_sched::task_domain(idx);
    let table = azos_sched::domain::index(key);
    if key == azos_sched::domain::NONE || table >= MAX_TASKS {
        return None;
    }
    claim_table(table, key).then_some((table, key))
}

/// Make `key` the owner, wiping what the previous owner left. Charged once,
/// by the claim that wins, before the table lock. `false` (nothing claimed)
/// when the ledger refuses. A lost race gives the charge back. The charge
/// is not returned at the Domain's end: the ledger dies with it.
#[inline]
fn claim_table(table: usize, key: u32) -> bool {
    let mut prev = OWNER[table].load(Ordering::Acquire);
    while prev != key {
        if !CAP_TABLES.make(table) {
            return false;
        }
        if !kmem_charge(key, KMEM_CAP_TABLE, KMEM_TABLE_BYTES) {
            return false;
        }
        match OWNER[table].compare_exchange(prev, key, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                wipe_claimed(table, key, prev);
                return true;
            }
            Err(now) => {
                kmem_discharge(key, KMEM_CAP_TABLE, KMEM_TABLE_BYTES);
                prev = now;
            }
        }
    }
    true
}

/// After locking, is `table` still `owner`'s? `false` means do not write.
#[inline]
fn still_owned(table: usize, owner: u32) -> bool {
    OWNER[table].load(Ordering::Acquire) == owner
}

/// Wipe table `table` for its new owner `key` (its previous one was `prev`).
#[inline(never)]
fn wipe_claimed(table: usize, key: u32, prev: u32) {
    let t = CAP_TABLES[table].lock();
    t.clear_all();
    MSI_BOUND[table].store(false, Ordering::Release);
    t.set_owner(key);
    if prev != NO_OWNER {
        cap_event(CapEvent::Wiped { slot: table });
    }
    drop(t);
    notices();
}

/// Deliver pending notices and run an owed [`sweep`], with no table lock held.
#[inline(always)]
fn notices() {
    crate::cap::senders::flush();
    if crate::cap::sweep_pending() {
        sweep();
    }
}

/// `warrant_ref` of the capability `h` names in the table of domain `key`.
#[inline(always)]
fn wref(key: u32, h: CapHandle) -> u64 {
    warrant_ref(key, h.slot(), h.generation())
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
    let table = azos_sched::domain::index(key);
    if table < MAX_TASKS && OWNER[table].load(Ordering::Acquire) == key {
        CAP_TABLES[table].table.depth_of((r >> 16) as u16, r as u16)
    } else {
        None
    }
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
/// parent's children hang under, else `p` as it is (alive, or revoked: a copy
/// of a revoked link is swept like the original).
pub(crate) fn warrant_settle(p: u64) -> u64 {
    match fate_of(p) {
        Fate::Reparent(to) => to,
        Fate::Keep | Fate::Free => p,
    }
}

/// What the last [`sweep`] did: passes run, slots examined, slots revoked.
/// Diagnostics, and the bound the host suite checks.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct SweepStats {
    pub passes: u32,
    pub examined: u32,
    pub revoked: u32,
}

static SWEEP_PASSES: AtomicU32 = AtomicU32::new(0);
static SWEEP_EXAMINED: AtomicU32 = AtomicU32::new(0);
static SWEEP_REVOKED: AtomicU32 = AtomicU32::new(0);

/// The last [`sweep`]'s numbers (a sweep that found nothing owed leaves them).
pub fn last_sweep() -> SweepStats {
    SweepStats {
        passes: SWEEP_PASSES.load(Ordering::Relaxed),
        examined: SWEEP_EXAMINED.load(Ordering::Relaxed),
        revoked: SWEEP_REVOKED.load(Ordering::Relaxed),
    }
}

/// Settle the warrant tree after slots were freed, until nothing changes: a
/// slot whose parent was REVOKED is freed (the subtree below whatever was
/// revoked, see the module doc), one whose parent was DELETED is hung under
/// the first live ancestor of the deleted slot (a re-parent row says which),
/// and the rows are retired after a pass that found none left to apply. No
/// table lock may be held. Each slot revoked is told to the hook
/// ([`CapEvent::Revoked`]), recorded (`Rule::CapRevoke`, the descendant flag
/// set) and left as a notice for its holder.
pub fn sweep() {
    if !crate::cap::sweep_take() {
        return;
    }
    // Every revocation counted here has its clear stored: the passes below
    // find the subtrees of all of them. Every row pushed up to `rows` is in
    // the table.
    let epoch = crate::cap::sweep_epoch();
    let rows = crate::cap::forward_mark();
    let parks = crate::cap::parks_mark();
    let mut st = SweepStats::default();
    for pass in 0..=WARRANT_DEPTH_MAX {
        let mut changed = 0;
        let mut revoked = 0;
        for (idx, cell) in CAP_TABLES.made() {
            if cell.table.derived() == 0 {
                continue;
            }
            let t = cell.lock();
            let key = OWNER[idx].load(Ordering::Acquire);
            let mut swept = SweptSet::new();
            swept.open();
            let (examined, n, moved) = t.sweep_dead(fate_of, |h, kind, perms, resource, parent| {
                cap_event(CapEvent::Revoked { slot: idx, kind, perms, resource });
                azos_decision::record(Rule::CapRevoke, Verdict::Deny, key, [wref(key, h), parent, 1]);
                swept.push(kind, resource);
            });
            swept.retain_unheld(&t);
            drop(t);
            if key != NO_OWNER {
                swept.run(key);
            }
            st.examined += examined as u32;
            revoked += n;
            changed += n + moved;
        }
        st.passes += 1;
        st.revoked += revoked as u32;
        if changed == 0 && HOOKS_INFLIGHT.load(Ordering::Acquire) != 0 && !cfg!(feature = "hooks-inflight-ignored-canary") {
            crate::cap::sweep_owed();
            break;
        }
        if changed == 0 {
            // A pass that changed nothing: no slot with a dead ancestor is
            // left, so the lazy-revocation window those revocations opened is
            // shut, and no slot names a deleted one, so its row can go.
            crate::cap::sweep_confirmed(epoch);
            crate::cap::forward_retire(rows);
            // A park since `parks` may have children this pass did not see
            // dead; it owes the next sweep, which restarts it.
            if crate::cap::parks_mark() == parks {
                for (_, cell) in CAP_TABLES.made().filter(|(_, c)| c.table.parked() != 0) {
                    cell.lock().unpark();
                }
            }
            break;
        }
        if pass == WARRANT_DEPTH_MAX {
            // A derive raced the sweep past the depth bound's worth of
            // passes: owe it again rather than loop.
            crate::cap::sweep_owed();
        }
    }
    SWEEP_PASSES.store(st.passes, Ordering::Relaxed);
    SWEEP_EXAMINED.store(st.examined, Ordering::Relaxed);
    SWEEP_REVOKED.store(st.revoked, Ordering::Relaxed);
    crate::cap::senders::flush();
}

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
/// a `QUOTA` is not charged, and the flag says one may be pending.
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

/// The one table read behind [`charge_call`] and [`refund_call`], out of line
/// so the read is instantiated once.
#[inline(never)]
fn call_quota(tid: u32, handle: CapHandle, give_back: bool) -> Result<(), CapError> {
    read_table(tid, |t| {
        if give_back {
            t.refund_use(handle);
            Ok(())
        } else {
            t.charge_call(handle)
        }
    })
    .unwrap_or(Err(CapError::Stale))
}

/// Run `f` on `tid`'s table for reading, without its lock when RCU_QSBR is on.
///
/// Each slot is one atomic word and tables are never freed, so `f` sees a
/// slot whole. What a slot names is re-checked by the object's pool. Nothing
/// a table holds is reclaimed, so there is no grace period and no preemption
/// guard; a closure that then touches `call_rcu` memory opens its own read
/// section. A table not yet claimed by this domain takes the locked path.
#[inline]
pub fn read_table<R>(tid: u32, f: impl FnOnce(&CapTable) -> R) -> Option<R> {
    if azos_limits::RCU_QSBR {
        if let Some(idx) = read_slot(tid) {
            return Some(f(&CAP_TABLES[idx].table));
        }
    }
    read_locked(tid, f)
}

/// [`read_table`] for the task running on this CPU (SYS_CAP_INFO): its
/// slot comes from the scheduler with its TID, so no search by TID.
#[inline]
pub fn read_own_table<R>(f: impl FnOnce(&CapTable) -> R) -> Option<R> {
    let (idx, tid) = azos_sched::current_task_slot()?;
    if azos_limits::RCU_QSBR {
        if let Some(idx) = owned_now(idx) {
            return Some(f(&CAP_TABLES[idx].table));
        }
    }
    read_locked(tid, f)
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
    let idx = slot_for(tid)?;
    Some(CAP_TABLES[idx].lock())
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
/// writes no shared line.
#[inline(always)]
fn read_slot(tid: u32) -> Option<usize> {
    if tid == NO_OWNER {
        return None;
    }
    // The caller's own TID names the slot the scheduler already knows.
    let idx = match azos_sched::current_task_slot() {
        Some((i, t)) if t == tid => i,
        _ => azos_sched::idx_for_tid(tid)?,
    };
    owned_now(idx)
}

/// The table the domain of the task in pool slot `idx` owns, if it is
/// claimed for that domain. Two loads, and no write to a shared line.
#[inline(always)]
fn owned_now(idx: usize) -> Option<usize> {
    let key = azos_sched::task_domain(idx);
    let table = azos_sched::domain::index(key);
    (key != azos_sched::domain::NONE && table < MAX_TASKS && OWNER[table].load(Ordering::Acquire) == key)
        .then_some(table)
}

/// The table slot `tid` reads right now, without the lock and without a
/// claim ([`read_slot`]): `None` when only the locked path can say. For the
/// endpoint resolve cache (`azos_ipc::endpoint::resolve_cache`), which keeps
/// it beside the word it compares.
#[inline]
pub fn table_of(tid: u32) -> Option<usize> {
    read_slot(tid)
}

/// The stored word of the slot `raw` names in table slot `table`
/// ([`CapTable::slot_word`]), lock-free as [`read_table`] reads; 0 for a
/// table index out of range.
#[inline(always)]
pub fn slot_word(table: usize, raw: CapHandle) -> u64 {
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
    loop {
        let (idx, owner) = slot_owner(tid)?;
        let table = CAP_TABLES[idx].lock();
        if still_owned(idx, owner) {
            let cap = table.grant_warranted(kind, perms, resource, ext, warrant);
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

/// A copy of the capability `handle` of `from`'s table, for `to`'s table, naming
/// `resource` (a duplicated descriptor names another one): the same kind,
/// rights, badge and place in the warrant tree, so the copy is a sibling of
/// the original. A fork duplicates a descriptor and delegates nothing: a revoke
/// of any ancestor still reaches the copy and a deadline is not shed by
/// forking. `None` for a handle that is void (expired, revoked, stale), for a
/// copy whose parent was revoked while it was being made, or a full table. The
/// two locks are never held together, so the parent is looked at again once
/// the copy is installed: a revoke that finished before the install has swept
/// every table without the copy in it, and one that starts after finds it. A
/// copy naming an index a wrap sweep is walking, or whose packed source is gone once it is installed, is refused.
pub fn grant_like(from: u32, handle: CapHandle, to: u32, resource: u32) -> Option<CapHandle> {
    grant_like_between(from, handle, to, resource, || {})
}

/// [`grant_like`], running `between` after the source is read and before the
/// copy is installed: the window in which a revoke of an ancestor can complete
/// (host test `a_fork_copy_made_across_a_revoke_is_not_kept`).
#[doc(hidden)]
pub fn grant_like_between(from: u32, handle: CapHandle, to: u32, resource: u32, between: impl FnOnce()) -> Option<CapHandle> {
    let (kind, perms, held, warrant, ext) = with_table(from, |t| {
        if t.is_void(handle) {
            return None;
        }
        let (kind, perms, held) = t.peek_raw(handle)?;
        Some((kind, perms, held, t.warrant_of(handle)?, t.ext_of(handle)?))
    })
    .flatten()?;
    // A quota is not inherited across a fork: the copy would count on its own
    // beside the parent's, so each fork would multiply it. The child does not
    // get the capability, and the refusal is recorded against the child.
    // Canary `quota-fork-copies-canary`: it is copied, count and window alike.
    if warrant.caveats.as_slice().iter().any(|c| c.kind == crate::cap::caveat::QUOTA)
        && !cfg!(feature = "quota-fork-copies-canary")
    {
        azos_decision::record(
            Rule::CapDenial,
            Verdict::Refuse,
            to,
            [kind.denial_code() as u64, CapError::MissingPerms.code() as u64, 2],
        );
        return None;
    }
    between();
    // Under the receiver's lock, as a move: a wrap sweep that passed `to` already marked the index.
    let copy = with_table(to, |t| {
        if crate::cap::objref::being_swept(kind, resource) {
            return None;
        }
        t.grant_warranted(kind, perms, resource, ext, warrant)
    })
    .flatten()?;
    let revoked = !cfg!(feature = "fork-revoke-canary") && warrant.parent != 0 && warrant_step(warrant.parent).is_none();
    // A whole wrap sweep can run between the read and the insert: then the source is gone.
    let swept = crate::cap::objref::is_packed_kind(kind)
        && with_table(from, |t| t.peek_raw(handle).map(|(k, _, r)| (k, r))).flatten() != Some((kind, held));
    if revoked || swept {
        with_table(to, |t| t.delete_raw(copy));
        return None;
    }
    Some(copy)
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
        azos_decision::record(Rule::CapRevoke, Verdict::Deny, owner, [wref(owner, cap.raw()), parent, 0]);
    }
    drop(table);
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

/// [`revoke_derived`], returning once every hook the revoke owes has run: no
/// mapping or share made under the descendants is usable after it, on any hart.
/// The sweep that confirms an epoch may belong to another hart, so this helps
/// (owes and runs a sweep) instead of waiting for it. `Unconfirmed` after
/// [`CONFIRM_WAIT_NS`] on the registered clock (without one, after
/// [`CONFIRM_PASSES`] passes): the revoke stays done and the new handle comes
/// back inside the error.
pub fn revoke_confirmed(tid: u32, handle: CapHandle) -> Result<CapHandle, RevokeError> {
    let new = revoke_derived(tid, handle).map_err(RevokeError::Cap)?;
    let target = crate::cap::sweep_epoch();
    let start = crate::cap::clock_ns();
    for _ in 0..CONFIRM_PASSES {
        if crate::cap::swept_epoch() >= target {
            return Ok(new);
        }
        if HOOKS_INFLIGHT.load(Ordering::Acquire) == 0 {
            crate::cap::sweep_owed();
        }
        sweep();
        if start != u64::MAX && crate::cap::clock_ns().saturating_sub(start) >= CONFIRM_WAIT_NS {
            break;
        }
        core::hint::spin_loop();
    }
    if crate::cap::swept_epoch() >= target {
        return Ok(new);
    }
    Err(RevokeError::Unconfirmed(new))
}

/// Mint, in `tid`'s table, the lease of a shared mapping made from the file capability `handle`
/// (`CapTable::derive_lease`). Runs no sweep, so it may run under a Domain's `mm_lock`.
pub fn derive_lease(tid: u32, handle: CapHandle, group: u32) -> Result<CapHandle, CapError> {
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
pub fn copy_lease(from: u32, to: u32, group: u32, file: Option<CapHandle>) -> Result<(), CapError> {
    let w = loop {
        let Some((idx, owner)) = slot_owner(from) else { return Err(CapError::Stale) };
        let table = CAP_TABLES[idx].lock();
        if still_owned(idx, owner) {
            break table.lease_warrant(owner, group, file)?;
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
    let Some((idx, owner)) = slot_owner(tid) else { return };
    let table = CAP_TABLES[idx].lock();
    if still_owned(idx, owner) && table.peek_stored(handle).is_some_and(|(k, _, _)| k == crate::cap::ty::FILE_MAP) {
        table.close_lease_raw(handle);
    }
}

/// Wipe the whole table. Called from task exit while the pool slot is still
/// `TASK_VALID`: the exit hook runs before the task is `Zombie`, and
/// `do_schedule` frees the slot. Moved after that, this is a silent no-op
/// and a slot that is never reused keeps a dead task's caps. A thread's
/// exit does not wipe a shared domain table.
pub fn reset(tid: u32) {
    // A domain's table is wiped when its last member exits, never by a
    // thread's exit.
    if azos_sched::domain_shared(tid) {
        return;
    }
    let idx = match slot_for(tid) {
        Some(i) => i,
        None => return,
    };
    let table = CAP_TABLES[idx].lock();
    table.clear_all();
    MSI_BOUND[idx].store(false, Ordering::Release);
    cap_event(CapEvent::Wiped { slot: idx });
    // Release the claim so the next domain registers cleanly.
    OWNER[idx].store(NO_OWNER, Ordering::Release);
    drop(table);
    // Send capabilities went with the table: an endpoint left with none tells its server.
    notices();
}

/// Run `f` on `tid`'s table under its lock. A write may leave a notice;
/// it is posted after the lock is released.
pub fn with_table<R>(tid: u32, f: impl FnOnce(&CapTable) -> R) -> Option<R> {
    let idx = slot_for(tid)?;
    let table = CAP_TABLES[idx].lock();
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
/// The returned handle is a fresh generation in the receiver's table.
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
                Ok((h, Some((kind, resource)))) => {
                    run_move_hook(kind, resource, from_tid, to_tid);
                    Ok(h)
                }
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
/// the topology never tied to it. Refused, and recorded (`msi-vector`, why 3;
/// the vector word holds the resource, the subject is the receiving task).
fn arrives_beside_msi_slot(receiver: &CapTable, to_idx: usize, to_tid: u32, kind: crate::cap::CapType, resource: u32) -> bool {
    use azos_abi::cap::{ty, IRQ_MSI_LINE};
    if (kind != ty::MMIO && kind != ty::IOPORT) || cfg!(feature = "msi-arrival-canary") {
        return false;
    }
    let beside = receiver.holds_kind_where(ty::IRQ, CapPerms::NONE, |r| r & IRQ_MSI_LINE != 0)
        || (MSI_BOUND[to_idx].load(Ordering::Acquire) && !cfg!(feature = "msi-bound-canary"));
    if beside {
        azos_decision::record(Rule::MsiVector, Verdict::Refuse, to_tid, [u64::from(resource), 0, 3]);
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
    let (granted, warrant) = narrow_warrant(perms, &warrant, &DeriveSpec { rights, ..DeriveSpec::SAME })?;
    // Refuse before the sender loses anything: a slot, and a caveat block if
    // the capability carries caveats.
    if !receiver.has_free_slot() || (!warrant.caveats.is_empty() && receiver.free_caveat_blocks() == 0) {
        return Err(CapError::NoSpace);
    }

    // The single step: the receiver takes the capability first (a free slot
    // was checked above, so nothing is lost on a refusal), then the sender's
    // slot goes. `take_out` answering false would mean the slot changed under
    // a lock we hold, which cannot happen — asserting it here is how that
    // assumption stops being silent if the locking ever changes.
    let kids = sender.has_children(handle);
    let moved = receiver
        .grant_warranted(kind, granted, resource, ext, warrant)
        .ok_or(CapError::NoSpace)?;
    if !take_out(sender, sender_key, handle, kids, receiver_key, receiver, moved) {
        receiver.delete_raw(moved);
        return Err(CapError::Stale);
    }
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
/// locked. `false` when the sender's slot was not there to take.
fn take_out(
    sender: &CapTable,
    from_key: u32,
    handle: CapHandle,
    kids: bool,
    to_key: u32,
    receiver: &CapTable,
    moved: CapHandle,
) -> bool {
    let from = wref(from_key, handle);
    let handed = kids && {
        receiver.note_child(moved);
        let pushed = crate::cap::forward_push(from, wref(to_key, moved));
        if !pushed {
            crate::cap::forward_full_record(from_key, from, wref(to_key, moved));
        }
        pushed
    };
    let taken = sender.take_out_raw(handle);
    if kids {
        if handed {
            crate::cap::forward_commit(from);
        } else {
            crate::cap::forward_refused();
        }
    }
    taken
}

/// Delete by kind-erased handle. Returns whether a slot was cleared.
/// Used when a moved capability will never be delivered and its sender is
/// gone. A copy made from it stays; one that never reached a receiver has none.
pub fn delete_moved(tid: u32, handle: CapHandle) -> bool {
    let (idx, owner) = match slot_owner(tid) {
        Some(i) => i,
        None => return false,
    };
    let table = CAP_TABLES[idx].lock();
    let held = table.peek_stored(handle);
    let parent = table.warrant_of(handle).map_or(0, |w| w.parent);
    let mut swept = SweptSet::new();
    swept.open();
    let cleared = table.delete_raw(handle);
    if let (true, Some((kind, perms, resource))) = (cleared, held) {
        cap_event(CapEvent::Revoked { slot: idx, kind, perms, resource });
        azos_decision::record(Rule::CapRevoke, Verdict::Deny, owner, [wref(owner, handle), parent, 0]);
        swept.push(kind, resource);
        swept.retain_unheld(&table);
    }
    drop(table);
    swept.run(owner);
    drop(swept);
    notices();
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
pub fn close(tid: u32, handle: CapHandle, kind: crate::cap::CapType) -> Option<Closed> {
    let (idx, table) = loop {
        let (idx, owner) = slot_owner(tid)?;
        let table = CAP_TABLES[idx].lock();
        if still_owned(idx, owner) {
            break (idx, table);
        }
    };
    #[cfg(feature = "cap-close-no-gen-canary")]
    let handle = table.at_current_generation(handle);
    let (k, perms, resource) = table.peek_stored(handle)?;
    if k != kind || !table.delete_raw(handle) {
        return None;
    }
    let read = crate::cap::CapPerms::READ;
    let last_read = perms.contains(read) && !table.holds_ref(kind, resource, read);
    if last_read && !cfg!(feature = "cap-close-no-event-canary") {
        cap_event(CapEvent::Revoked { slot: idx, kind, perms, resource });
    }
    drop(table);
    notices();
    Some(Closed { perms, resource, last_read })
}

/// Revoke every capability of `kind` naming index `idx`, by table index.
/// Returns how many. A TID lookup would wipe a table it does not own, so
/// this touches no [`OWNER`] claim. One table lock at a time; the caller
/// holds no pool lock. Once per generation wrap of one pool slot.
pub fn revoke_index_in_every_table(kind: crate::cap::CapType, idx: u32) -> usize {
    revoke_index_between(kind, idx, |_| {})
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
    mint_badged_issued(tid, handle, badge, rights, expiry_ns, caveats, 0)
}

/// [`mint_badged_caveated`] with a declassification warrant for the label
/// bits `declassify` on the copy (`CapTable::mint_badged_issued`). The rule
/// for who may ask is `endpoint::mint_badged_issued`'s.
pub fn mint_badged_issued(
    tid: u32,
    handle: CapHandle,
    badge: u32,
    rights: CapPerms,
    expiry_ns: u64,
    caveats: &Caveats,
    declassify: u32,
) -> Result<CapHandle, CapError> {
    loop {
        let Some((idx, owner)) = slot_owner(tid) else { return Err(CapError::Stale) };
        let table = CAP_TABLES[idx].lock();
        if !still_owned(idx, owner) {
            continue;
        }
        let r = table.mint_badged_issued(owner, handle, badge, rights, expiry_ns, caveats, declassify);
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
pub fn mint_subtree(tid: u32, handle: CapHandle, resource: u32, rights: CapPerms) -> Result<CapHandle, CapError> {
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

/// Revoke everything derived from `handle` and keep the capability. The slot
/// is cleared and granted again at the next generation, so warrants naming
/// the old one dangle and the sweep revokes them. `NoSpace` when the freed
/// slot is parked and no other is free: nothing is revoked, the capability
/// stays. Canary `revoke-parks-loses-cap-canary`: that check is skipped.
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
            let warrant = table.warrant_of(handle).ok_or(CapError::Stale)?;
            // Parked at the last generation, and no other free slot: the grant
            // below would fail and the caller would lose the capability.
            // Canary `revoke-parks-loses-cap-canary`: not asked.
            if handle.generation() == CapHandle::MAX_GENERATION
                && table.free_slots() == 0
                && !cfg!(feature = "revoke-parks-loses-cap-canary")
            {
                table.note_no_slot();
                return Err(CapError::NoSpace);
            }
            table.revoke_raw(handle);
            table.grant_warranted(kind, perms, resource, ext, warrant).ok_or(CapError::NoSpace)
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
    /// Deadline for the receiver's copy, monotonic ns. `0` keeps the sender's.
    /// Never later than the sender's.
    pub expiry_ns: u64,
    /// Caveats added to the receiver's copy, after the sender's, which it
    /// keeps whole. Passed as `NONE` by the syscall path.
    pub caveats: Caveats,
}

impl CapXfer {
    /// A transfer of `handle` with the sender's rights, deadline and
    /// caveats, and nothing added.
    pub const fn new(handle: CapHandle, dup: bool) -> Self {
        CapXfer { handle, dup, rights: None, expiry_ns: 0, caveats: Caveats::NONE }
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
/// untouched. A consumed `Cap<Shm>` reaches [`SweptHook`]. The same task, or
/// more than [`MSG_MAX_CAPS`] entries, is `MissingPerms` with nothing consumed.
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
    loop {
        let Some((from_idx, from_owner)) = slot_owner(from_tid) else { return Err(CapError::Stale) };
        let Some((to_idx, to_owner)) = slot_owner(to_tid) else { return Err(CapError::Stale) };
        if from_idx == to_idx {
            return Err(CapError::MissingPerms);
        }
        let (lo, hi) = if from_idx < to_idx { (from_idx, to_idx) } else { (to_idx, from_idx) };
        let lo_tab = CAP_TABLES[lo].lock();
        let hi_tab = CAP_TABLES[hi].lock();
        if !still_owned(from_idx, from_owner) || !still_owned(to_idx, to_owner) {
            continue;
        }
        let (sender, receiver) = if from_idx == lo { (&*lo_tab, &*hi_tab) } else { (&*hi_tab, &*lo_tab) };
        let mut moved = MovedSet::new();
        let mut receiver_fault = false;
        let r = move_caps_locked(
            sender,
            receiver,
            (from_idx, from_owner),
            (to_idx, to_owner),
            (from_tid, to_tid),
            xs,
            out,
            true,
            &mut moved,
            &mut receiver_fault,
        );
        let mut swept = SweptSet::new();
        // Canary `cap-refusal-consumes-always-canary`: a receiver's refusal consumes too.
        let spare = receiver_fault && !cfg!(feature = "cap-refusal-consumes-always-canary");
        if r.is_err() && !keep && !spare {
            swept.open();
            for x in xs.iter().filter(|x| !x.dup) {
                if let Some((kind, perms, resource)) = sender.peek_stored(x.handle) {
                    // A socket stays open while a handle names it: its owner keeps both.
                    if kind == crate::cap::ty::SOCKET && !cfg!(feature = "socket-refusal-consumes-canary") {
                        continue;
                    }
                    // A mapping stands on this capability: a refused move leaves both.
                    if sender.has_leases(x.handle) {
                        continue;
                    }
                    if sender.delete_raw(x.handle) {
                        cap_event(CapEvent::Revoked { slot: from_idx, kind, perms, resource });
                        swept.push(kind, resource);
                    }
                }
            }
            swept.retain_unheld(sender);
        }
        drop(lo_tab);
        drop(hi_tab);
        swept.run(from_owner);
        drop(swept);
        notices();
        if r.is_ok() {
            moved.run(from_tid, to_tid);
        }
        return r;
    }
}

/// Refuse a message that names a capability no message may carry, before
/// anything moves: a message does not re-stamp a `Cap<File>` descriptor's
/// owner (the spawn and shell handoffs do, through [`move_caps`] directly),
/// so its receiver could not use it; a directory tree names no descriptor. A
/// `Cap<Socket>` moves (the [`MoveHook`] re-stamps it) but is not copied: a
/// socket has one owner. Canaries `file-message-transfer-canary` and
/// `socket-dup-message-canary`: each passes.
pub fn check_message_caps(from_tid: u32, xs: &[CapXfer]) -> Result<(), CapError> {
    with_table(from_tid, |t| {
        let refused = |x: &CapXfer, kind: crate::cap::CapType, resource: u32| match kind {
            k if k == crate::cap::ty::FILE => {
                !crate::file_cap::is_tree_resource(resource) && !cfg!(feature = "file-message-transfer-canary")
            }
            k if k == crate::cap::ty::SOCKET => x.dup && !cfg!(feature = "socket-dup-message-canary"),
            _ => false,
        };
        match xs.iter().any(|x| t.peek_raw(x.handle).is_some_and(|(kind, _, r)| refused(x, kind, r))) {
            true => Err(CapError::MissingPerms),
            false => Ok(()),
        }
    })
    .unwrap_or(Err(CapError::Stale))
}

/// What the receiver gets for entry `x` of a transfer out of the table of the
/// domain `from_key`: the slot's kind, resource and extension word, the rights
/// it gets and its warrant. A DUP entry derives a new link of the chain
/// ([`derive_warrant`]); a MOVE entry keeps the place it has
/// ([`narrow_warrant`]). Nothing is changed; any refusal is the transfer's.
fn xfer_plan(
    sender: &CapTable,
    from_key: u32,
    x: &CapXfer,
    need_transfer: bool,
) -> Result<(crate::cap::CapType, CapPerms, u32, CapExt, CapPerms, Warrant), CapError> {
    let (kind, perms, resource) = sender.peek_raw(x.handle).ok_or(CapError::Stale)?;
    if crate::cap::objref::being_swept(kind, resource) {
        return Err(CapError::Stale);
    }
    if sender.is_void(x.handle) {
        return Err(CapError::Revoked);
    }
    if !x.dup && sender.has_leases(x.handle) {
        return Err(CapError::MissingPerms);
    }
    // A task's transfer needs `TRANSFER` on every entry, and `DUP` as well on
    // a DUP entry (it makes a copy the sender keeps).
    let transfer = perms.contains(CapPerms::TRANSFER) || cfg!(feature = "move-without-transfer-canary");
    if need_transfer && (!transfer || (x.dup && !perms.contains(CapPerms::DUP))) {
        return Err(CapError::MissingPerms);
    }
    let sw = sender.warrant_of(x.handle).ok_or(CapError::Stale)?;
    let ext = sender.ext_of(x.handle).ok_or(CapError::Stale)?;
    let spec = DeriveSpec { rights: x.rights, expiry_ns: x.expiry_ns, caveats: x.caveats };
    let (granted, w) = if x.dup {
        // A copy shares the quota out (`CapTable::split_quota_for_copy`):
        // refused here, before anything changes, when it cannot.
        sender.quota_copy_check(x.handle)?;
        derive_warrant(wref(from_key, x.handle), perms, &sw, &spec)?
    } else {
        narrow_warrant(perms, &sw, &spec)?
    };
    Ok((kind, perms, resource, ext, granted, w))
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
    moved: &mut MovedSet,
    receiver_fault: &mut bool,
) -> Result<usize, CapError> {
    // Check every entry first; nothing changes. `receiver_fault` is set when
    // the refusal is the receiver's doing, not the sender's.
    let mut blocks = 0;
    for (i, x) in xs.iter().enumerate() {
        let plan = xfer_plan(sender, from_key, x, need_transfer)?;
        // A badge the kernel stamped at seeding says whose row the capability is: it does not
        // travel by message (the spawn handoff refuses it the same way).
        if need_transfer && plan.5.flags & Warrant::STAMPED != 0 && !cfg!(feature = "stamped-move-canary") {
            return Err(CapError::MissingPerms);
        }
        if need_transfer && arrives_beside_msi_slot(receiver, to_idx, to_tid, plan.0, plan.2) {
            *receiver_fault = true;
            return Err(CapError::MissingPerms);
        }
        blocks += usize::from(!plan.5.caveats.is_empty());
        if xs[..i].iter().any(|y| y.handle.slot() == x.handle.slot()) {
            return Err(CapError::MissingPerms);
        }
    }
    *receiver_fault = true;
    if receiver.free_slots() < xs.len() {
        receiver.note_no_slot();
        return Err(CapError::NoSpace);
    }
    if receiver.free_caveat_blocks() < blocks {
        return Err(CapError::NoSpace);
    }
    // The objects that go with their capabilities; a refusal undoes the
    // claims already made and is the receiver's.
    let mut claims = ClaimSet { e: [None; MSG_MAX_CAPS] };
    let how = if need_transfer { MoveClaim::Task } else { MoveClaim::Kernel };
    for (i, x) in xs.iter().enumerate().filter(|(_, x)| !x.dup) {
        let Some((kind, _, resource)) = sender.peek_raw(x.handle) else { continue };
        match claim_move(kind, resource, from_tid, to_tid, how) {
            Ok(c) => claims.e[i] = c.then_some((kind, resource)),
            Err(e) => {
                claims.release_from(0, from_tid, to_tid);
                return Err(e);
            }
        }
    }
    *receiver_fault = false;
    // Every entry lands. Each step was checked above under the locks still
    // held, so none can fail; a failure means the locking changed, and is
    // reported rather than assumed away.
    for (k, (x, o)) in xs.iter().zip(out.iter_mut()).enumerate() {
        let refuse = |e: CapError| {
            claims.release_from(k, from_tid, to_tid);
            Err(e)
        };
        let (kind, perms, resource, ext, granted, w) = match xfer_plan(sender, from_key, x, need_transfer) {
            Ok(p) => p,
            Err(e) => return refuse(e),
        };
        let kids = !x.dup && sender.has_children(x.handle);
        let (w, taken) = if x.dup {
            let (c, t) = match sender.split_quota_for_copy(x.handle, w.caveats) {
                Ok(q) => q,
                Err(e) => return refuse(e),
            };
            (Warrant { caveats: c, ..w }, t)
        } else {
            (w, [0; crate::cap::CAVEATS_MAX])
        };
        let Some(h) = receiver.grant_warranted(kind, granted, resource, ext, w) else {
            if x.dup {
                sender.refund_quota_copy(x.handle, &taken);
            }
            return refuse(CapError::NoSpace);
        };
        *o = h;
        if x.dup {
            // The copy is a link of the sender's chain: revoking the slot it
            // came from revokes the copy.
            sender.note_child(x.handle);
            azos_decision::record(Rule::CapDerive, Verdict::Admit, to_key, [wref(to_key, *o), w.parent, w.expiry_ns]);
        } else {
            if !take_out(sender, from_key, x.handle, kids, to_key, receiver, *o) {
                receiver.delete_raw(*o);
                return refuse(CapError::Stale);
            }
            moved_event(from_idx, to_idx, kind, perms, granted, resource);
            moved.push(kind, resource);
        }
    }
    Ok(xs.len())
}

/// Undo a [`move_caps`] whose message went nowhere. `xs` are what the sender
/// asked; `got[k]` is the handle `xs[k]` took in `holder`.
///
/// A DUP copy is destroyed: the sender kept its own, so giving it back would
/// leave two. A MOVE goes back without the `TRANSFER` check (the copy may
/// sit below `TRANSFER`; putting it back is the kernel's). If those cannot
/// return (sender gone, or its table full) they are destroyed, so nothing
/// stays in a table whose task never accepted it. Returns how many of those
/// were lost (0 when every MOVE went back).
pub fn undo_move_caps(sender: u32, holder: u32, xs: &[CapXfer], got: &[CapHandle]) -> usize {
    let n = xs.len().min(got.len()).min(MSG_MAX_CAPS);
    let mut back = [CapXfer::new(CapHandle(0), false); MSG_MAX_CAPS];
    let mut nb = 0;
    for (x, h) in xs.iter().zip(got.iter()).take(n) {
        if x.dup {
            delete_moved(holder, *h);
        } else {
            back[nb].handle = *h;
            nb += 1;
        }
    }
    if nb == 0 || move_back(holder, sender, &back[..nb]) {
        return 0;
    }
    for x in &back[..nb] {
        delete_moved(holder, x.handle);
    }
    nb
}

/// [`move_caps`] without the `TRANSFER` check and with `keep`: `true` when every
/// entry went from `from_tid` to `to_tid`.
fn move_back(from_tid: u32, to_tid: u32, xs: &[CapXfer]) -> bool {
    let mut out = [CapHandle(0); MSG_MAX_CAPS];
    if xs.len() > MSG_MAX_CAPS {
        return false;
    }
    move_kernel(from_tid, to_tid, xs, &mut out[..xs.len()]).is_ok()
}

/// A kernel move between two tasks' tables: no `TRANSFER` is needed, and a
/// refusal does not consume the sender. Spawn lends a directory this way
/// (`Role::Dir`: the handle is the spawner's by `NODE_SUBDIR` and was never
/// sendable; the move list, checked by `spawn_handoff::plan`, authorises it).
/// Every other rule of [`move_caps`] holds. `out[k]` is the handle `xs[k]`
/// took in `to_tid`.
pub fn move_kernel(from_tid: u32, to_tid: u32, xs: &[CapXfer], out: &mut [CapHandle]) -> Result<usize, CapError> {
    if xs.len() > MSG_MAX_CAPS || out.len() < xs.len() {
        return Err(CapError::MissingPerms);
    }
    loop {
        let Some((from_idx, from_owner)) = slot_owner(from_tid) else { return Err(CapError::Stale) };
        let Some((to_idx, to_owner)) = slot_owner(to_tid) else { return Err(CapError::Stale) };
        if from_idx == to_idx {
            return Err(CapError::MissingPerms);
        }
        let (lo, hi) = if from_idx < to_idx { (from_idx, to_idx) } else { (to_idx, from_idx) };
        let lo_tab = CAP_TABLES[lo].lock();
        let hi_tab = CAP_TABLES[hi].lock();
        if !still_owned(from_idx, from_owner) || !still_owned(to_idx, to_owner) {
            continue;
        }
        let (sender, receiver) = if from_idx == lo { (&*lo_tab, &*hi_tab) } else { (&*hi_tab, &*lo_tab) };
        let mut moved = MovedSet::new();
        let mut receiver_fault = false;
        let r = move_caps_locked(
            sender,
            receiver,
            (from_idx, from_owner),
            (to_idx, to_owner),
            (from_tid, to_tid),
            xs,
            out,
            false,
            &mut moved,
            &mut receiver_fault,
        );
        drop(lo_tab);
        drop(hi_tab);
        notices();
        if r.is_ok() {
            moved.run(from_tid, to_tid);
        }
        return r;
    }
}
