// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host stand-in for `azos_sched`. `current_user_pt` and `current_task_tid` say who is calling. `update_user_brk` is the kernel's: `0` reads, anything else sets. `sys_mmap` and `sys_brk` take it as the base, so a `todo!()` here is zero mmap coverage.
//! The user copies keep the zero-length guard and the kernel-task branch. Whether a user VA is mapped, with USER and the right R/W bit, is the real `azos_mm::uaccess` walk. Every other signature matches the kernel and is `todo!()`. A plausible return would look like proof.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Who `handlers.rs` thinks is calling. `user_pt` of 0 is kernel context, the bypass.
static CURRENT_USER_PT: AtomicUsize = AtomicUsize::new(0);
static CURRENT_TASK_TID: AtomicU32 = AtomicU32::new(0);

/// The current task's program break — see [`update_user_brk`].
static USER_BRK: AtomicU64 = AtomicU64::new(0);

type OnceHook = std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>;
static AFTER_SHM_MAP: OnceHook = std::sync::Mutex::new(None);
static AT_MM_LOCK: OnceHook = std::sync::Mutex::new(None);

fn shim_run_once(hook: &OnceHook) {
    let f = hook.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(f) = f {
        f();
    }
}

/// Test-only: what another hart does once [`process::shm_map_at`] has
/// installed its leaves, before it returns to the map call. Runs once.
pub fn shim_after_shm_map(f: Box<dyn FnOnce() + Send>) {
    *AFTER_SHM_MAP.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
}

/// Test-only: what another thread does while the caller waits for the address-space lock. Runs once.
pub fn shim_at_mm_lock(f: Box<dyn FnOnce() + Send>) {
    *AT_MM_LOCK.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
}

/// The address spaces the tests' roots stand for, made the first time a
/// root is named ([`shim_space`]), as exec, spawn and fork make one for a new
/// root, and ended by [`shim_forget_space`].
static SPACES: std::sync::Mutex<Vec<azos_mm::aspace::SpaceRef>> = std::sync::Mutex::new(Vec::new());

/// Test-only: the address space of the root `pt`, made if it has none.
pub fn shim_space(pt: usize) -> azos_mm::aspace::SpaceRef {
    let mut v = SPACES.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(r) = v.iter().find(|r| r.root() == pt) {
        return *r;
    }
    let r = azos_mm::aspace::create(pt).expect("an address space for the root");
    v.push(r);
    r
}

/// Test-only: the address space of `pt` ends: its records go
/// (`pager::forget`), and the root names a new one from then on.
pub fn shim_forget_space(pt: usize) {
    let r = {
        let mut v = SPACES.lock().unwrap_or_else(|e| e.into_inner());
        v.iter().position(|r| r.root() == pt).map(|i| v.swap_remove(i))
    };
    if let Some(r) = r {
        azos_mm::pager::forget(r);
    }
}

/// Test-only: the address space of `pt` ends as a task's does
/// (`aspace::destroy`: its records, the object, then its tables, root
/// included), and the root names a new one from then on.
pub fn shim_end_space(pt: usize) {
    let r = {
        let mut v = SPACES.lock().unwrap_or_else(|e| e.into_inner());
        v.iter().position(|r| r.root() == pt).map(|i| v.swap_remove(i))
    };
    if let Some(r) = r {
        assert!(azos_mm::aspace::destroy(r).is_empty(), "no hart is on the root");
    }
}

/// Test-only: every address space ends. The arena is rebuilt between tests,
/// and a root a test never ended would greet the next test given the same
/// page with records it did not make.
pub fn shim_forget_all_spaces() {
    let v = core::mem::take(&mut *SPACES.lock().unwrap_or_else(|e| e.into_inner()));
    for r in v {
        azos_mm::pager::forget(r);
    }
}

/// Test-only control surface — not part of the real `azos_sched` API. The
/// current task runs on the address space of `pt` (made if it has none), or
/// on none for 0.
pub fn set_current_user_pt(pt: usize) {
    shim_assert_serial("set_user_pt");
    if pt != 0 {
        let _ = shim_space(pt);
        azos_mm::aspace::set_current_hook(current_aspace);
        azos_mm::aspace::set_root_hook(aspace_of_root);
    }
    CURRENT_USER_PT.store(pt, Ordering::SeqCst);
}

/// The address space the tests' root `pt` stands for, if one was made.
pub fn aspace_of_root(pt: usize) -> Option<azos_mm::aspace::SpaceRef> {
    SPACES.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|r| r.root() == pt).copied()
}

pub fn current_aspace() -> Option<azos_mm::aspace::SpaceRef> {
    let pt = CURRENT_USER_PT.load(Ordering::SeqCst);
    if pt == 0 {
        return None;
    }
    SPACES.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|r| r.root() == pt).copied()
}

/// Test-only control surface — not part of the real `azos_sched` API.
pub fn set_current_task_tid(tid: u32) {
    shim_assert_serial("set_tid");
    CURRENT_TASK_TID.store(tid, Ordering::SeqCst);
}

/// Test-only control surface — not part of the real `azos_sched` API.
/// Sets the break directly, including to `0`, which `update_user_brk`
/// itself cannot express (it reads on `0`). A never-initialised task really
/// does report a break of 0 — `scheduler.rs` zeroes `user_brk` at task
/// creation — which is exactly the null-base case `sys_mmap` refuses.
pub fn shim_set_brk(v: u64) {
    shim_assert_serial("shim_set_brk");
    shim_assert_serial("set_brk");
    USER_BRK.store(v, Ordering::SeqCst);
}

/// The per-task frame budget, mirrored from
/// `scheduler.rs`'s `mm_charge`/`mm_discharge`.
///
/// State, not behaviour, like `CURRENT_USER_PT` above: one counter and one
/// limit for "the current task", because this crate runs one task at a time.
/// The SEMANTICS are copied deliberately and must not drift — `0` means no
/// limit, a charge that would exceed the limit charges nothing, and the
/// discharge saturates at 0 rather than wrapping.
///
/// What the tests here can therefore prove is the WIRING in the pulled
/// `handlers.rs`: that `sys_mmap` charges before allocating and refuses over
/// budget, and that `sys_munmap` gives back what it actually freed. The real
/// counter lives on the task's Domain; this stands in for it, and is the
/// real `PageBudget` (`crates/core/mm/src/budget.rs`, pulled by the mm shim).
static BUDGET: azos_mm::budget::PageBudget = azos_mm::budget::PageBudget::new();

/// Test-only control surface — not part of the real `azos_sched` API.
pub fn shim_set_page_limit(limit: u32) {
    shim_assert_serial("shim_set_page_limit");
    shim_assert_serial("page_limit");
    BUDGET.set_limit(limit);
    BUDGET.reset();
}

/// Test-only control surface: how far requests may grow the current task's
/// limit (the row's `mem_pages_max`, as `scheduler::install_domain_mem` sets
/// it). After [`shim_set_page_limit`], which drops it.
pub fn shim_set_page_ceiling(ceiling: u32) {
    BUDGET.set_ceiling(ceiling);
}

/// Test-only control surface: `(limit, pages the limit grew by)`.
pub fn shim_page_limit_grown() -> (u32, u32) {
    (BUDGET.limit(), BUDGET.grown())
}

/// Test-only control surface: frames charged to the current task.
pub fn shim_user_pages() -> u32 {
    BUDGET.used()
}

/// A page restored from the pool: charged, never refused.
pub fn mm_charge_restore(pages: u32) {
    *RESTORE_SAW_PIN.lock().unwrap() = Some(thread_pins_memory(current_task_tid()));
    BUDGET.charge_restore(pages);
}

pub fn mm_charge(pages: u32) -> bool {
    shim_assert_serial("mm_charge");
    BUDGET.charge(pages)
}

/// `scheduler/budget.rs`'s request charge over the same budget.
pub fn mm_charge_request(pages: u32, may_grow: bool) -> bool {
    shim_assert_serial("mm_charge_request");
    BUDGET.charge_request(pages, may_grow).is_ok()
}

static CHARGE_TABLES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

static TABLE_KMEM: azos_mm::budget::KmemBudget = azos_mm::budget::KmemBudget::new();

pub fn shim_set_table_kmem_kib(kib: u32) {
    TABLE_KMEM.set_limit_kib(kib);
}

pub fn shim_table_kmem_bytes() -> u64 {
    TABLE_KMEM.used()
}

/// The page-table hook of `scheduler/budget.rs`, for the current task's root:
/// a table is charged like a page, one the first touch of a reserved page needs
/// is charged past the limit, and one that goes back is discharged.
fn table_hook(root: usize, what: azos_mm::vmm::TableCharge) -> bool {
    use azos_mm::vmm::TableCharge;
    if !CHARGE_TABLES.load(Ordering::SeqCst) {
        return true;
    }
    if root != current_user_pt() {
        if what == TableCharge::Return {
            let _ = PT_BUILD.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| Some(v.saturating_sub(1)));
        } else {
            PT_BUILD.fetch_add(1, Ordering::SeqCst);
        }
        return true;
    }
    let class = azos_mm::budget::KmemClass::PageTable;
    let bytes = azos_arch::mmu::PAGE_SIZE as u64;
    match what {
        TableCharge::Take => {
            if !mm_charge(1) { return false; }
            if TABLE_KMEM.charge(class, bytes).is_err() {
                mm_discharge(1);
                return false;
            }
            true
        }
        TableCharge::Promised => {
            TABLE_KMEM.charge_unrefused(class, bytes);
            BUDGET.charge_restore(1);
            true
        }
        TableCharge::Return => {
            TABLE_KMEM.discharge(class, bytes);
            mm_discharge(1);
            true
        }
    }
}

/// Tables built under a root that is not the current task's while tables are
/// charged (`scheduler/budget.rs`'s `pt_build`).
static PT_BUILD: AtomicU32 = AtomicU32::new(0);

pub fn take_current_pt_build() -> u32 {
    PT_BUILD.swap(0, Ordering::SeqCst)
}

/// Test-only control surface: page tables built for the current task's root
/// are charged to its budget (off: they are free, as every other row sees them).
pub fn shim_charge_tables(on: bool) {
    shim_assert_serial("shim_charge_tables");
    if on {
        azos_mm::vmm::set_table_hook(table_hook);
    }
    CHARGE_TABLES.store(on, Ordering::SeqCst);
}

pub fn mm_discharge(pages: u32) {
    BUDGET.discharge(pages);
}

/// Memory admission: a discharge posted for `tid` from another task. The stand-in
/// has one budget, the current task's; a posting for that TID lands on it.
pub fn mm_discharge_tid(tid: u32, pages: u32) {
    if tid == current_task_tid() {
        mm_discharge(pages);
    } else if task_aspace(tid).is_some() {
        OTHER.discharge(pages);
    }
}

// ── Demand paging ─────────────────────────────────────────────────
static SCHED_CLASS: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(3);
static OTHER_PT: std::sync::Mutex<Vec<(u32, usize)>> = std::sync::Mutex::new(Vec::new());
static OTHER: azos_mm::budget::PageBudget = azos_mm::budget::PageBudget::new();

/// Test-only control surface: the current task's scheduling class
/// (`SchedClass` discriminant; 3 = BestEffort, the default here).
pub fn shim_set_sched_class(class: u8) {
    shim_assert_serial("shim_set_sched_class");
    SCHED_CLASS.store(class, Ordering::SeqCst);
}

pub fn current_sched_params() -> (u32, u8) {
    (base_priority_of(current_task_tid()), SCHED_CLASS.load(Ordering::SeqCst))
}

/// Mirrors `scheduler::set_current_sched_params`: the previous base priority comes back, and the QoS hint is the class's.
pub fn set_current_sched_params(priority: u32, class_raw: u8) -> u32 {
    let (before, _) = current_sched_params();
    set_base(current_task_tid(), priority);
    SCHED_CLASS.store(class_raw, Ordering::SeqCst);
    if let Some(sc) = classes::sc_of(current_task_tid() as usize) {
        sc.set_qos(azos_abi::syscall_nr::QOS_DEFAULT);
    }
    before
}

/// The base priority each task was given with [`rt::set_base_priority`]; a
/// task not in the list has the default.
static BASE_PRIORITIES: std::sync::Mutex<Vec<(u32, u32)>> = std::sync::Mutex::new(Vec::new());

fn base_priority_of(tid: u32) -> u32 {
    BASE_PRIORITIES.lock().unwrap().iter().find(|&&(t, _)| t == tid).map_or(DEFAULT_PRIORITY, |&(_, p)| p)
}

/// Test-only control surface: the base priority of `tid` (the default if none was given).
pub fn shim_base_priority(tid: u32) -> u32 {
    base_priority_of(tid)
}

/// Does the thread `tid` count as real-time: a base priority in the band.
fn set_base(tid: u32, prio: u32) {
    let mut v = BASE_PRIORITIES.lock().unwrap();
    v.retain(|&(t, _)| t != tid);
    v.push((tid, prio));
    drop(v);
    shim_pin_task_memory(tid, prio < RT_PRIORITY_THRESHOLD);
}

/// What `mm_charge_restore` found: whether the current task pinned its memory
/// at the moment a page was restored for it (`None` before any restore).
static RESTORE_SAW_PIN: std::sync::Mutex<Option<bool>> = std::sync::Mutex::new(None);

/// Test-only control surface: the last restore's view of the pin, and forget it.
pub fn shim_take_restore_saw_pin() -> Option<bool> {
    RESTORE_SAW_PIN.lock().unwrap().take()
}

pub const IDLE_PRIORITY: u32 = 31;

/// The scheduling contexts and reservations `SYS_SCHEDCTL` reaches, as far as
/// the host harness needs them: a class follows the base priority.
pub mod sc {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Class {
        Stop,
        Dl,
        Rt,
        Fair,
    }
    /// The QoS hint of the current task.
    pub struct SchedContext(pub(super) std::sync::atomic::AtomicU32);
    impl SchedContext {
        pub fn qos(&self) -> u32 {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }
        pub fn set_qos(&self, q: u32) -> bool {
            self.0.store(q, std::sync::atomic::Ordering::SeqCst);
            true
        }
    }
}

pub mod classes {
    use super::sc::{Class, SchedContext};
    pub fn class_of(idx: usize) -> Option<Class> {
        Some(if super::base_priority_of(idx as u32) < super::RT_PRIORITY_THRESHOLD { Class::Rt } else { Class::Fair })
    }
    pub fn sc_of(_idx: usize) -> Option<&'static SchedContext> {
        static SC: SchedContext = SchedContext(std::sync::atomic::AtomicU32::new(azos_abi::syscall_nr::QOS_DEFAULT));
        Some(&SC)
    }
}

pub mod rt {
    pub struct Reservation {
        pub runtime_us: u64,
        pub period_us: u64,
        pub deadline_us: u64,
        pub cpu_mask: u64,
        pub band: bool,
        pub level: u32,
    }
    #[derive(Clone, Copy, Debug)]
    pub enum Refusal {
        NoRoom,
    }
    impl Refusal {
        pub fn status(self) -> azos_abi::error::Status {
            azos_abi::error::Status::Busy
        }
    }
    pub fn reserve_where_room(_idx: usize, _r: Reservation) -> Result<usize, Refusal> {
        Ok(0)
    }
    pub fn declare_and_enter(idx: usize, level: u32, _runtime_us: u64, _period_us: u64) -> Result<usize, Refusal> {
        set_base_priority(idx, level);
        Ok(0)
    }
    /// A task's slot is its tid here (`idx_for_tid`).
    pub fn set_base_priority(idx: usize, prio: u32) {
        super::set_base(idx as u32, prio);
    }
    pub fn withdraw(idx: usize, base: u32) {
        set_base_priority(idx, base);
    }
}

/// Test-only control surface: give task `tid` (not the current one) a
/// page-table root, and a budget of `limit` pages (0 = none) for
/// `mm_charge_request_tid`; resets its charge.
pub fn shim_set_other_task(tid: u32, pt: usize, limit: u32) {
    shim_assert_serial("shim_set_other_task");
    let mut v = OTHER_PT.lock().unwrap();
    v.retain(|&(t, _)| t != tid);
    v.push((tid, pt));
    OTHER.set_limit(limit);
    OTHER.reset();
}

/// Test-only control surface: how far requests may grow the other task's
/// limit (after [`shim_set_other_task`]).
pub fn shim_set_other_ceiling(ceiling: u32) {
    OTHER.set_ceiling(ceiling);
}

/// Test-only control surface: pages charged to the other task.
pub fn shim_other_pages() -> u32 {
    OTHER.used()
}

/// Test-only control surface: `(limit, pages the limit grew by)` of the other task.
pub fn shim_other_limit_grown() -> (u32, u32) {
    (OTHER.limit(), OTHER.grown())
}

pub fn task_aspace(tid: u32) -> Option<azos_mm::aspace::SpaceRef> {
    if tid == current_task_tid() {
        return current_aspace();
    }
    let pt = OTHER_PT.lock().unwrap().iter().find(|&&(t, _)| t == tid).map(|&(_, pt)| pt)?;
    (pt != 0).then(|| shim_space(pt))
}

pub fn mm_charge_request_tid(tid: u32, pages: u32, may_grow: bool) -> bool {
    if tid == current_task_tid() {
        return mm_charge_request(pages, may_grow);
    }
    if task_aspace(tid).is_none() {
        return false;
    }
    OTHER.charge_request(pages, may_grow).is_ok()
}

static MEM_LOCKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static MM_REFUSALS: AtomicU32 = AtomicU32::new(0);

static PINNED_TASKS: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());

/// Test-only control surface: the process `tid` pins its memory (its Domain is
/// `mem = "locked"`, or it is a real-time task), or stops.
pub fn shim_pin_task_memory(tid: u32, pinned: bool) {
    shim_assert_serial("shim_pin_task_memory");
    let mut v = PINNED_TASKS.lock().unwrap();
    v.retain(|&t| t != tid);
    if pinned {
        v.push(tid);
    }
}

/// Does reclaim leave the memory of thread `tid` alone (`scheduler::thread_pins_memory`)?
/// A task [`shim_pin_task_memory`] or [`shim_set_realtime`] named.
pub fn thread_pins_memory(tid: u32) -> bool {
    PINNED_TASKS.lock().unwrap().contains(&tid) || thread_is_realtime(tid)
}

static REALTIME_TASKS: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());

/// Every task [`thread_pins_memory`] answers for: the pinned and the real-time.
pub fn shim_pinning_tasks() -> Vec<u32> {
    let mut v = PINNED_TASKS.lock().unwrap().clone();
    v.extend(REALTIME_TASKS.lock().unwrap().iter().copied());
    v
}

/// Test-only control surface: make `tid` a real-time thread
/// (`scheduler::thread_is_realtime`), which also pins its memory.
pub fn shim_set_realtime(tid: u32, rt: bool) {
    shim_assert_serial("shim_set_realtime");
    let mut v = REALTIME_TASKS.lock().unwrap();
    v.retain(|&t| t != tid);
    if rt {
        v.push(tid);
    }
}

/// Is `tid` a real-time thread (`scheduler::thread_is_realtime`)?
pub fn thread_is_realtime(tid: u32) -> bool {
    REALTIME_TASKS.lock().unwrap().contains(&tid)
}

static GUARANTEED_TASKS: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());

/// Test-only control surface: give `tid` a reservation or a declared budget
/// (`scheduler::thread_has_guarantee`).
pub fn shim_set_guarantee(tid: u32, on: bool) {
    shim_assert_serial("shim_set_guarantee");
    let mut v = GUARANTEED_TASKS.lock().unwrap();
    v.retain(|&t| t != tid);
    if on {
        v.push(tid);
    }
}

/// Does `tid` hold a reservation or a declared budget (`scheduler::thread_has_guarantee`)?
pub fn thread_has_guarantee(tid: u32) -> bool {
    GUARANTEED_TASKS.lock().unwrap().contains(&tid)
}

/// Test-only control surface: mark the current task `mem = "locked"`.
pub fn shim_set_mem_locked(locked: bool) {
    shim_assert_serial("shim_set_mem_locked");
    MEM_LOCKED.store(locked, Ordering::SeqCst);
}

/// Test-only control surface: budget refusals counted outside `mm_charge`.
pub fn shim_mm_refusals() -> u32 {
    MM_REFUSALS.load(Ordering::SeqCst)
}

pub fn current_mem_locked() -> bool {
    MEM_LOCKED.load(Ordering::SeqCst)
}

static CLONE_INVARIANTS: AtomicU32 = AtomicU32::new(0);

/// Test-only control surface: forks refused because the parent's records
/// disagreed.
pub fn shim_clone_invariants() -> u32 {
    CLONE_INVARIANTS.load(Ordering::SeqCst)
}

pub fn note_clone_invariant() {
    CLONE_INVARIANTS.fetch_add(1, Ordering::SeqCst);
}

pub fn note_mm_quota_refusal() {
    MM_REFUSALS.fetch_add(1, Ordering::SeqCst);
}

/// Mirror of `azos_sched::MemSpec` (`crates/core/sched/src/process.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemSpec {
    pub limit: u32,
    pub locked: bool,
    pub row: u16,
    pub instances: u16,
    pub huge_mib: u16,
}

pub fn current_user_pt() -> usize {
    shim_assert_serial("current_user_pt");
    CURRENT_USER_PT.load(Ordering::SeqCst)
}

/// Stand-ins for the scheduler facts `sys_taskinfo` reports.
///
/// Fixed values, not `todo!()`: this crate's tests DO reach `sys_taskinfo`
/// (it is on the ABI-conformance surface), and what they check is the blob
/// LAYOUT and the short-buffer refusal — neither of which depends on the
/// numbers. A `todo!()` here would make a layout test panic for a reason that
/// has nothing to do with layout.
pub fn current_task_switches() -> (u64, u64) { (7, 3) }

/// Mirrors `azos_sched::current_task_hart`. Not 0, so a slot left unwritten
/// cannot pass for the answer.
pub fn current_task_hart() -> usize { 2 }

/// Mirrors `azos_sched::current_task_parent_tid`. Not 0 (no parent), so a
/// slot left unwritten cannot pass for the answer.
pub fn current_task_parent_tid() -> u32 { 5 }

/// Mirrors `azos_sched::task_priority`. `Some`, so the `unwrap_or(0)` in
/// the handler is not the path under test by accident.
pub fn task_priority(_tid: u32) -> Option<u32> { Some(16) }

/// Mirrors `azos_sched::TaskRow`.
#[derive(Clone, Copy)]
pub struct TaskRow {
    pub tid: u32,
    pub parent: u32,
    pub priority: u32,
    pub state: u8,
    pub name: [u8; 16],
}

/// No task table here: a handler that asks for a row gets none.
pub fn task_row(_tid: u32) -> Option<TaskRow> { None }

/// Which Domain each task is in, as `(tid, key)`: the tasks a test put in a
/// Domain with [`shim_bind_domain`], and no others.
static TASK_DOMAINS: std::sync::Mutex<Vec<(u32, u32)>> = std::sync::Mutex::new(Vec::new());

/// Test-only control surface — not part of the real `azos_sched` API. Put the
/// task `tid` in the Domain `key` (one made with `domain::create`), as the
/// kernel's `task_create` does for a task of its own.
pub fn shim_bind_domain(tid: u32, key: u32) {
    shim_assert_serial("shim_bind_domain");
    let mut t = TASK_DOMAINS.lock().unwrap_or_else(|e| e.into_inner());
    t.retain(|(x, _)| *x != tid);
    t.push((tid, key));
}

/// Test-only: `tid` is in no Domain any more (see [`shim_bind_domain`]).
pub fn shim_unbind_domain(tid: u32) {
    TASK_DOMAINS.lock().unwrap_or_else(|e| e.into_inner()).retain(|(x, _)| *x != tid);
}

static CAPS_SEE_DOMAINS: AtomicBool = AtomicBool::new(false);

/// Test-only, until [`shim_unbind_domains`]: the capability tables are the bound Domains' own, not one a task.
pub fn shim_caps_see_domains() {
    shim_assert_serial("shim_caps_see_domains");
    CAPS_SEE_DOMAINS.store(true, Ordering::SeqCst);
}

pub fn caps_see_domains() -> bool {
    CAPS_SEE_DOMAINS.load(Ordering::SeqCst)
}

/// Test-only: no task is in a Domain any more (see [`shim_bind_domain`]).
pub fn shim_unbind_domains() {
    CAPS_SEE_DOMAINS.store(false, Ordering::SeqCst);
    TASK_DOMAINS.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

/// The slot of a live task: the tid itself for a task [`shim_bind_domain`]
/// put in a Domain, and none for any other (the handlers use it to find a
/// domain key for the denial bucket, and fall back to the TID).
/// The row a task was seeded from (`crates/core/sched/src/seed_row.rs`):
/// every task here counts as seeded from row 0 (`sound_host`'s `mic_effect`
/// asks, but only when another suite of this crate installed the process-wide
/// topology slot, whose first row has no `mic` envelope; with the slot empty
/// it is not asked).
pub mod seed_row {
    static BOUND: std::sync::Mutex<Vec<(u32, usize)>> = std::sync::Mutex::new(Vec::new());

    pub fn row_of(tid: u32) -> Option<usize> {
        let bound = BOUND.lock().unwrap_or_else(|e| e.into_inner());
        Some(bound.iter().find(|(t, _)| *t == tid).map_or(0, |(_, row)| *row))
    }

    /// Seed `tid` from `row` instead of row 0.
    pub fn shim_bind_row(tid: u32, row: usize) {
        BOUND.lock().unwrap_or_else(|e| e.into_inner()).push((tid, row));
    }

    pub fn record_row(tid: u32, row: usize) {
        shim_bind_row(tid, row);
    }
}

/// The phase spans of a fork, which this suite does not measure.
pub mod prof {
    pub fn t() -> u64 { 0 }
    pub fn add(_phase: usize, _since: u64) {}
}

pub fn idx_for_tid(tid: u32) -> Option<usize> {
    TASK_DOMAINS.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|(x, _)| *x == tid).then_some(tid as usize)
}

static EXITING: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());

/// A task [`shim_set_exiting`] marked as ending.
pub fn tid_is_exiting(tid: u32) -> bool {
    EXITING.lock().unwrap_or_else(|e| e.into_inner()).contains(&tid)
}

/// Tasks that start ending after this many more [`live_idx_for_tid`] looks.
static EXIT_AFTER: std::sync::Mutex<Vec<(u32, usize)>> = std::sync::Mutex::new(Vec::new());

/// A task not marked ending ([`shim_set_exiting`]); every other one is live.
pub fn live_idx_for_tid(tid: u32) -> Option<usize> {
    let ends = {
        let mut v = EXIT_AFTER.lock().unwrap_or_else(|e| e.into_inner());
        match v.iter_mut().find(|e| e.0 == tid) {
            Some(e) if e.1 == 0 => true,
            Some(e) => {
                e.1 -= 1;
                false
            }
            None => false,
        }
    };
    if ends {
        shim_set_exiting(tid, true);
    }
    (!tid_is_exiting(tid)).then_some(tid as usize)
}

/// Test-only control surface: `tid` starts ending at its `looks`-th
/// [`live_idx_for_tid`] look from now (0: the next).
pub fn shim_exit_after_looks(tid: u32, looks: usize) {
    let mut v = EXIT_AFTER.lock().unwrap_or_else(|e| e.into_inner());
    v.retain(|e| e.0 != tid);
    v.push((tid, looks));
}

/// Test-only control surface: `tid` is ending (`on`) or not.
pub fn shim_set_exiting(tid: u32, on: bool) {
    if !on {
        EXIT_AFTER.lock().unwrap_or_else(|e| e.into_inner()).retain(|e| e.0 != tid);
    }
    let mut v = EXITING.lock().unwrap_or_else(|e| e.into_inner());
    v.retain(|&t| t != tid);
    if on {
        v.push(tid);
    }
}

/// The domain key of the task [`idx_for_tid`] named (`idx` is its tid here):
/// `0`, none, for any other.
pub fn task_domain(idx: usize) -> u32 {
    TASK_DOMAINS.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|(x, _)| *x as usize == idx).map_or(0, |&(_, k)| k)
}

/// Mirrors `azos_sched::domain_untouched`, over the tasks a test put in the Domain.
pub fn domain_untouched(key: u32) -> u32 {
    let members: Vec<u32> = TASK_DOMAINS.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|t| t.1 == key).map(|t| t.0).collect();
    members.into_iter().filter_map(task_aspace).map(azos_mm::pager::untouched_pages).sum::<usize>() as u32
}

/// Mirrors `azos_sched::tid_domain`: `None` for a task in no domain.
pub fn tid_domain(tid: u32) -> Option<u32> {
    idx_for_tid(tid).map(task_domain).filter(|&k| k != domain::NONE)
}

/// Mirrors `azos_sched::domain_shared` as `shims/ipc_sched` answers it: no
/// task is a member of a shared Domain in this world (the exit write-back of a
/// file mapping runs for every task).
pub fn domain_shared(_tid: u32) -> bool {
    false
}

/// No task's address space is known to the object table here: a mapping
/// record is matched by its Domain alone.
pub fn task_space_root(_tid: u32) -> usize {
    0
}

/// The priority a task created without one of its own gets
/// (`azos_sched::DEFAULT_PRIORITY`).
pub const DEFAULT_PRIORITY: u32 = 20;

static SPAWNED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
static SPAWN_REFUSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static WAKES: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());

/// Mirrors `azos_sched::try_task_create_affinity`: the task is recorded by
/// name and never runs (a host test has no scheduler); the slot is its
/// position. `None` while a test armed a refusal ([`shim_refuse_spawns`]).
pub fn try_task_create_affinity(
    name: &str,
    _entry_fn: fn(usize),
    _arg: usize,
    priority: u32,
    _affinity: i8,
) -> Option<usize> {
    if SPAWN_REFUSED.load(Ordering::SeqCst) {
        return None;
    }
    LAST_SPAWN_PRIORITY.store(priority, Ordering::SeqCst);
    let mut v = SPAWNED.lock().unwrap_or_else(|e| e.into_inner());
    v.push(name.to_string());
    Some(v.len())
}

static LAST_SPAWN_PRIORITY: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Test-only: the priority [`try_task_create_affinity`] last created a task at.
pub fn shim_last_spawn_priority() -> u32 {
    LAST_SPAWN_PRIORITY.load(Ordering::SeqCst)
}

/// Mirrors `azos_sched::tid_for_idx`: the TID of the task in slot `idx`.
pub fn tid_for_idx(idx: usize) -> Option<u32> {
    Some(1000 + idx as u32)
}

/// Test-only: the names of the tasks created since the last call, in order.
pub fn shim_take_spawned() -> Vec<String> {
    std::mem::take(&mut *SPAWNED.lock().unwrap_or_else(|e| e.into_inner()))
}

/// Test-only: task creation fails (the pool is full) while `refused`.
pub fn shim_refuse_spawns(refused: bool) {
    shim_assert_serial("shim_refuse_spawns");
    SPAWN_REFUSED.store(refused, Ordering::SeqCst);
}

/// Test-only: the TIDs woken since the last call (by `wq_wake_by_tid` or
/// `scheduler::wake_task_by_tid`), in order.
pub fn shim_wakes() -> Vec<u32> {
    std::mem::take(&mut *WAKES.lock().unwrap_or_else(|e| e.into_inner()))
}

/// Mirrors `azos_sched::wq_wake_by_tid`; recorded, see [`shim_wakes`].
pub fn wq_wake_by_tid(tid: u32) {
    WAKES.lock().unwrap_or_else(|e| e.into_inner()).push(tid);
}

/// Mirrors `azos_sched::wq_block_current`: returns at once, as a wake would.
pub fn wq_block_current() {}

pub fn current_task_tid() -> u32 {
    shim_assert_serial("current_task_tid");
    CURRENT_TASK_TID.load(Ordering::SeqCst)
}

/// The running task's slot and TID, as `azos_sched::current_task_slot`
/// answers it: a slot only for a task [`idx_for_tid`] knows.
pub fn current_task_slot() -> Option<(usize, u32)> {
    let tid = current_task_tid();
    idx_for_tid(tid).map(|i| (i, tid))
}

/// The real typed pointers (front uaccess-pin) over the copies below, as the
/// kernel's `azos_sched` exports them.
#[path = "../../../../../../crates/core/sched/src/uptr.rs"]
pub mod uptr;
pub use uptr::{Efault, Pod, UserCStr, UserPtr, UserSlice};

/// The front transcribed from `crates/core/sched/src/process.rs`; the loop is
/// the real `azos_mm::uaccess::copy_in`. See the module doc.
pub fn copy_from_user(kernel_dst: *mut u8, user_src: usize, len: usize) -> bool {
    if len == 0 { return true; }
    if user_src.checked_add(len).is_none() { return false; }
    let user_pt = current_user_pt();
    if user_pt == 0 {
        unsafe { core::ptr::copy_nonoverlapping(user_src as *const u8, kernel_dst, len); }
        return true;
    }
    azos_mm::uaccess::copy_in(user_pt, kernel_dst, user_src, len)
}

/// As [`copy_from_user`]: the resident read is the real `azos_mm::uaccess::copy_in_resident`.
pub fn copy_from_user_resident(kernel_dst: *mut u8, user_src: usize, len: usize) -> bool {
    if user_src.checked_add(len).is_none() { return false; }
    let user_pt = current_user_pt();
    if user_pt == 0 {
        unsafe { core::ptr::copy_nonoverlapping(user_src as *const u8, kernel_dst, len); }
        return true;
    }
    azos_mm::uaccess::copy_in_resident(user_pt, kernel_dst, user_src, len) == len
}

/// As the kernel's, over the real copies.
pub fn user_copy_resident(user: usize, kernel: *mut u8, len: usize, to_user: bool) -> usize {
    match current_user_pt() {
        0 => 0,
        pt if to_user => azos_mm::uaccess::copy_out_resident(pt, user, kernel, len),
        pt => azos_mm::uaccess::copy_in_resident(pt, kernel, user, len),
    }
}

/// Transcribed from `crates/core/sched/src/process.rs`. It uses the PROBE, not `translate_user(.., true)`:
/// asking whether a write would be permitted must not break a COW page, which
/// is what production does.
/// Mirrors `process.rs`'s `user_range_writable`: the same walk `copy_to_user`
/// does, with the same write permission, but without writing anything.
///
/// Not a stand-in — it goes through the real `vmm::translate_user` against the
/// real page table this harness builds, which is the whole point. The two
/// handlers it guards consume something before copying, and a model walker
/// would let a test claim they are safe without ever touching a page table.
pub fn user_range_writable(user_dst: usize, len: usize) -> bool {
    use azos_arch::mmu::PAGE_SIZE;
    if len == 0 { return true; }
    if user_dst.checked_add(len).is_none() { return false; }
    let user_pt = current_user_pt();
    if user_pt == 0 { return true; }
    let mut done = 0usize;
    while done < len {
        let va = user_dst + done;
        if !azos_mm::vmm::user_write_would_be_permitted(user_pt, va) { return false; }
        done += (PAGE_SIZE - (va & (PAGE_SIZE - 1))).min(len - done);
    }
    true
}

/// Mirrors `process.rs`'s `user_range_prepare_write`. The difference from the
/// probe above is the whole point and must survive transcription: this one
/// goes through `translate_user(.., true)`, so a COW leaf is BROKEN here — and
/// the physical address the VA resolves to moves, which is what lets a test
/// tell the two apart without a PTE-flags accessor.
pub fn user_range_prepare_write(user_dst: usize, len: usize) -> bool {
    use azos_arch::mmu::PAGE_SIZE;
    if len == 0 { return true; }
    if user_dst.checked_add(len).is_none() { return false; }
    let user_pt = current_user_pt();
    if user_pt == 0 { return true; }
    let mut done = 0usize;
    while done < len {
        let va = user_dst + done;
        if azos_mm::vmm::translate_user(user_pt, va, true).is_none() { return false; }
        done += (PAGE_SIZE - (va & (PAGE_SIZE - 1))).min(len - done);
    }
    true
}

/// As [`copy_from_user`]: the loop is the real `azos_mm::uaccess::copy_out`.
pub fn copy_to_user(user_dst: usize, kernel_src: *const u8, len: usize) -> bool {
    if len == 0 { return true; }
    if user_dst.checked_add(len).is_none() { return false; }
    let user_pt = current_user_pt();
    if user_pt == 0 {
        unsafe { core::ptr::copy_nonoverlapping(kernel_src, user_dst as *mut u8, len); }
        return true;
    }
    azos_mm::uaccess::copy_out(user_pt, user_dst, kernel_src, len)
}

/// The front transcribed from `crates/core/sched/src/process.rs`, as
/// `copy_from_user`'s; the per-page scan is the real `azos_mm::uaccess::cstr_in`.
///
/// This was `todo!()` until `file_ops_seam.rs` became the first test in the
/// crate to drive a ring-3 path through it. The stub was honest: the note said
/// "not reached by any test in this crate", and it was true, because the file
/// syscalls had no host coverage at all.
pub fn copy_cstr_from_user(dst: &mut [u8], user_ptr: usize) -> Option<usize> {
    let hook = *CSTR_COPIED.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(f) = hook {
        f();
    }
    copy_cstr_inner(dst, user_ptr)
}

static CSTR_COPIED: std::sync::Mutex<Option<fn()>> = std::sync::Mutex::new(None);

/// Run `f` before every `copy_cstr_from_user`, so a test can change the user's memory between two copies of one name.
pub fn shim_before_cstr_copy(f: Option<fn()>) {
    *CSTR_COPIED.lock().unwrap_or_else(|e| e.into_inner()) = f;
}

fn copy_cstr_inner(dst: &mut [u8], user_ptr: usize) -> Option<usize> {
    let user_pt = current_user_pt();
    let mut len = 0usize;

    if user_pt == 0 {
        // Kernel task — trusted, identity-mapped. Bounded by `dst`.
        loop {
            if len >= dst.len() { return None; }
            let va = user_ptr.checked_add(len)?;
            let b = unsafe { *(va as *const u8) };
            dst[len] = b;
            if b == 0 { return Some(len); }
            len += 1;
        }
    }

    // User task — the real per-page loop.
    azos_mm::uaccess::cstr_in(user_pt, dst, user_ptr)
}

/// Marker every panic from here carries — V1.8's kill path is the first
/// caller in this crate — so a test can tell "the task was killed here" from
/// any other panic (`#[should_panic(expected = ...)]`, or a
/// `catch_unwind` that inspects [`shim_take_exit_codes`] afterwards to prove
/// ordering against another recorder, e.g. the trace ring in `shims/ipc`).
/// Mirrors `azos_sched::RT_PRIORITY_THRESHOLD`: below it a task is real-time.
pub const RT_PRIORITY_THRESHOLD: u32 = 12;

pub const TASK_EXIT_MARKER: &str = "SHIM_TASK_EXIT_WITH_CODE";

static EXIT_CODES: std::sync::Mutex<Vec<i32>> = std::sync::Mutex::new(Vec::new());

/// The real function is `-> !`: it never returns, whether by switching to
/// another task (production) or, here, by panicking. A `todo!()` would have
/// worked too (it also diverges) but would not let a test tell "reached
/// here with the right code" from "reached a `todo!()` somewhere else
/// entirely" — see `st/src/unit6_contain.rs`'s `MMIO stand-in` tests
/// for exactly that ambiguity, which this avoids with its own
/// distinct marker and a recorded code.
pub fn task_exit_with_code(code: i32) -> ! {
    shim_assert_serial("exit");
    EXIT_CODES.lock().unwrap_or_else(|e| e.into_inner()).push(code);
    panic!("{TASK_EXIT_MARKER}: code={code}");
}

/// Mirrors `azos_sched::task_exit`: a task that returns from its body exits with 0.
pub fn task_exit() -> ! {
    task_exit_with_code(0)
}

/// Mirrors `azos_sched::wait`: only `task_block` is named by a caller in this crate.
pub mod wait {
    pub fn task_block(reason: crate::WaitReason) {
        crate::task_block(reason)
    }
}

/// Test-only control surface: every code passed to [`task_exit_with_code`]
/// since the last call.
pub fn shim_take_exit_codes() -> Vec<i32> {
    std::mem::take(&mut *EXIT_CODES.lock().unwrap_or_else(|e| e.into_inner()))
}

/// `todo!()` unless a test armed it with [`shim_arm_yield`]; armed, it only
/// counts. Unarmed stays the default so that a handler which yields where a
/// test did not expect it still panics instead of quietly looping.
pub fn task_yield() {
    let mut g = YIELDS.lock().unwrap_or_else(|e| e.into_inner());
    match g.as_mut() {
        Some(n) => *n += 1,
        None => todo!("not reached by any test in this crate"),
    }
}

static YIELDS: std::sync::Mutex<Option<u64>> = std::sync::Mutex::new(None);

/// Test-only control surface: make [`task_yield`] count instead of panic.
pub fn shim_arm_yield() {
    shim_assert_serial("shim_arm_yield");
    *YIELDS.lock().unwrap_or_else(|e| e.into_inner()) = Some(0);
}

/// Test-only control surface: back to `todo!()`.
pub fn shim_disarm_yield() {
    *YIELDS.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Test-only control surface: yields counted since [`shim_arm_yield`]
/// (`None` when unarmed).
pub fn shim_yields() -> Option<u64> {
    *YIELDS.lock().unwrap_or_else(|e| e.into_inner())
}

/// One exit notice as the real `exit_note.rs` table keeps it: which parent
/// may reap it, which child it names, the child's exit code and the key of
/// the Domain the child ran in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShimExitNote {
    pub parent: u32,
    pub child: u32,
    pub code: i32,
    pub domain: u32,
}

/// The notice table [`take_exit_note`] and [`take_exit_note_for`] read, plus
/// the (parent, child) pairs that exist but have not exited. `None` means no
/// test programmed it, and then both readers are `todo!()` as before: a
/// handler test that reached the table without meaning to must still panic.
struct ExitTable {
    notes: Vec<ShimExitNote>,
    alive: Vec<(u32, u32)>,
    live_domains: Vec<(u32, u32)>,
    asked: Vec<(u32, Option<u32>)>,
}

static EXIT_TABLE: std::sync::Mutex<Option<ExitTable>> = std::sync::Mutex::new(None);

/// Test-only control surface: program the notice table.
pub fn shim_program_exit_notes(notes: &[ShimExitNote], alive: &[(u32, u32)]) {
    *EXIT_TABLE.lock().unwrap_or_else(|e| e.into_inner()) = Some(ExitTable {
        notes: notes.to_vec(),
        alive: alive.to_vec(),
        live_domains: Vec::new(),
        asked: Vec::new(),
    });
}

/// Test-only control surface: forget the table (back to `todo!()`), and
/// return the notices still unread plus every `(parent, child?)` the readers
/// were asked for, in order.
pub fn shim_take_exit_table() -> Option<(Vec<ShimExitNote>, Vec<(u32, Option<u32>)>)> {
    EXIT_TABLE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .map(|t| (t.notes, t.asked))
}

/// Destructive read of the first notice `parent_tid` may reap — the real
/// function's contract (`crates/core/sched/src/exit_note.rs`).
pub fn take_exit_note(parent_tid: u32) -> Option<(u32, i32)> {
    let mut g = EXIT_TABLE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(t) = g.as_mut() else { todo!("not reached by any test in this crate") };
    t.asked.push((parent_tid, None));
    let i = t.notes.iter().position(|n| n.parent == parent_tid)?;
    let n = t.notes.remove(i);
    Some((n.child, n.code))
}

/// Destructive read of the notice of the child of `parent_tid` that ran in
/// `domain`: `NotYet` while `(parent_tid, domain)` is programmed live (a child
/// of this parent still in that Domain), `NotOurs` for anything else.
pub fn take_exit_note_of_domain(parent_tid: u32, domain: u32) -> Result<(u32, i32), WaitpidMiss> {
    let mut g = EXIT_TABLE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(t) = g.as_mut() else { todo!("not reached by any test in this crate") };
    t.asked.push((parent_tid, None));
    if let Some(i) = t.notes.iter().position(|n| n.parent == parent_tid && n.domain == domain && domain != 0) {
        let n = t.notes.remove(i);
        return Ok((n.child, n.code));
    }
    if t.live_domains.contains(&(parent_tid, domain)) {
        return Err(WaitpidMiss::NotYet);
    }
    Err(WaitpidMiss::NotOurs)
}

/// The Domain of the ended child `child_tid` of `parent_tid`, while its
/// notice is programmed.
pub fn exit_note_domain(parent_tid: u32, child_tid: u32) -> Option<u32> {
    let g = EXIT_TABLE.lock().unwrap_or_else(|e| e.into_inner());
    let t = g.as_ref()?;
    t.notes.iter().find(|n| n.parent == parent_tid && n.child == child_tid).map(|n| n.domain).filter(|&d| d != 0)
}

/// Test-only control surface: the `(parent, domain)` pairs whose child is
/// alive, for [`take_exit_note_of_domain`]. Programs an empty table first if
/// none is.
pub fn shim_set_live_domains(live: &[(u32, u32)]) {
    let mut g = EXIT_TABLE.lock().unwrap_or_else(|e| e.into_inner());
    let t = g.get_or_insert_with(|| ExitTable { notes: Vec::new(), alive: Vec::new(), live_domains: Vec::new(), asked: Vec::new() });
    t.live_domains = live.to_vec();
}

/// Mirrors `azos_sched::WaitpidMiss`. `handlers.rs`'s `sys_waitpid`
/// matches on it, so the shape must exist even though no test in this crate
/// reaches the function that produces it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WaitpidMiss {
    NotYet,
    NotOurs,
}

/// Destructive read of `child_tid`'s notice: `NotYet` for a child of this
/// parent that has not exited, `NotOurs` for anything else — a notice owned by
/// another parent included.
pub fn take_exit_note_for(
    parent_tid: u32,
    child_tid: u32,
) -> Result<(u32, i32), WaitpidMiss> {
    let mut g = EXIT_TABLE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(t) = g.as_mut() else { todo!("not reached by any test in this crate") };
    t.asked.push((parent_tid, Some(child_tid)));
    if let Some(i) = t.notes.iter().position(|n| n.child == child_tid) {
        if t.notes[i].parent != parent_tid {
            return Err(WaitpidMiss::NotOurs);
        }
        let n = t.notes.remove(i);
        return Ok((n.child, n.code));
    }
    if t.alive.contains(&(parent_tid, child_tid)) {
        return Err(WaitpidMiss::NotYet);
    }
    Err(WaitpidMiss::NotOurs)
}

/// A Linux task's mmap cursor (`Task::user_mmap_low`), and whether the
/// current task is a Linux one (`scheduler::current_is_linux`).
static USER_MMAP_LOW: AtomicU64 = AtomicU64::new(0);
static CURRENT_IS_LINUX: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Test-only control surface — not part of the real `azos_sched` API.
pub fn shim_set_linux(linux: bool) {
    shim_assert_serial("shim_set_linux");
    CURRENT_IS_LINUX.store(linux, Ordering::SeqCst);
}

/// The kernel's semantics verbatim (`scheduler::update_user_mmap_low`):
/// `addr == 0` reads the cursor, anything else stores it; the value is
/// returned either way.
pub fn update_user_mmap_low(addr: u64) -> u64 {
    if addr != 0 {
        USER_MMAP_LOW.store(addr, Ordering::SeqCst);
    }
    USER_MMAP_LOW.load(Ordering::SeqCst)
}

/// `process::USER_MMAP_FLOOR` / `USER_MMAP_CEILING`, restated: the floor is the
/// break's ceiling (`USER_LOW_MAX`, 32 MiB), the ceiling the vDSO page
/// (`azos_abi::vdso::VDSO_USER_BASE`).
pub fn user_mmap_area() -> (usize, usize) {
    (0x0200_0000, azos_abi::vdso::VDSO_USER_BASE)
}

/// The kernel's `current_vdso_base`, over the tests' current space.
pub fn current_vdso_base() -> usize {
    current_aspace().map_or(azos_abi::vdso::VDSO_USER_BASE, |s| s.vdso_base())
}

/// The kernel's semantics verbatim (`scheduler.rs:3147`): `addr == 0` reads
/// the current break; anything else stores it and echoes it back.
pub fn update_user_brk(addr: u64) -> u64 {
    if addr == 0 {
        USER_BRK.load(Ordering::SeqCst)
    } else {
        USER_BRK.store(addr, Ordering::SeqCst);
        addr
    }
}

// ── The seccomp image table, real ───────────────────────────────────────────
//
// `handlers.rs` calls `azos_caps::seccomp::image_digest` and
// `image_for_digest` before every ring-3 exec. Those are pulled in whole from
// `crates/core/caps/src/seccomp.rs`, with the table it `include!`s from $AZOS_OUT/build/, so
// a test here refuses and accepts exactly the images the kernel does. The two
// modules below are what that file reaches for: `filter.rs` itself, and the
// current task's filter held in a static instead of a TCB slot.

#[expect(dead_code, reason = "The scheduler shim shares filter types without every scheduling path")]
#[path = "../../../../../../crates/core/sched/src/filter.rs"]
pub mod filter;

/// The real pure-data futex table; [`futex`] below is the edge's view of it.
#[path = "../../../../../../crates/core/sched/src/futex_table.rs"]
pub mod futex_table;

pub mod task {
    pub use crate::filter::{SyscallFilter, TaskInit, SYSCALL_FILTER_MAX};
    pub use azos_limits::MAX_TASKS;
    /// Mirrors `azos_sched::task`'s.
    pub const DEFAULT_SCHED_CLASS_RAW: u8 = 3;
}

/// The real Domain table, with the parent links and the subtree policy
/// (`domain::refusal`, `check_create`): `families::creation_gate` asks it.
/// A test makes its own Domains (`domain::create`, `set_policy`) and puts a
/// task in one with [`shim_bind_domain`].
#[path = "../../../../../../crates/core/sched/src/domain.rs"]
pub mod domain;

/// `DOMAIN_TASKINFO` calls the switch census's dump (`crates/core/sched/src/
/// swcensus.rs`), which compiles to nothing without `SWITCH_CENSUS`.
pub mod swcensus {
    #[inline(always)]
    pub fn dump_window() {}
}

#[path = "../../../../../../crates/core/sched/src/spawn/stack.rs"]
pub mod startup_stack;

#[path = "../../../../../../crates/core/sched/src/spawn/buffer.rs"]
mod spawn_buffer;
pub mod spawn {
    pub use crate::spawn_buffer::SpawnBuffer;
}

pub mod scheduler {
    pub fn row_note_start(_row: u16, _now: u64) {}
    pub fn current_stop_request() -> Option<()> {
        crate::current_task_killed().then_some(())
    }
    pub mod signal {
        std::thread_local! {
            pub static DELIVERABLE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        }
        pub fn current_deliverable() -> bool { DELIVERABLE.get() }
    }

    pub fn current_domain() -> Option<crate::domain::Key> {
        crate::tid_domain(crate::current_task_tid())
    }

    /// `power.rs` asks the freezer for a full wake. A test says whether a freeze is on.
    pub mod freezer {
        use std::sync::atomic::{AtomicBool, Ordering};

        static ON: AtomicBool = AtomicBool::new(false);

        pub fn shim_set_on(on: bool) {
            ON.store(on, Ordering::SeqCst);
        }

        pub fn request_full() -> bool {
            ON.load(Ordering::SeqCst)
        }
    }

    /// One `domain_stop` the shim was asked for: the Domain, subtree, force and
    /// the reason the stop records.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ShimStop {
        pub key: crate::domain::Key,
        pub subtree: bool,
        pub force: bool,
        pub reason: azos_abi::ushell::StopReason,
    }

    static STOPS: std::sync::Mutex<Vec<ShimStop>> = std::sync::Mutex::new(Vec::new());
    static STOP_TOLD: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);

    /// Mirrors `scheduler::domain_stop`: records the stop, as the real one
    /// records it in each target's stop word, and answers how many tasks were
    /// told ([`shim_set_stop_told`], 1 unless a test sets another).
    pub fn domain_stop(key: crate::domain::Key, subtree: bool, force: bool, reason: azos_abi::ushell::StopReason) -> usize {
        STOPS.lock().unwrap_or_else(|e| e.into_inner()).push(ShimStop { key, subtree, force, reason });
        STOP_TOLD.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Test-only: what [`domain_stop`] answers.
    pub fn shim_set_stop_told(n: usize) {
        STOP_TOLD.store(n, std::sync::atomic::Ordering::SeqCst);
    }

    /// Test-only: the stops recorded since the last call.
    pub fn shim_take_stops() -> Vec<ShimStop> {
        std::mem::take(&mut *STOPS.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// `DOMAIN_WAIT`'s sleeping form marks its waiter; nothing wakes it here.
    pub fn set_current_waits_child(_on: bool) {}

    /// A waiter for any child is told `NotChild` when it has none.
    pub fn has_reapable_child(_parent: u32) -> bool { true }

    /// Test-only: `child`'s parent task is `parent`.
    pub fn shim_set_parent(child: u32, parent: u32) {
        let mut t = PARENTS.lock().unwrap_or_else(|e| e.into_inner());
        t.retain(|(c, _)| *c != child);
        t.push((child, parent));
    }

    static PARENTS: std::sync::Mutex<Vec<(u32, u32)>> = std::sync::Mutex::new(Vec::new());

    /// Mirrors `scheduler::parent_of_tid` over the parents a test set with
    /// [`shim_set_parent`]: 0 when none was set.
    pub fn parent_of_tid(tid: u32) -> u32 {
        let t = PARENTS.lock().unwrap_or_else(|e| e.into_inner());
        t.iter().find(|(c, _)| *c == tid).map_or(0, |&(_, p)| p)
    }

    /// Mirrors `scheduler::task_is_ancestor` over the parents a test set with
    /// [`shim_set_parent`] (at most 8 steps).
    pub fn task_is_ancestor(caller: u32, target: u32) -> bool {
        let t = PARENTS.lock().unwrap_or_else(|e| e.into_inner());
        let mut at = target;
        for _ in 0..8 {
            let Some(&(_, p)) = t.iter().find(|(c, _)| *c == at) else { return false };
            if p == caller {
                return true;
            }
            at = p;
        }
        false
    }

    use crate::filter::SyscallFilter;
    use std::sync::Mutex;

    /// Mirrors `scheduler::current_is_linux` (set by `shim_set_linux`).
    pub fn current_is_linux() -> bool {
        super::CURRENT_IS_LINUX.load(super::Ordering::SeqCst)
    }

    /// The running task's own priority (`scheduler::current_task_base_priority`):
    /// what io_ring's RT hand-off asks. 20 (outside the RT band) unless a test
    /// sets another with [`shim_set_base_priority`].
    static BASE_PRIO: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(20);
    pub fn current_task_base_priority() -> u32 {
        BASE_PRIO.load(std::sync::atomic::Ordering::SeqCst)
    }
    /// Mirrors `scheduler::task_base_priority`: the base priority given to `tid`,
    /// not [`crate::task_priority`]'s fixed effective one.
    pub fn task_base_priority(tid: u32) -> Option<u32> {
        Some(crate::base_priority_of(tid))
    }
    pub fn shim_set_base_priority(p: u32) {
        crate::shim_assert_serial("shim_set_base_priority");
        BASE_PRIO.store(p, std::sync::atomic::Ordering::SeqCst);
    }

    /// Mirrors `scheduler::take_current_forced_exit`: the exit code
    /// of a forced stop pending for the current task. A test arms one with
    /// [`shim_set_forced_exit`]; consumed on read, as the real one is.
    pub fn take_current_forced_exit() -> Option<i32> {
        FORCED_EXIT.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    static FORCED_EXIT: Mutex<Option<i32>> = Mutex::new(None);

    /// Test-only: a forced stop with exit code `code` is pending for the
    /// current task.
    pub fn shim_set_forced_exit(code: Option<i32>) {
        crate::shim_assert_serial("shim_set_forced_exit");
        *FORCED_EXIT.lock().unwrap_or_else(|e| e.into_inner()) = code;
    }

    /// Test-only: the scheduler facts above back to their boot values -- no
    /// filter on the current task or any other, no forced stop pending, the
    /// default priority, no subreaper mark.
    ///
    /// A test that arms a profile and does not take it down again (three
    /// `invoke_guards` tests end with an enforcing filter) leaves the NEXT
    /// test's first syscall to be killed by it, at `task_exit_with_code`:
    /// about 1 run in 300, in whichever module the lock went to next.
    pub fn shim_reset() {
        crate::shim_assert_serial("scheduler::shim_reset");
        *FORCED_EXIT.lock().unwrap_or_else(|e| e.into_inner()) = None;
        crate::TASK_KILLED.store(false, std::sync::atomic::Ordering::SeqCst);
        BASE_PRIO.store(20, std::sync::atomic::Ordering::SeqCst);
        *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = SyscallFilter::disabled();
        BY_TID.lock().unwrap_or_else(|e| e.into_inner()).clear();
        SUBREAPER.store(false, std::sync::atomic::Ordering::SeqCst);
    }

    /// Mirror of `scheduler::VdsoFacts`, field for field.
    #[derive(Clone, Copy)]
    pub struct VdsoFacts {
        pub idx: usize,
        pub tid: u32,
        pub switches_voluntary: u64,
        pub switches_preempted: u64,
        pub syscalls: u64,
        pub ready_site: u16,
        pub hart: usize,
    }

    /// Mirrors `scheduler::wake_task_by_tid`'s signature. Records the wake
    /// ([`crate::shim_wakes`]); nothing is asleep on the host.
    pub fn wake_task_by_tid(tid: u32, _pred: &dyn Fn(&crate::WaitReason) -> bool) -> bool {
        crate::WAKES.lock().unwrap_or_else(|e| e.into_inner()).push(tid);
        true
    }

    /// Mirrors `scheduler::current_task_vdso_facts`: slot 0, the shim's
    /// current TID, the shim's fixed switch counts.
    pub fn current_task_vdso_facts() -> Option<VdsoFacts> {
        let (v, p) = crate::current_task_switches();
        Some(VdsoFacts {
            idx: 0,
            tid: crate::current_task_tid(),
            switches_voluntary: v,
            switches_preempted: p,
            syscalls: crate::domain::calls(0),
            ready_site: 4,
            hart: crate::current_task_hart(),
        })
    }

    static CURRENT: Mutex<SyscallFilter> = Mutex::new(SyscallFilter::disabled());

    pub fn current_syscall_filter() -> SyscallFilter {
        *CURRENT.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_current_syscall_filter(f: SyscallFilter) {
        crate::shim_assert_serial("set_current_syscall_filter");
        *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = f;
    }

    /// Mirrors `scheduler::current_syscall_verdict`: the real
    /// `SyscallFilter::verdict_for` on the current task's filter.
    pub fn current_syscall_verdict(num: u64) -> crate::filter::FilterVerdict {
        current_syscall_filter().verdict_for(num)
    }

    /// Mirrors `scheduler::current_iface_verdict`: the real
    /// `SyscallFilter::iface_verdict` on the current task's filter.
    pub fn current_iface_verdict(key: u16) -> crate::filter::FilterVerdict {
        current_syscall_filter().iface_verdict(key)
    }

    /// Filters of tasks other than the current one, by TID.
    static BY_TID: Mutex<Vec<(u32, SyscallFilter)>> = Mutex::new(Vec::new());

    /// Test-only: give task `tid` the filter `f` (replacing any), for
    /// [`task_syscall_verdict`]; `None` forgets the task.
    pub fn shim_set_task_filter(tid: u32, f: Option<SyscallFilter>) {
        crate::shim_assert_serial("shim_set_task_filter");
        let mut v = BY_TID.lock().unwrap_or_else(|e| e.into_inner());
        v.retain(|(t, _)| *t != tid);
        if let Some(f) = f {
            v.push((tid, f));
        }
    }

    /// Mirrors `scheduler::task_syscall_verdict`: `None` for a TID the shim
    /// was given no filter for (no live task).
    pub fn task_syscall_verdict(tid: u32, num: u64) -> Option<crate::filter::FilterVerdict> {
        let v = BY_TID.lock().unwrap_or_else(|e| e.into_inner());
        v.iter().find(|(t, _)| *t == tid).map(|(_, f)| f.verdict_for(num))
    }

    static SUBREAPER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    /// Mirrors `scheduler::task_subreaper`: `Some(on)` sets the mark, `None`
    /// only reads it; the mark afterwards.
    pub fn task_subreaper(set: Option<bool>) -> bool {
        if let Some(on) = set {
            SUBREAPER.store(on, std::sync::atomic::Ordering::SeqCst);
        }
        SUBREAPER.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Mirrors `scheduler::current_op_verdict`: the real
    /// `SyscallFilter::op_verdict` on the current task's filter.
    pub fn current_op_verdict(kind: u8, class: u8) -> crate::filter::FilterVerdict {
        current_syscall_filter().op_verdict(kind, class)
    }

    /// Mirrors `scheduler::task_op_verdict`: `None` for a TID the shim was
    /// given no filter for.
    pub fn task_op_verdict(tid: u32, kind: u8, class: u8) -> Option<crate::filter::FilterVerdict> {
        let v = BY_TID.lock().unwrap_or_else(|e| e.into_inner());
        v.iter().find(|(t, _)| *t == tid).map(|(_, f)| f.op_verdict(kind, class))
    }

    /// Mirrors `scheduler::task_iface_verdict`: `None` for a TID the shim
    /// was given no filter for.
    pub fn task_iface_verdict(tid: u32, key: u16) -> Option<crate::filter::FilterVerdict> {
        let v = BY_TID.lock().unwrap_or_else(|e| e.into_inner());
        v.iter().find(|(t, _)| *t == tid).map(|(_, f)| f.iface_verdict(key))
    }
}

#[path = "../../../../../../crates/core/caps/src/seccomp.rs"]
pub mod seccomp;

/// Mirror of `azos_sched::BlockOutcome` (`crates/core/sched/src/wait.rs`).
///
/// **This is a transcribed two-variant tag, not the real type**, because
/// `wait.rs` now pulls `azos_sync::preempt`, which reads `sstatus` and
/// `tp` — see `tests/host/sync-tests` for why that module needs its own arch
/// shim. Pulling it here would drag the whole preemption mechanism into a
/// crate that tests syscall handlers.
///
/// What this crate proves with it is only the *mapping*: `handlers.rs`'s
/// `irq_wait_ret` is the real function, pulled whole, and the test drives it
/// with both variants. Which outcome the kernel actually produces for a given
/// hart state is proved in `tests/host/sched-wake-tests` against the real
/// `task_block_outcome`, not here. If a variant is ever added to the real
/// enum, `irq_wait_ret`'s match stops compiling in the kernel build, which is
/// the backstop for this copy going stale.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BlockOutcome {
    Returned,
    Refused,
}

/// `todo!()` unless a test armed it with [`shim_arm_block_outcome`]; armed,
/// it does what [`task_block`] does (records the reason, runs the hook) and
/// answers the programmed outcome. Which outcome the real scheduler produces
/// is proved in `tests/host/sched-wake-tests`; this only lets a test see what the
/// handler does with each one. `harness.rs::reset_state` disarms it.
/// Host stand-in for `azos_sched::task_block_killable` (plan item 7): no
/// forced stop is ever pending here, so it is the block, answering the armed
/// outcome or `Returned`.
pub fn task_block_killable(reason: WaitReason) -> BlockOutcome {
    let armed = *BLOCK_OUTCOME.lock().unwrap_or_else(|e| e.into_inner());
    task_block(reason);
    armed.unwrap_or(BlockOutcome::Returned)
}

/// Host stand-in for `azos_sched::task_block_unless_killed`: the block.
pub fn task_block_unless_killed(reason: WaitReason) {
    task_block(reason);
}

static TASK_KILLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Host stand-in: a forced stop is pending only when a test armed one with [`shim_set_task_killed`].
pub fn current_task_killed() -> bool {
    TASK_KILLED.load(std::sync::atomic::Ordering::SeqCst)
}

/// Test-only: a forced stop is pending for the current task until the next [`scheduler::shim_reset`].
pub fn shim_set_task_killed(on: bool) {
    shim_assert_serial("shim_set_task_killed");
    TASK_KILLED.store(on, std::sync::atomic::Ordering::SeqCst);
}

pub fn task_block_outcome(reason: WaitReason) -> BlockOutcome {
    let armed = *BLOCK_OUTCOME.lock().unwrap_or_else(|e| e.into_inner());
    match armed {
        Some(o) => {
            task_block(reason);
            o
        }
        None => todo!("not reached by any test in this crate"),
    }
}

static BLOCK_OUTCOME: std::sync::Mutex<Option<BlockOutcome>> = std::sync::Mutex::new(None);

/// Test-only control surface: make [`task_block_outcome`] answer `o`.
pub fn shim_arm_block_outcome(o: BlockOutcome) {
    shim_assert_serial("shim_arm_block_outcome");
    *BLOCK_OUTCOME.lock().unwrap_or_else(|e| e.into_inner()) = Some(o);
}

/// Test-only control surface: back to `todo!()`.
pub fn shim_disarm_block_outcome() {
    *BLOCK_OUTCOME.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Mirror of the `azos_sched::WaitReason` variants the pulled handlers
/// name: `Port`, the reason `SYS_PORT_WAIT` blocks on
/// (`crates/core/sched/src/task.rs`). A transcribed tag, not the real enum, for the
/// reason [`BlockOutcome`] above is one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WaitReason {
    Port(u32),
    /// The timed sleeps (`SYS_SLEEP_UNTIL`, the IPC accept's timeout) block on
    /// the timer reason with their deadline.
    Timer(u64),
}

/// `azos_sched::smp`, for `PORT_SRC_IRQ`'s CPU argument: four CPUs online,
/// the caller on CPU 0.
pub mod smp {
    pub static NUM_ONLINE_CPUS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(4);
    pub fn current_cpu_id() -> usize {
        0
    }

    /// `azos_sched::smp::hart_set::HotplugReason`, as far as the `Power`
    /// interface reads it: the host has no CPU to stop, so every request is
    /// refused with reason 1 (no such CPU).
    pub struct HotplugReason;
    impl HotplugReason {
        pub fn code(&self) -> u32 {
            1
        }
    }
    pub fn cpu_offline(_cpu: usize) -> Result<usize, HotplugReason> {
        Err(HotplugReason)
    }
    pub fn cpu_online(_cpu: usize) -> Result<usize, HotplugReason> {
        Err(HotplugReason)
    }
}

/// `azos_sched::task_cpu_affinity`: no task here is pinned.
pub fn task_cpu_affinity(_tid: u32) -> Option<i8> {
    None
}

/// What a test runs inside [`task_block`]: what other tasks did while the
/// caller slept.
pub type BlockHook = Box<dyn FnMut(WaitReason) + Send>;

/// Stand-in for `azos_sched::UserRegs` (`crates/core/sched/src/task.rs`):
/// `handlers.rs`'s `sys_fork`/`sys_fork_cow` signatures name it, so this shim
/// needs SOME type there to keep those two functions type-checking, even
/// though `process::sys_fork_impl` below is `todo!()` and no test in this
/// crate exercises fork. The real type is ISA-shaped (`[u64; 32]` on
/// riscv64, `azos_arch::fork_regs::ForkRegs` on aarch64 — see its own
/// doc); this host shim has no ISA at all, so it uses the same `[u64; 32]`
/// fallback `task.rs` itself falls back to for every non-kernel-target build.
pub type UserRegs = [u64; 32];

static BLOCKS: std::sync::Mutex<Vec<WaitReason>> = std::sync::Mutex::new(Vec::new());
static BLOCK_HOOK: std::sync::Mutex<Option<BlockHook>> = std::sync::Mutex::new(None);

/// A recording stand-in for `azos_sched::task_block`, not a scheduler. It
/// records the reason, runs the hook a test installed, and returns at once, as
/// a wake would. With no hook every block is a wake that brings nothing, which
/// is what drives 577's loop to its bound. Which task sleeps and what wakes it
/// is proved in `tests/host/sched-wake-tests` against the real scheduler, not here.
pub fn task_block(reason: WaitReason) {
    BLOCKS.lock().unwrap_or_else(|e| e.into_inner()).push(reason);
    // Taken out while it runs, so a hook may itself install another.
    let hook = BLOCK_HOOK.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(mut f) = hook {
        f(reason);
        let mut slot = BLOCK_HOOK.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_none() {
            *slot = Some(f);
        }
    }
}

/// Test-only control surface: install, or clear with `None`, the hook
/// [`task_block`] runs.
pub fn shim_set_block_hook(hook: Option<BlockHook>) {
    shim_assert_serial("shim_set_block_hook");
    *BLOCK_HOOK.lock().unwrap_or_else(|e| e.into_inner()) = hook;
}

/// Test-only control surface: every reason [`task_block`] saw since the last
/// call, oldest first.
pub fn shim_take_blocks() -> Vec<WaitReason> {
    std::mem::take(&mut *BLOCKS.lock().unwrap_or_else(|e| e.into_inner()))
}

pub mod process {
    /// `process::USER_LOW_MAX`, restated: the break's ceiling.
    pub const USER_LOW_MAX: usize = 0x0200_0000;
    /// `process::MODULE_WINDOW_CEILING`, restated: an aarch64 direct branch
    /// above the lowest user address (`vmm::USER_GUARD_LIMIT`, 64 KiB), or the
    /// vDSO page if lower.
    pub const MODULE_WINDOW_CEILING: usize = {
        let reach = 0x1_0000 + (1 << 27);
        if reach < azos_abi::vdso::VDSO_USER_BASE { reach } else { azos_abi::vdso::VDSO_USER_BASE }
    };

    /// No test in this crate reaches a futex compare-and-swap; the typed
    /// `UserPtr<u32>::cas` (the real `uptr.rs`, pulled below) names it.
    pub fn user_cas_u32(_addr: usize, _old: u32, _new: u32) -> Result<(), Option<u32>> {
        todo!("host shim: user_cas_u32")
    }
    /// As [`user_cas_u32`].
    pub fn user_cas_u32_nofault(_addr: usize, _old: u32, _new: u32) -> Result<(), Option<u32>> {
        todo!("host shim: user_cas_u32_nofault")
    }
    /// `todo!()` unless a test programmed a return with
    /// [`shim_program_fork`]; programmed, it records `(sepc, user_sp, regs
    /// address)` and returns that value.
    pub fn sys_fork_impl(sepc: u64, user_sp: u64, regs: &super::UserRegs) -> i64 {
        let mut g = FORK.lock().unwrap_or_else(|e| e.into_inner());
        let Some((ret, calls)) = g.as_mut() else { todo!("not reached by any test in this crate") };
        calls.push((sepc, user_sp, regs as *const super::UserRegs as usize));
        *ret
    }

    /// [`sys_fork_impl`]'s record and answer; `before_release` is never
    /// run (no child exists here), so the native fork's child setup is not
    /// reached by any test in this crate.
    pub fn sys_fork_impl_hooked(
        sepc: u64,
        user_sp: u64,
        regs: &super::UserRegs,
        _before_release: &mut dyn FnMut(u32) -> Result<(), i64>,
    ) -> i64 {
        sys_fork_impl(sepc, user_sp, regs)
    }

    static FORK: std::sync::Mutex<Option<(i64, Vec<(u64, u64, usize)>)>> =
        std::sync::Mutex::new(None);

    /// Test-only control surface: make [`sys_fork_impl`] answer `ret`.
    pub fn shim_program_fork(ret: i64) {
        crate::shim_assert_serial("shim_program_fork");
        *FORK.lock().unwrap_or_else(|e| e.into_inner()) = Some((ret, Vec::new()));
    }

    /// Test-only control surface: forget the programmed answer (back to
    /// `todo!()`) and return every call recorded since it was programmed.
    pub fn shim_take_fork_calls() -> Option<Vec<(u64, u64, usize)>> {
        FORK.lock().unwrap_or_else(|e| e.into_inner()).take().map(|(_, c)| c)
    }

    /// Restated, not pulled:
    /// `process.rs` does not build on the host. `handlers.rs` now imports the
    /// real `USER_STACK_TOP` as `USER_VA_TOP` (see its comment) instead of
    /// carrying a second hardcoded `0x8000_0000` literal, so this shim has to
    /// supply the value that import resolves to when `azos_sched` here is
    /// this crate, not the real one. Tests in this crate build with no
    /// platform feature selected (there is no vf2/k1 concept on the host), so
    /// this always matches the real crate's QEMU-`RAM_BASE` value — the one
    /// value that was never wrong before this fix either.
    pub const USER_STACK_TOP: usize = 0x0000_0000_8000_0000; // 2 GiB

    /// Pages `shm_map_at` maps before it fails (`usize::MAX`: it does not).
    static SHM_MAP_FAIL_AFTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(usize::MAX);

    /// Test-only control surface: `shm_map_at` fails after `n` pages (none:
    /// never), as a leaf table the allocator could not give does.
    pub fn shim_fail_shm_map_after(n: Option<usize>) {
        super::shim_assert_serial("shim_fail_shm_map_after");
        SHM_MAP_FAIL_AFTER.store(n.unwrap_or(usize::MAX), std::sync::atomic::Ordering::SeqCst);
    }

    /// Transcribed from `process.rs` (`shm_map_at`): the frames mapped at an
    /// address the caller placed, by the real `azos_mm::vmm::map`.
    pub fn shm_map_at(va: usize, phys_pages: &[usize], rw: bool) -> bool {
        use azos_arch::mmu::PAGE_SIZE;
        use azos_arch_api::PagePerms;
        let user_pt = super::current_user_pt();
        if user_pt == 0 || phys_pages.is_empty() {
            return false;
        }
        let flags = if rw {
            PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW }
        } else {
            PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RO }
        };
        let fail_after = SHM_MAP_FAIL_AFTER.load(std::sync::atomic::Ordering::SeqCst);
        for (i, &phys) in phys_pages.iter().enumerate().filter(|&(_, &p)| p != 0) {
            if i >= fail_after || azos_mm::vmm::map(user_pt, va + i * PAGE_SIZE, phys, flags).is_err() {
                return false;
            }
        }
        super::shim_run_once(&super::AFTER_SHM_MAP);
        true
    }
}

// exec installs the image filter through the crate root
pub use scheduler::set_current_syscall_filter;

// The F06 driver registry, real: `crates/core/sched/src/driver.rs` pulled whole, as
// the kernel's `azos_sched` re-exports it. It is a
// 16-slot process-global table with no reset, so the tests that use it
// register only what they need and read back by the id they were given.
#[path = "../../../../../../crates/core/sched/src/driver.rs"]
pub mod driver;

// The cold-restart supervisor table, real, beside the AQ2 table whose restart
// budget it shares.
#[path = "../../../../../../crates/core/sched/src/supervisor.rs"]
pub mod supervisor;
pub use driver::{driver_register, driver_start, driver_info};

/// `azos_sched::group` as host tests see it: a world
/// with no thread groups, every task its own process.
pub mod fp {
    use core::sync::atomic::{AtomicU64, Ordering};
    /// Test-only: the last base the kernel was asked to install.
    pub static SHIM_THREAD_POINTER: AtomicU64 = AtomicU64::new(0);
    pub fn set_thread_pointer(base: u64) {
        SHIM_THREAD_POINTER.store(base, Ordering::SeqCst);
    }
}

pub mod group {
    use core::sync::atomic::{AtomicU64, Ordering};
    /// Test-only: one thread-group member, `(slot << 32) | leader TID`, or 0.
    static MEMBER: AtomicU64 = AtomicU64::new(0);
    /// Test-only control surface: the task in pool slot `idx` is a
    /// thread of `lead`, sharing its capability table; `lead == 0` clears it.
    pub fn shim_set_member(idx: usize, lead: u32) {
        crate::shim_assert_serial("shim_set_member");
        MEMBER.store(if lead == 0 { 0 } else { ((idx as u64) << 32) | lead as u64 }, Ordering::SeqCst);
    }
    pub fn lead_of_idx(_idx: usize) -> u32 { 0 }
    pub fn table_lead_of_idx(idx: usize) -> u32 {
        let m = MEMBER.load(Ordering::SeqCst);
        if m != 0 && (m >> 32) as usize == idx { m as u32 } else { 0 }
    }
    pub fn any_groups() -> bool { MEMBER.load(Ordering::SeqCst) != 0 }
    /// Test-only: threads of a process other than its leader, `(thread tid, leader)`,
    /// for [`any_member`].
    static THREADS: std::sync::Mutex<Vec<(u32, u32)>> = std::sync::Mutex::new(Vec::new());
    /// Test-only control surface: `tid` is a thread of the process `leader`
    /// (`leader == 0` takes it out).
    pub fn shim_join_group(tid: u32, leader: u32) {
        crate::shim_assert_serial("shim_join_group");
        let mut v = THREADS.lock().unwrap();
        v.retain(|&(t, _)| t != tid);
        if leader != 0 {
            v.push((tid, leader));
        }
    }
    /// The process a thread [`shim_join_group`] joined belongs to.
    pub fn shim_leader_of(tid: u32) -> Option<u32> {
        THREADS.lock().unwrap().iter().find(|&&(t, _)| t == tid).map(|&(_, l)| l)
    }
    /// `f` of the process itself, or of any thread joined to it.
    pub fn any_member(leader: u32, f: impl Fn(u32) -> bool) -> bool {
        f(leader) || THREADS.lock().unwrap().iter().any(|&(t, l)| l == leader && f(t))
    }
    pub fn proc_of(_idx: usize, tid: u32) -> u32 { tid }
    /// The member set with [`shim_set_member`] answers its leader.
    pub fn proc_tid(tid: u32) -> u32 {
        let m = MEMBER.load(Ordering::SeqCst);
        if m != 0 && MEMBER_TID.load(Ordering::SeqCst) == tid { m as u32 } else { tid }
    }
    static MEMBER_TID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    /// Test-only: the member's own TID, for [`proc_tid`].
    pub fn shim_set_member_tid(tid: u32) {
        crate::shim_assert_serial("shim_set_member_tid");
        MEMBER_TID.store(tid, Ordering::SeqCst);
    }
    /// Test-only: no thread-group member.
    pub fn shim_reset() {
        crate::shim_assert_serial("group::shim_reset");
        MEMBER.store(0, Ordering::SeqCst);
        MEMBER_TID.store(0, Ordering::SeqCst);
        THREADS.lock().unwrap().clear();
    }
    pub fn live_members(_leader: u32) -> u32 { 1 }
    pub fn current_group_ending() -> bool { false }
    pub fn set_current_clear_tid(_addr: u64) {}
    std::thread_local! {
        static MM_DEPTH: core::cell::Cell<u32> = const { core::cell::Cell::new(0) };
    }
    /// Re-entrant like the kernel's: only the outermost guard drains the due unpins.
    pub struct MmGuard;
    // SAFETY: the suite is serial: nobody else cuts a space while a test holds this.
    unsafe impl azos_mm::pager::MmLock for MmGuard {}
    impl Drop for MmGuard {
        fn drop(&mut self) {
            let depth = MM_DEPTH.with(|d| {
                d.set(d.get() - 1);
                d.get()
            });
            if depth == 0 {
                azos_mm::memobj::memobj_paged_unpins_due();
            }
        }
    }
    pub fn mm_lock() -> MmGuard {
        super::shim_run_once(&super::AT_MM_LOCK);
        MM_DEPTH.with(|d| d.set(d.get() + 1));
        MmGuard
    }
    /// Test-only: how many `mm_lock` guards this thread holds.
    pub fn shim_mm_depth() -> u32 {
        MM_DEPTH.with(|d| d.get())
    }
}

/// `azos_sched::futex` as `crate::vdso_notify` calls it: the key of a private
/// word, and a wait and a wake that BLOCK NOTHING and record what they were
/// asked. The table itself is the real `futex_table` above, proved by its own
/// tests and by `tests/host/ipc-tests`; what this crate proves is the
/// edge in `vdso_notify.rs`: which key a word gets, and what is refused first.
/// `azos_sched::ioport`'s surface `syscall/src/ioport.rs` calls. The host
/// suite's port space is 0 (its .config is not x86_64's), so the op answers
/// before it reaches `enable`; a revocation records what it was asked.
pub mod ioport {
    use std::sync::Mutex;

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum EnableError {
        NoPorts,
        Full,
    }
    pub fn enable(_first: u16, _last: u16, _table: u32) -> Result<(), EnableError> {
        todo!("not reached: the host suite has no port space")
    }

    /// Every `revoke(table, first, last)` asked, in order.
    pub static REVOKED: Mutex<Vec<(u32, u16, u16)>> = Mutex::new(Vec::new());

    pub fn revoke(table: u32, first: u16, last: u16) -> usize {
        REVOKED.lock().unwrap().push((table, first, last));
        0
    }
}

/// Mirrors `azos_sched::foreign`'s per-thread entry: what the calling thread
/// registered with `SYS_FOREIGN_ENTRY` (0: none), set by [`foreign::shim_set_entry`].
pub mod foreign {
    use std::sync::atomic::{AtomicU64, Ordering};
    static ENTRY: AtomicU64 = AtomicU64::new(0);
    pub fn current_entry() -> u64 {
        ENTRY.load(Ordering::SeqCst)
    }
    /// Test-only: the calling thread's registered entry.
    pub fn shim_set_entry(entry: u64) {
        crate::shim_assert_serial("shim_set_entry");
        ENTRY.store(entry, Ordering::SeqCst);
    }
}

pub mod futex {
    pub use crate::futex_table::Key;
    use std::sync::Mutex;

    /// A PI word the PI calls read and swap (`vdso_notify::ShmPiWord`).
    pub trait PiWord {
        fn read(&self) -> Result<u32, azos_sync::pi_futex::UserFault>;
        fn cmpxchg(&self, expected: u32, new: u32) -> Result<u32, azos_sync::pi_futex::UserFault>;
        fn fault_in(&self) -> bool;
    }

    /// No PI futexes on the host: `Unsupported`, as the kernel answers with none registered.
    pub fn pi_call_key(
        _key: Key, _word: &dyn PiWord, _names: azos_sync::pi_futex::Names, _cmd: azos_sync::pi_futex::PiCmd,
    ) -> i64 {
        -(azos_abi::error::Status::Unsupported as i64)
    }

    /// One call the edge made: `(key, expected or n, deadline)`; `is_wait`
    /// tells which.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Call {
        pub is_wait: bool,
        pub key: Key,
        pub arg: u32,
        pub deadline: Option<u64>,
    }

    static CALLS: Mutex<Vec<Call>> = Mutex::new(Vec::new());
    static WAKE_ANSWER: Mutex<i64> = Mutex::new(0);

    /// Test-only: every call since the last, oldest first.
    pub fn shim_take_calls() -> Vec<Call> {
        std::mem::take(&mut *CALLS.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Test-only: what the next wakes answer (waiters woken).
    pub fn shim_set_wake_answer(n: i64) {
        crate::shim_assert_serial("shim_set_wake_answer");
        *WAKE_ANSWER.lock().unwrap_or_else(|e| e.into_inner()) = n;
    }

    /// Test-only: no recorded call, and wakes answer 0 again.
    pub fn shim_reset() {
        crate::shim_assert_serial("futex::shim_reset");
        CALLS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        *WAKE_ANSWER.lock().unwrap_or_else(|e| e.into_inner()) = 0;
        MOVES.lock().unwrap_or_else(|e| e.into_inner()).clear();
        *MOVE_ANSWER.lock().unwrap_or_else(|e| e.into_inner()) = (0, 0);
        *BEFORE_SECTION.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Mirrors `azos_sched::futex::private_key`: the caller's process.
    pub fn private_key(addr: u64) -> Option<Key> {
        Some(Key::Private { domain: crate::current_proc_tid(), addr })
    }

    /// What the table's lock section of a wait would see, the word's key and
    /// value in one look (`azos_sched::futex::Look`).
    pub type Look<'a> = &'a dyn Fn() -> Option<(Key, u32)>;

    static BEFORE_SECTION: Mutex<Option<fn()>> = Mutex::new(None);

    /// Test-only: run `f` at the start of each wait's section, before its look
    /// (what another hart does meanwhile: an unmap and a map at the word's
    /// address). `None` removes it.
    pub fn shim_set_before_section(f: Option<fn()>) {
        crate::shim_assert_serial("shim_set_before_section");
        *BEFORE_SECTION.lock().unwrap_or_else(|e| e.into_inner()) = f;
    }

    /// Mirrors `azos_sched::futex::wait`'s answers before it would block:
    /// `Fault` for an unreadable word, `Again` for one that differs;
    /// a word that holds `expected` is "woken" at once (0). The call is
    /// recorded with the key the look gave, the key the row would be filed
    /// under.
    pub fn wait(look: Look, settle: &dyn Fn() -> bool, expected: u32, deadline: Option<u64>) -> i64 {
        let before = *BEFORE_SECTION.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(f) = before {
            f();
        }
        let (key, v) = loop {
            match look() {
                Some(l) => break l,
                None if settle() => {}
                None => return -(azos_abi::error::Status::Fault as i64),
            }
        };
        CALLS.lock().unwrap_or_else(|e| e.into_inner()).push(Call { is_wait: true, key, arg: expected, deadline });
        if v != expected { -(azos_abi::error::Status::Again as i64) } else { 0 }
    }

    /// Mirrors `azos_sched::futex::wake_key`.
    pub fn wake_key(key: Key, n: u32) -> i64 {
        CALLS.lock().unwrap_or_else(|e| e.into_inner()).push(Call { is_wait: false, key, arg: n, deadline: None });
        *WAKE_ANSWER.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The PI word of a requeue-PI call; the shim never reads it.
    pub struct UserWord(pub u64);

    impl PiWord for UserWord {
        fn read(&self) -> Result<u32, azos_sync::pi_futex::UserFault> {
            Err(azos_sync::pi_futex::UserFault)
        }
        fn cmpxchg(&self, _: u32, _: u32) -> Result<u32, azos_sync::pi_futex::UserFault> {
            Err(azos_sync::pi_futex::UserFault)
        }
        fn fault_in(&self) -> bool {
            false
        }
    }

    /// One call that moves waiters between two words, as the edge asked it.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Move {
        Requeue { from: Key, to: Key, nr_wake: u32, nr_requeue: u32, cmp: Option<u32> },
        WaitPi { from: Key, to: Key, expected: u32, deadline: Option<u64>, names: azos_sync::pi_futex::Names },
        SignalPi { from: Key, to: Key, nr_requeue: u32, cmp: u32, names: azos_sync::pi_futex::Names },
    }

    static MOVES: Mutex<Vec<Move>> = Mutex::new(Vec::new());
    static MOVE_ANSWER: Mutex<(u32, u32)> = Mutex::new((0, 0));

    /// Test-only: every move since the last, oldest first.
    pub fn shim_take_moves() -> Vec<Move> {
        std::mem::take(&mut *MOVES.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Test-only: `(woken, moved)` of the next requeues; a requeue-PI signal
    /// answers their sum, a requeue-PI wait 0.
    pub fn shim_set_move_answer(woken: u32, moved: u32) {
        crate::shim_assert_serial("shim_set_move_answer");
        *MOVE_ANSWER.lock().unwrap_or_else(|e| e.into_inner()) = (woken, moved);
    }

    /// The lock section's look, as the table's: `Fault` when the word cannot
    /// be read, then `Invalid` for keys of two kinds (or, for `pi`, one word),
    /// then `Again` when the word differs from `cmp`. `Ok` records `m`.
    fn moved(
        look: Look, settle: &dyn Fn() -> bool, to: Key, pi: bool, cmp: Option<u32>, m: impl FnOnce(Key) -> Move,
    ) -> Result<(), i64> {
        use azos_abi::error::Status;
        let (from, v) = loop {
            match look() {
                Some(l) => break l,
                None if settle() => {}
                None => return Err(-(Status::Fault as i64)),
            }
        };
        if !from.same_kind(&to) || (pi && from == to) {
            return Err(-(Status::Invalid as i64));
        }
        if cmp.is_some_and(|c| c != v) {
            return Err(-(Status::Again as i64));
        }
        MOVES.lock().unwrap_or_else(|e| e.into_inner()).push(m(from));
        Ok(())
    }

    /// Mirrors `azos_sched::futex::requeue`'s answers.
    pub fn requeue(
        look: Look, settle: &dyn Fn() -> bool, to: Key, nr_wake: u32, nr_requeue: u32, cmp: Option<u32>,
    ) -> Result<(u32, u32), i64> {
        if !crate::futex_table::REQUEUE {
            return Err(-(azos_abi::error::Status::Unsupported as i64));
        }
        moved(look, settle, to, false, cmp, |from| Move::Requeue { from, to, nr_wake, nr_requeue, cmp })?;
        Ok(*MOVE_ANSWER.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Mirrors `azos_sched::futex::requeue_user`: `ring` gets the source's key from the look when a wake was asked.
    pub fn requeue_user(
        look: Look, settle: &dyn Fn() -> bool, to: Key, nr_wake: u32, nr_requeue: u32, cmp: Option<u32>,
        ring: &dyn Fn(Key),
    ) -> Result<(u32, u32), i64> {
        let source = std::cell::Cell::new(None);
        let keyed = || {
            let l = look();
            source.set(l.map(|(k, _)| k));
            l
        };
        let moved = requeue(&keyed, settle, to, nr_wake, nr_requeue, cmp)?;
        if let (true, Some(k)) = (nr_wake > 0, source.get()) {
            ring(k);
        }
        Ok(moved)
    }

    /// Mirrors `azos_sched::futex::wait_requeue_pi_native`.
    pub fn wait_requeue_pi_native(
        look: Look, settle: &dyn Fn() -> bool, pi: u64, expected: u32, deadline: Option<u64>,
    ) -> i64 {
        let Some(to) = private_key(pi) else { return -(azos_abi::error::Status::Fault as i64) };
        wait_requeue_pi(look, settle, to, expected, deadline, &UserWord(pi), azos_sync::pi_futex::Names::Native)
    }

    /// Mirrors `azos_sched::futex::cmp_requeue_pi_native`.
    pub fn cmp_requeue_pi_native(look: Look, settle: &dyn Fn() -> bool, pi: u64, nr_requeue: u32, cmpval: u32) -> i64 {
        let Some(to) = private_key(pi) else { return -(azos_abi::error::Status::Fault as i64) };
        cmp_requeue_pi(look, settle, to, nr_requeue, cmpval, &UserWord(pi), azos_sync::pi_futex::Names::Native)
    }

    /// Mirrors `azos_sched::futex::wait_requeue_pi`'s answers before it would block.
    pub fn wait_requeue_pi(
        look: Look, settle: &dyn Fn() -> bool, to: Key, expected: u32, deadline: Option<u64>, _word: &dyn PiWord,
        names: azos_sync::pi_futex::Names,
    ) -> i64 {
        if !azos_sync::pi_futex::ENABLED {
            return -(azos_abi::error::Status::Unsupported as i64);
        }
        match moved(look, settle, to, true, Some(expected), |from| Move::WaitPi { from, to, expected, deadline, names }) {
            Ok(()) => 0,
            Err(e) => e,
        }
    }

    /// Mirrors `azos_sched::futex::cmp_requeue_pi`'s answers.
    pub fn cmp_requeue_pi(
        look: Look, settle: &dyn Fn() -> bool, to: Key, nr_requeue: u32, cmpval: u32, _word: &dyn PiWord,
        names: azos_sync::pi_futex::Names,
    ) -> i64 {
        if !azos_sync::pi_futex::ENABLED {
            return -(azos_abi::error::Status::Unsupported as i64);
        }
        let signal = |from| Move::SignalPi { from, to, nr_requeue, cmp: cmpval, names };
        match moved(look, settle, to, true, Some(cmpval), signal) {
            Ok(()) => {
                let (woken, moved) = *MOVE_ANSWER.lock().unwrap_or_else(|e| e.into_inner());
                i64::from(woken + moved)
            }
            Err(e) => e,
        }
    }
}

/// The process id; with no thread groups, the task's own.
/// [`set_current_proc_tid`] makes the current task a thread of
/// another process (0 puts it back).
pub fn current_proc_tid() -> u32 {
    match CURRENT_PROC_TID.load(Ordering::SeqCst) {
        0 => current_task_tid(),
        p => p,
    }
}

static CURRENT_PROC_TID: AtomicU32 = AtomicU32::new(0);

/// Test-only control surface — not part of the real `azos_sched` API.
pub fn set_current_proc_tid(tid: u32) {
    shim_assert_serial("set_proc");
    CURRENT_PROC_TID.store(tid, Ordering::SeqCst);
}

/// Test-only: every register of this shim back to the value a fresh process
/// has -- the current task, its break, its frame budget and the other task's,
/// the scheduling class, the spawn and wake recorders, the exit codes, the
/// filters, the thread-group member and the futex log. `harness::serial()`
/// calls it, so a test starts from the same state whatever ran before it and
/// in whatever order the threads got the lock.
pub fn shim_reset() {
    shim_assert_serial("shim_reset");
    CURRENT_USER_PT.store(0, Ordering::SeqCst);
    CURRENT_TASK_TID.store(0, Ordering::SeqCst);
    CURRENT_PROC_TID.store(0, Ordering::SeqCst);
    USER_BRK.store(0, Ordering::SeqCst);
    USER_MMAP_LOW.store(0, Ordering::SeqCst);
    CURRENT_IS_LINUX.store(false, Ordering::SeqCst);
    foreign::shim_set_entry(0);
    BUDGET.set_limit(0);
    BUDGET.reset();
    TABLE_KMEM.reset();
    CHARGE_TABLES.store(false, Ordering::SeqCst);
    SCHED_CLASS.store(3, Ordering::SeqCst);
    OTHER_PT.lock().unwrap_or_else(|e| e.into_inner()).clear();
    OTHER.set_limit(0);
    OTHER.reset();
    MEM_LOCKED.store(false, Ordering::SeqCst);
    MM_REFUSALS.store(0, Ordering::SeqCst);
    SPAWNED.lock().unwrap_or_else(|e| e.into_inner()).clear();
    SPAWN_REFUSED.store(false, Ordering::SeqCst);
    WAKES.lock().unwrap_or_else(|e| e.into_inner()).clear();
    EXIT_CODES.lock().unwrap_or_else(|e| e.into_inner()).clear();
    scheduler::shim_reset();
    group::shim_reset();
    futex::shim_reset();
}

// ── Who may touch this state ─────────────────────────────────────────────
//
// Everything above is process-global, and `cargo test` runs test fns on
// several threads. The harness (`src/harness.rs`) serialises the tests that
// use it with one lock; this is the other half, the check that no test
// skipped the lock. A test that reads or writes the "current task", the
// break, the page budget or any recorder here without holding the lock used
// to run anyway, beside a serialised test, and wrote into the state that test
// was asserting on (the `errno_for_*` tests recorded denials against tid 0
// this way). Now it fails by itself, every run, naming the accessor and the
// test.
//
// A thread a serialised test spawns is not the owner: it must not call into
// this state (none does today).
static SERIAL_OWNER: std::sync::Mutex<Option<std::thread::ThreadId>> = std::sync::Mutex::new(None);

/// The calling thread has taken the suite's serial lock (`harness::serial`).
pub fn shim_serial_enter() {
    *SERIAL_OWNER.lock().unwrap_or_else(|e| e.into_inner()) = Some(std::thread::current().id());
}

/// The serial lock is released.
pub fn shim_serial_leave() {
    SERIAL_SHARED.store(false, Ordering::SeqCst);
    *SERIAL_OWNER.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// A test that runs a second thread against the shim state (a call that must
/// block while the test's own thread does something) lends it to every thread
/// until it gives it back; the test keeps the threads from touching it at once.
pub fn shim_serial_share(on: bool) {
    SERIAL_SHARED.store(on, Ordering::SeqCst);
}

static SERIAL_SHARED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Panics unless the calling thread holds the serial lock. `what` names the
/// accessor, so the failure points at the test that forgot `serial()`.
#[track_caller]
pub fn shim_assert_serial(what: &str) {
    if SERIAL_SHARED.load(Ordering::SeqCst) {
        return;
    }
    let owner = *SERIAL_OWNER.lock().unwrap_or_else(|e| e.into_inner());
    let me = std::thread::current();
    if owner != Some(me.id()) {
        panic!(
            "unserialized access to the shared shim state ({what}) from test `{}`: take `harness::serial()` first",
            me.name().unwrap_or("<unnamed thread>")
        );
    }
}
