// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

pub fn current_task_name() -> &'static str {
    let idx = my_idx();
    {
        if idx == usize::MAX {
            return "<none>";
        }
        let task = &TASKS[idx];
        let len = task.name.iter().position(|&b| b == 0).unwrap_or(TASK_NAME_MAX_LEN);
        core::str::from_utf8(&task.name[..len]).unwrap_or("<?>")
    }
}

/// Counted where the switch happens, so a `task_yield` that found nothing better is in neither number.
pub fn current_task_switches() -> (u64, u64) {
    let idx = my_idx();
    {
        if idx == usize::MAX { return (0, 0); }
        (
            TASKS[idx].switches_voluntary.load(Ordering::Relaxed),
            TASKS[idx].switches_preempted.load(Ordering::Relaxed),
        )
    }
}

/// `ready_site` is the only record of why the task last became runnable: `wait_reason` resets on dispatch.
#[derive(Clone, Copy)]
pub struct VdsoFacts {
    pub idx: usize,
    pub tid: u32,
    pub switches_voluntary: u64,
    pub switches_preempted: u64,
    pub ready_site: crate::task::ready_site::Tag,
    pub hart: usize,
}

pub fn current_task_vdso_facts() -> Option<VdsoFacts> {
    let (cpu, idx) = here();
    {
        if idx == usize::MAX { return None; }
        let t = &TASKS[idx];
        Some(VdsoFacts {
            idx,
            tid: t.tid,
            switches_voluntary: t.switches_voluntary.load(Ordering::Relaxed),
            switches_preempted: t.switches_preempted.load(Ordering::Relaxed),
            ready_site: t.ready_site.load(Ordering::Relaxed),
            hart: cpu,
        })
    }
}

/// Where the task was placed, not a promise it stays there. A task that never blocks keeps its first hart.
pub fn current_task_hart() -> usize {
    current_cpu_id()
}

/// Unsynchronised snapshot. A stale answer costs one bounded spin or one block. The caller re-tests the reply.
pub fn task_running_on_other_hart(tid: u32) -> bool {
    let Some(idx) = idx_for_tid(tid) else { return false };
    let me = current_cpu_id();
    let online = NUM_ONLINE_CPUS.load(Ordering::Relaxed).clamp(1, MAX_CPUS);
    unsafe {
        (0..online).any(|cpu| cpu != me && PER_CPU[cpu].current_idx.load(Ordering::Relaxed) == idx)
    }
}

pub fn current_task_tid() -> u32 {
    <Current as azos_percpu::CurrentTask>::tid()
}

/// `tid` is the read itself, so a function-pointer installer does not jump to [`current_task_tid`].
pub struct Current;

impl azos_percpu::CurrentTask for Current {
    #[inline]
    fn tid() -> u32 {
        let idx = my_idx();
        if idx == usize::MAX { 0 } else { TASKS[idx].tid }
    }
}

#[inline]
pub fn current_task_slot() -> Option<(usize, u32)> {
    let idx = my_idx();
    {
        if idx < MAX_TASKS { Some((idx, TASKS[idx].tid)) } else { None }
    }
}

/// No donation: the task's own class, which is what `RT_BLOCK_IO_CHECK` asks.
pub fn current_task_base_priority() -> u32 {
    let idx = my_idx();
    {
        if idx == usize::MAX {
            crate::task::IDLE_PRIORITY
        } else {
            TASKS[idx].base_priority.load(Ordering::Relaxed)
        }
    }
}

/// [`PARENT_TID`], not a `Task` field: `Task` is layout-frozen against `TASK_SATP_OFFSET`.
pub fn current_task_parent_tid() -> u32 {
    let idx = my_idx();
    // A thread's parent is its process's (the leader's).
    if idx == usize::MAX { 0 } else { PARENT_TID[proc_slot(idx)].load(Ordering::Relaxed) }
}

/// Pre-prologue stack top. A fault restart resets SP here so the prologue runs once and the stack does not descend.
pub fn current_task_stack_top() -> usize {
    let idx = my_idx();
    unsafe {
        if idx == usize::MAX {
            return 0;
        }
        task_stack_top(TASKS[idx].stack_idx)
    }
}

pub fn current_runtime() -> u64 {
    let idx = my_idx();
    {
        if idx == usize::MAX { 0 } else { TASKS[idx].total_runtime }
    }
}

/// 0 is a kernel task. Read inside `on_this_hart`'s masked window: a tick between the hart id and `current_idx` would read the old hart's slot.
pub fn current_user_pt() -> usize {
    let idx = my_idx();
    {
        if idx == usize::MAX { 0 } else { TASKS[idx].aspace.root() }
    }
}

pub fn current_aspace() -> Option<azos_mm::aspace::SpaceRef> {
    let idx = my_idx();
    if idx == usize::MAX { None } else { TASKS[idx].aspace.get_own() }
}

pub fn tid_domain(tid: u32) -> Option<crate::domain::Key> {
    idx_for_tid(tid).map(task_domain).filter(|&k| k != crate::domain::NONE)
}

pub fn task_space_root(tid: u32) -> usize {
    idx_for_tid(tid).map_or(0, |idx| TASKS[idx].aspace.root())
}

pub fn aspace_of_root(root: usize) -> Option<azos_mm::aspace::SpaceRef> {
    (0..MAX_TASKS).find_map(|i| TASKS[i].aspace.get().filter(|r| r.root() == root))
}

/// `satp` / TTBR0 with its ASID: what a new member of the thread group runs on.
pub fn current_task_satp() -> u64 {
    match current_slot() {
        Some(idx) => TASKS[idx].task_satp,
        None => 0,
    }
}

/// The leader's slot. It outlives every member.
#[inline]
pub(crate) fn proc_slot(idx: usize) -> usize {
    let l = crate::group::lead_of_idx(idx);
    if l == 0 {
        return idx;
    }
    idx_for_tid(l).unwrap_or(idx)
}

#[inline(always)]
pub fn task_domain(idx: usize) -> crate::domain::Key {
    if idx < MAX_TASKS {
        // SAFETY: only reads the task table, as `idx_for_tid` does.
        TASKS[idx].domain()
    } else {
        crate::domain::NONE
    }
}

/// An exiting task keeps the answer `depart` gave it, so of members exiting at once exactly one is unshared.
pub fn domain_shared(tid: u32) -> bool {
    idx_for_tid(tid).is_some_and(|idx| match DOMAIN_DEPART[idx].load(Ordering::Acquire) {
        DEPART_NONE => crate::domain::shared(task_domain(idx)),
        d => d == DEPART_SHARED,
    })
}

/// `tid` takes `of`'s domain, handle for handle. A charge past the new limit is left uncharged. Discharge saturates. `false` changes nothing.
#[cfg(feature = "driver-swap")]
pub fn task_adopt_domain(tid: u32, of: u32) -> bool {
    let (Some(idx), Some(of_idx)) = (idx_for_tid(tid), idx_for_tid(of)) else { return false };
    let key = task_domain(of_idx);
    if idx == of_idx || !crate::domain::join(key) {
        return false;
    }
    // SAFETY: `idx` names a live task (`idx_for_tid`); the key is an atomic.
    let old = TASKS[idx].domain.swap(key, Ordering::Relaxed);
    let (used, _) = crate::domain::used_limit(old);
    if used != 0 {
        let _ = crate::domain::charge(key, used);
    }
    crate::domain::leave(old);
    true
}

/// Inlined: this is the whole of `getpid`, and a non-inline `current_slot` from another crate costs a second bounds check.
#[inline]
pub fn current_proc_tid() -> u32 {
    let idx = my_idx();
    if idx < MAX_TASKS {
        crate::group::proc_of(idx, TASKS[idx].tid)
    } else {
        0
    }
}

/// `sys_brk` stops at a VA ceiling, not a frame budget. One ring-3 task could empty the allocator.
/// All or nothing. Past its limit a Domain that `may_grow` grows by the request, up to its ceiling.
pub fn mm_charge_request(pages: u32, may_grow: bool) -> bool {
    if pages == 0 { return true; }
    let idx = my_idx();
    if idx == usize::MAX { return true; }
    match crate::domain::charge_request(TASKS[idx].domain(), pages, may_grow) {
        // A key that names no Domain is refused.
        None => {
            MM_QUOTA_REFUSALS.fetch_add(1, Ordering::Relaxed);
            false
        }
        Some(Ok((granted, used))) => {
            MM_PEAK_GLOBAL.fetch_max(used, Ordering::Relaxed);
            if let azos_mm::budget::Granted::Grew(_) = granted {
                MM_BUDGET_GROWTHS.fetch_add(1, Ordering::Relaxed);
            }
            true
        }
        Some(Err(_)) => {
            MM_QUOTA_REFUSALS.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}

/// `false` charges nothing. A limit of 0 means no limit. A kernel task is never charged.
pub fn mm_charge(pages: u32) -> bool {
    if pages == 0 { return true; }
    let idx = my_idx();
    {
        if idx == usize::MAX { return true; }
        // The domain's budget, saturating (`overflow-checks = true` makes a plain `+` a board reset). Over the limit charges nothing.
        if let Some(used) = crate::domain::charge(TASKS[idx].domain(), pages) {
            // Outlives the task: the per-task peak dies with the slot, before anything reads it.
            MM_PEAK_GLOBAL.fetch_max(used, Ordering::Relaxed);
            true
        } else {
            MM_QUOTA_REFUSALS.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}

/// Saturating: an over-discharge floors at 0 rather than wrapping to four billion and disabling the budget.
pub fn mm_discharge(pages: u32) {
    if pages == 0 { return; }
    let idx = my_idx();
    {
        if idx == usize::MAX { return; }
        crate::domain::discharge(TASKS[idx].domain(), pages);
    }
}

/// The domain is read under the slot lock while the slot still holds `tid`, so a reused slot is never credited.
pub fn mm_discharge_tid(tid: u32, pages: u32) {
    if pages == 0 { return; }
    let Some(idx) = idx_for_tid(tid) else { return };
    let slot = TaskDonation::new(idx, tid);
    crate::donation::DonationCell::lock(&slot);
    // SAFETY: `idx` comes from `idx_for_tid`; the domain word is atomic.
    let dom = crate::donation::DonationCell::holds(&slot).then(|| TASKS[idx].domain());
    crate::donation::DonationCell::unlock(&slot);
    if let Some(d) = dom {
        crate::domain::discharge(d, pages);
    }
}

/// `true` and nothing charged when `tid` is not current: the kernel reserve covers that caller.
pub fn mm_charge_if_current(tid: u32, pages: u32) -> bool {
    if current_task_tid() != tid { return true; }
    mm_charge(pages)
}

/// Another root is an address space still being built. Counted in `pt_build` and charged to the task that receives it.
fn table_hook(root: usize, what: azos_mm::vmm::TableCharge) -> bool {
    use azos_mm::vmm::TableCharge;
    let idx = my_idx();
    unsafe {
        if idx >= MAX_TASKS { return true; }
        if TASKS[idx].aspace.get().is_some_and(|a| a.root() == root) {
            // A frame and kernel memory (`kmem_kib`). Either refusal fails the mapping. A frame charged first goes back. The ledger records a refusal without the durable sink: the path may hold a spinlock.
            let page = azos_arch_api::PAGE_SIZE as u64;
            let d = TASKS[idx].domain();
            if what != TableCharge::Return {
                // The first touch of a reserved page cannot be refused: charged past the limit, as a restore is.
                if what == TableCharge::Promised {
                    if let Some(used) = crate::domain::charge_unrefused(d, 1) {
                        MM_PEAK_GLOBAL.fetch_max(used, Ordering::Relaxed);
                    }
                    // The touch has nowhere to report a refusal (`pager.rs`).
                    crate::domain::kmem_charge_unrefused(d, crate::domain::KmemClass::PageTable, page);
                    return true;
                }
                if !mm_charge(1) {
                    return false;
                }
                if !crate::domain::kmem_charge_atomic(d, crate::domain::KmemClass::PageTable, page) {
                    mm_discharge(1);
                    return false;
                }
                return true;
            }
            mm_discharge(1);
            crate::domain::kmem_discharge(d, crate::domain::KmemClass::PageTable, page);
            return true;
        }
        let b = &mut (*TASKS.get_mut(idx)).mem.pt_build;
        *b = if what != TableCharge::Return { b.saturating_add(1) } else { b.saturating_sub(1) };
        true
    }
}

fn fault_hook() {
    let idx = my_idx();
    unsafe {
        if idx < MAX_TASKS {
            (*TASKS.get_mut(idx)).mem.faults = TASKS[idx].mem.faults.saturating_add(1);
        }
    }
}

pub fn install_mm_hooks() {
    azos_mm::vmm::set_table_hook(table_hook);
    azos_mm::vmm::set_fault_hook(fault_hook);
    azos_mm::aspace::set_current_hook(current_aspace);
    azos_mm::aspace::set_root_hook(aspace_of_root);
}

pub fn take_current_pt_build() -> u32 {
    let idx = my_idx();
    unsafe {
        if idx >= MAX_TASKS { return 0; }
        core::mem::take(&mut (*TASKS.get_mut(idx)).mem.pt_build)
    }
}

/// The declared base, before growth. A growth stays this Domain's and never becomes another's base.
pub fn current_mem_policy() -> (u32, bool) {
    let idx = my_idx();
    {
        if idx >= MAX_TASKS { return (0, false); }
        let d = TASKS[idx].domain();
        (crate::domain::base(d), crate::domain::mem_locked(d))
    }
}

pub fn current_mem_locked() -> bool {
    current_mem_policy().1
}

/// 0: the Domain never grows.
pub fn current_mem_ceiling() -> u32 {
    let idx = my_idx();
    if idx >= MAX_TASKS { return 0; }
    crate::domain::ceiling(TASKS[idx].domain())
}

pub fn current_domain() -> Option<crate::domain::Key> {
    let idx = my_idx();
    (idx < MAX_TASKS).then(|| TASKS[idx].domain())
}

pub fn current_mem_report() -> (u32, u32, bool) {
    let idx = my_idx();
    {
        if idx >= MAX_TASKS { return (0, 0, false); }
        let d = TASKS[idx].domain();
        (TASKS[proc_slot(idx)].mem.faults, crate::domain::peak(d), crate::domain::mem_locked(d))
    }
}

/// The caller already checked `frames` against `limit`, so this charge cannot be refused.
pub fn mm_install_frames(limit: u32, ceiling: u32, locked: bool, frames: u32) {
    let idx = my_idx();
    {
        if idx >= MAX_TASKS { return; }
        install_domain_mem(TASKS[idx].domain(), limit, ceiling, locked, frames, true);
    }
}

/// `promised` frames were already admitted, so a refusal here would drop them silently.
fn install_domain_mem(d: crate::domain::Key, limit: u32, ceiling: u32, locked: bool, frames: u32, promised: bool) {
    crate::domain::set_limit(d, limit);
    crate::domain::set_ceiling(d, ceiling);
    crate::domain::set_mem_locked(d, locked);
    let used = if promised {
        crate::domain::charge_unrefused(d, frames)
    } else {
        crate::domain::charge(d, frames)
    };
    if let Some(used) = used {
        MM_PEAK_GLOBAL.fetch_max(used, Ordering::Relaxed);
    }
}

/// KiB. 0 means no limit.
pub fn current_kmem_kib() -> u32 {
    let idx = my_idx();
    {
        if idx >= MAX_TASKS { return 0; }
        crate::domain::kmem_limit_kib(TASKS[idx].domain())
    }
}

pub fn set_current_kmem_kib(kib: u32) {
    let idx = my_idx();
    {
        if idx < MAX_TASKS { crate::domain::set_kmem_limit_kib(TASKS[idx].domain(), kib); }
    }
}

pub fn set_task_kmem_kib(idx: usize, kib: u32) {
    unsafe {
        if idx >= MAX_TASKS || !TASK_VALID[idx].load(Ordering::Relaxed) { return; }
        crate::domain::set_kmem_limit_kib(TASKS[idx].domain(), kib);
    }
}

/// 0 leaves the Domain where it is. A child starts in its creator's partition.
fn install_partition(d: crate::domain::Key, partition: u16) {
    use azos_arch::Cpu;
    use azos_arch_api::qos;
    if partition == 0 {
        return;
    }
    let c = azos_arch::ARCH.qos_controller();
    let rank = qos::PLAN.rank(partition);
    crate::domain::set_partition(d, crate::qos::effective(partition, c, rank.is_some()));
    crate::domain::set_isolated(d, qos::isolation(partition, c, rank).is_ok());
}

/// The task keeps running here, so the hart's tag is updated now, not at the next switch.
pub fn set_current_partition(partition: u16) {
    use azos_arch::Interrupts;
    if partition == 0 {
        return;
    }
    // Interrupts masked: the CPU id the tag is cached under must stay this
    // hart's from the read to the write.
    let saved = azos_arch::ARCH.disable_all();
    let cpu = current_cpu_id();
    unsafe {
        let idx = PER_CPU[cpu].current_idx.load(Ordering::Relaxed);
        if idx < MAX_TASKS {
            install_partition(TASKS[idx].domain(), partition);
            crate::asid::qos_switch_in(&TASKS[idx]);
        }
    }
    azos_arch::ARCH.restore(saved);
}

pub fn set_task_partition(idx: usize, partition: u16) {
    unsafe {
        if idx >= MAX_TASKS || !TASK_VALID[idx].load(Ordering::Relaxed) { return; }
        install_partition(TASKS[idx].domain(), partition);
    }
}

pub fn set_task_mem(idx: usize, limit: u32, ceiling: u32, locked: bool, frames: u32) -> bool {
    if limit != 0 && frames > limit {
        MM_QUOTA_REFUSALS.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    unsafe {
        if idx >= MAX_TASKS || !TASK_VALID[idx].load(Ordering::Relaxed) { return false; }
        install_domain_mem(TASKS[idx].domain(), limit, ceiling, locked, frames, false);
    }
    true
}

pub fn note_mm_quota_refusal() {
    MM_QUOTA_REFUSALS.fetch_add(1, Ordering::Relaxed);
}

/// A fork child counts as one instance. The claim is a compare-exchange, so two harts cannot both take the last one. Rows are stored as index + 1.
pub use crate::row_gate::{row_cap, row_claim, row_claim_for_fork, row_live, row_release};

const ROW_SLOTS: usize = azos_limits::MAX_TASKS;
static MM_INSTANCE_REFUSALS: AtomicU32 = AtomicU32::new(0);

/// Taken once at boot. A level-1-aligned run is what fragmentation makes impossible later. `F_PINNED`, so a teardown cannot free it.
const ARENA_SLOTS: usize = if azos_limits::LOCKED_HUGE_LEAVES { ROW_SLOTS } else { 0 };

static ROW_ARENA: [AtomicUsize; ARENA_SLOTS] = [const { AtomicUsize::new(0) }; ARENA_SLOTS];
static ROW_ARENA_BYTES: [AtomicUsize; ARENA_SLOTS] = [const { AtomicUsize::new(0) }; ARENA_SLOTS];

pub fn row_arena_reserve(row: u16, bytes: usize) -> azos_common::error::KResult<usize> {
    use azos_common::error::KernelError;
    let page = azos_arch::PAGE_SIZE;
    let slot = ROW_ARENA.get((row as usize).wrapping_sub(1)).ok_or(KernelError::OutOfMemory)?;
    if bytes == 0 || bytes % azos_mm::vmm::MEGA_SIZE != 0 {
        return Err(KernelError::InvalidArg);
    }
    if slot.load(Ordering::Acquire) != 0 {
        return Err(KernelError::AlreadyMapped);
    }
    let pa = azos_mm::pmm::alloc_contiguous_aligned(bytes / page, azos_mm::vmm::MEGA_SIZE)?.as_usize();
    for off in (0..bytes).step_by(page) {
        // An unpinned frame can be taken for a promoted block and freed under the row.
        if !azos_mm::pmm::set_frame_modifier(pa + off, azos_mm::frame::F_PINNED, true) {
            unpin_and_free(pa, off);
            return Err(KernelError::InvalidArg);
        }
    }
    ROW_ARENA_BYTES[row as usize - 1].store(bytes, Ordering::Relaxed);
    slot.store(pa, Ordering::Release);
    Ok(pa)
}

fn unpin_and_free(pa: usize, bytes: usize) {
    for off in (0..bytes).step_by(azos_arch::PAGE_SIZE) {
        let _ = azos_mm::pmm::set_frame_modifier(pa + off, azos_mm::frame::F_PINNED, false);
        let _ = azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(pa + off));
    }
}

pub fn row_arena(row: u16) -> Option<(usize, usize)> {
    let i = (row as usize).wrapping_sub(1);
    let pa = ROW_ARENA.get(i)?.load(Ordering::Acquire);
    (pa != 0).then(|| (pa, ROW_ARENA_BYTES[i].load(Ordering::Relaxed)))
}

pub fn row_arena_release(row: u16) {
    let i = (row as usize).wrapping_sub(1);
    let Some(slot) = ROW_ARENA.get(i) else { return };
    let pa = slot.swap(0, Ordering::AcqRel);
    if pa != 0 {
        unpin_and_free(pa, ROW_ARENA_BYTES[i].swap(0, Ordering::Relaxed));
    }
}

pub fn row_arena_release_all() {
    for row in 1..=ARENA_SLOTS as u16 {
        row_arena_release(row);
    }
}

pub fn current_mem_row() -> u16 {
    let idx = my_idx();
    {
        if idx >= MAX_TASKS { return 0; }
        TASKS[idx].mem.row
    }
}

/// A thread's own row is 0. Exec compares the leader's.
pub fn current_proc_mem_row() -> u16 {
    let idx = my_idx();
    {
        if idx >= MAX_TASKS { return 0; }
        TASKS[proc_slot(idx)].mem.row
    }
}

pub fn set_current_mem_row(row: u16) {
    let idx = my_idx();
    unsafe {
        if idx >= MAX_TASKS { return; }
        (*TASKS.get_mut(idx)).mem.row = row;
    }
}

pub fn set_task_mem_row(idx: usize, row: u16) {
    unsafe {
        if idx >= MAX_TASKS || !TASK_VALID[idx].load(Ordering::Relaxed) { return; }
        (*TASKS.get_mut(idx)).mem.row = row;
    }
}

pub fn note_mm_instance_refusal() -> u32 {
    MM_INSTANCE_REFUSALS.fetch_add(1, Ordering::Relaxed).saturating_add(1)
}

pub fn mm_instance_refusals() -> u32 {
    MM_INSTANCE_REFUSALS.load(Ordering::Relaxed)
}


pub fn mm_reset_charge() {
    let idx = my_idx();
    {
        if idx != usize::MAX { crate::domain::reset_budget_fresh(TASKS[idx].domain()); }
    }
}

/// A fork child starts from its row's base, so what it holds past that is a growth of its own.
pub fn mm_charge_request_tid(tid: u32, pages: u32, may_grow: bool) -> bool {
    if pages == 0 { return true; }
    let Some(idx) = idx_for_tid(tid) else { return false };
    match crate::domain::charge_request(TASKS[idx].domain(), pages, may_grow) {
        Some(Ok((granted, used))) => {
            MM_PEAK_GLOBAL.fetch_max(used, Ordering::Relaxed);
            if let azos_mm::budget::Granted::Grew(_) = granted {
                MM_BUDGET_GROWTHS.fetch_add(1, Ordering::Relaxed);
            }
            true
        }
        _ => {
            MM_QUOTA_REFUSALS.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}

pub fn mm_charge_domain(key: crate::domain::Key, pages: u32) -> bool {
    if pages == 0 { return true; }
    if let Some(used) = crate::domain::charge(key, pages) {
        MM_PEAK_GLOBAL.fetch_max(used, Ordering::Relaxed);
        true
    } else {
        MM_QUOTA_REFUSALS.fetch_add(1, Ordering::Relaxed);
        false
    }
}

pub fn mm_discharge_domain(key: crate::domain::Key, pages: u32) {
    if pages != 0 {
        crate::domain::discharge(key, pages);
    }
}

/// Never refused: a restore has nowhere to report one.
pub fn mm_charge_restore_domain(key: crate::domain::Key) {
    crate::domain::charge_restore(key);
}

/// 4 KiB pages. 0 means no limit.
pub fn set_current_user_page_limit(limit: u32) {
    let idx = my_idx();
    {
        if idx != usize::MAX { crate::domain::set_limit(TASKS[idx].domain(), limit); }
    }
}

#[must_use]
pub fn current_user_pages() -> (u32, u32) {
    let idx = my_idx();
    {
        if idx == usize::MAX { return (0, 0); }
        crate::domain::used_limit(TASKS[idx].domain())
    }
}

static MM_PEAK_GLOBAL: AtomicU32 = AtomicU32::new(0);

#[must_use]
pub fn mm_peak_global() -> u32 {
    MM_PEAK_GLOBAL.load(Ordering::Relaxed)
}

/// Lock-free. A lock on the timer ISR's path would be worse than a count one allocation stale. The shared `autorun` row has to clear the hungriest program.
#[must_use]
pub fn mm_peak_pages() -> (u32, u32) {
    let mut best_tid = 0u32;
    let mut best = 0u32;
    unsafe {
        for i in 0..MAX_TASKS {
            if !TASK_VALID[i].load(Ordering::Relaxed) { continue; }
            let t = task_ref(i);
            let peak = crate::domain::peak(t.domain());
            if peak > best {
                best = peak;
                best_tid = t.tid;
            }
        }
    }
    (best_tid, best)
}

static MM_QUOTA_REFUSALS: AtomicU32 = AtomicU32::new(0);

#[must_use]
pub fn mm_quota_refusals() -> u32 {
    MM_QUOTA_REFUSALS.load(Ordering::Relaxed)
}

/// A row's base was smaller than what its task used.
static MM_BUDGET_GROWTHS: AtomicU32 = AtomicU32::new(0);

#[must_use]
pub fn mm_budget_growths() -> u32 {
    MM_BUDGET_GROWTHS.load(Ordering::Relaxed)
}

/// Bit 3 of the raw word is `WAKE_STAMP`. `Blocked` with `context_saving` set longer than a switch is a wake that can only stamp.
pub fn blocked_fastipc_ids(out: &mut [(u32, bool, u32, u32, bool)]) -> usize {
    let mut n = 0usize;
    unsafe {
        for i in 0..MAX_TASKS {
            if n >= out.len() { break; }
            if !TASK_VALID[i].load(Ordering::Relaxed) { continue; }
            let t = task_ref(i);
            // Acquire: seeing Blocked must make the published `wait_reason` visible.
            if t.state_acquire() != TaskState::Blocked { continue; }
            let word = t.state_word.load(Ordering::Acquire);
            let saving = t.context_saving.load(Ordering::Acquire);
            match t.wait_reason.load() {
                // Low 6 bits of the handle are the caller's call record (`ep_queue.rs`), on a board of at most 64 tasks.
                WaitReason::FastIpcClient(handle) => {
                    out[n] = (t.tid, true, (handle & 0x3F) as u32, word, saving);
                    n += 1;
                }
                WaitReason::FastIpcServer(tid)  => {
                    out[n] = (t.tid, false, tid, word, saving);
                    n += 1;
                }
                _ => {}
            }
        }
    }
    n
}

#[derive(Clone, Copy)]
pub struct BlockedRow {
    pub tid: u32,
    /// Moves whenever the task ran. A stuck task does not.
    pub switches: u64,
    pub reason: WaitReason,
    /// `None` until the owner is known.
    pub edge: Option<(azos_sync::waitgraph::EdgeKind, Option<u32>)>,
}

pub fn blocked_task_at(idx: usize) -> Option<BlockedRow> {
    // SAFETY: a live slot; every field read is an atomic or immutable while valid.
    let t = unsafe {
        if idx >= MAX_TASKS || !TASK_VALID[idx].load(Ordering::Relaxed) {
            return None;
        }
        task_ref(idx)
    };
    if t.state_acquire() != TaskState::Blocked {
        return None;
    }
    let edge = {
        use azos_sync::waitgraph::SchedPi;
        classes::PI.blocked_on(idx as azos_sync::waitgraph::TaskId).map(|o| o.peek())
    };
    Some(BlockedRow {
        tid: t.tid,
        switches: t.switches_voluntary.load(Ordering::Relaxed)
            .wrapping_add(t.switches_preempted.load(Ordering::Relaxed)),
        reason: t.wait_reason.load(),
        edge,
    })
}

#[derive(Clone, Copy)]
pub struct TaskRow {
    pub tid: u32,
    pub parent: u32,
    /// 0 is the most urgent.
    pub priority: u32,
    /// `R` ready or running, `S` blocked, `Z` exited and not yet freed.
    pub state: u8,
    pub name: [u8; 16],
}

pub fn task_row(tid: u32) -> Option<TaskRow> {
    let r = task_row_at(idx_for_tid(tid)?)?;
    if r.tid == tid { Some(r) } else { None }
}

/// The counters sum each slot's growth, so a task's counts need not outlive it.
pub fn task_switches_at(i: usize) -> Option<(u32, u64, u64)> {
    if i >= MAX_TASKS {
        return None;
    }
    unsafe {
        if !TASK_VALID[i].load(Ordering::Acquire) {
            return None;
        }
        let t = task_ref(i);
        Some((
            t.tid,
            t.switches_voluntary.load(Ordering::Relaxed),
            t.switches_preempted.load(Ordering::Relaxed),
        ))
    }
}

pub fn task_row_at(i: usize) -> Option<TaskRow> {
    if i >= MAX_TASKS {
        return None;
    }
    unsafe {
        if !TASK_VALID[i].load(Ordering::Acquire) {
            return None;
        }
        let t = task_ref(i);
        let state = match t.state_acquire() {
            TaskState::Ready | TaskState::Running => b'R',
            TaskState::Blocked => b'S',
            TaskState::Zombie => b'Z',
            TaskState::Invalid => return None,
        };
        let mut name = [0u8; 16];
        let len = t.name.iter().position(|&b| b == 0).unwrap_or(t.name.len()).min(16);
        name[..len].copy_from_slice(&t.name[..len]);
        Some(TaskRow {
            tid: t.tid,
            // A thread's parent is its process's (the leader's).
            parent: PARENT_TID[proc_slot(i)].load(Ordering::Relaxed),
            priority: t.priority.load(Ordering::Relaxed),
            state,
            name,
        })
    }
}

pub fn task_census() -> (u32, u32, u32, [u32; MAX_CPUS], u32, u32, [u32; 5]) {
    let mut ready = 0u32;
    let mut blocked = 0u32;
    let mut running = 0u32;
    let mut per_cpu = [0u32; MAX_CPUS];
    // Counted, not asserted: `Ready` and not queued is lost, `Blocked` and queued makes the next wake answer `AlreadyQueued`. A panic here would reset the board over a report.
    let mut ready_unqueued = 0u32;
    let mut blocked_queued = 0u32;

    let mut by_reason = [0u32; 5];
    unsafe {
        for i in 0..MAX_TASKS {
            if !TASK_VALID[i].load(Ordering::Relaxed) { continue; }
            let t = task_ref(i);
            match t.state_acquire() {
                TaskState::Ready => {
                    ready += 1;
                    if !t.queued.load(Ordering::Acquire) { ready_unqueued += 1; }
                    let c = if let Some(p) = t.pinned() {
                        p.min(ncpu() - 1)
                    } else {
                        (t.context.tp as usize).min(ncpu() - 1)
                    };
                    per_cpu[c] += 1;
                }
                TaskState::Blocked => {
                    blocked += 1;
                    if t.queued.load(Ordering::Acquire) { blocked_queued += 1; }
                    // A client on `FastIpcClient` with its reply already deposited is a lost wake. Any other wait means the model is wrong.
                    match t.wait_reason.load() {
                        WaitReason::FastIpcClient(_) => by_reason[0] += 1,
                        WaitReason::FastIpcServer(_) => by_reason[1] += 1,
                        WaitReason::Timer(_)         => by_reason[2] += 1,
                        WaitReason::WaitQueue        => by_reason[3] += 1,
                        _                            => by_reason[4] += 1,
                    }
                }
                TaskState::Running => running += 1,
                _ => {}
            }
        }
    }
    (ready, blocked, running, per_cpu, ready_unqueued, blocked_queued, by_reason)
}

/// Who is unqueued, not how many. Unsynchronised, so the read does not perturb the race.
pub fn ready_unqueued_ids(out: &mut [(u32, u32, u32, [u8; 8], crate::task::ready_site::Tag)]) -> usize {
    let mut n = 0usize;
    unsafe {
        for i in 0..MAX_TASKS {
            if n >= out.len() { break; }
            if !TASK_VALID[i].load(Ordering::Relaxed) { continue; }
            let t = task_ref(i);
            if t.state() != TaskState::Ready { continue; }
            if t.queued.load(Ordering::Acquire) { continue; }
            let home = if let Some(p) = t.pinned() {
                p as u32
            } else {
                t.context.tp as u32
            };
            let mut name = [0u8; 8];
            for (d, s) in name.iter_mut().zip(t.name.iter()) { *d = *s; }
            // Who published this task `Ready`, and on which hart. A shared site across victims is the answer.
            out[n] = (t.tid, t.priority.load(Ordering::Relaxed), home, name,
                      t.ready_site.load(Ordering::Relaxed));
            n += 1;
        }
    }
    n
}

pub fn task_priority(tid: u32) -> Option<u32> {
    unsafe { idx_for_tid(tid).map(|i| task_mut(i).priority.load(Ordering::Relaxed)) }
}

pub fn task_base_priority(tid: u32) -> Option<u32> {
    idx_for_tid(tid).map(|i| TASKS[i].base_priority.load(Ordering::Relaxed))
}

/// `-1` means any hart.
pub fn task_cpu_affinity(tid: u32) -> Option<i8> {
    unsafe { idx_for_tid(tid).map(|i| task_ref(i).affinity()) }
}

pub fn set_task_cpu_affinity(tid: u32, cpu: i8) -> bool {
    idx_for_tid(tid).map(|i| TASKS[i].set_affinity(cpu)).is_some()
}

/// Read in place. Copying the 132-byte filter sat on every ring-3 syscall. `num` past `u16::MAX` is refused. No current task is `Allow`.
#[inline]
pub fn current_syscall_verdict(num: u64) -> crate::filter::FilterVerdict {
    // SAFETY: `cpu` is this hart's id, read with interrupts masked
    // ([`on_this_hart`]): the word is the running task's own, not whatever a
    // hart the task has since left is running.
    let filter = on_this_hart(|cpu| unsafe { PER_CPU[cpu].current_filter.load(Ordering::Relaxed) });
    unsafe {
        // One load. `set_current_task` already did this arithmetic. Recomputing it was 8 instructions on every syscall (stride ×1152 on riscv64).
        if filter == 0 {
            // A Linux task's word is 0, and so is a foreign-mode thread's. `Linux` tells those from the other 0-word cases out of line.
            return if azos_limits::PERSONALITY_LINUX || azos_limits::PERSONALITY_FOREIGN {
                crate::filter::FilterVerdict::Personality
            } else {
                crate::filter::FilterVerdict::Allow
            };
        }
        (*(filter as *const SyscallFilter)).verdict_for(num)
    }
}

/// No filter word (a kernel task, or a Linux task) is `Allow`.
#[inline]
pub fn current_iface_verdict(key: u16) -> crate::filter::FilterVerdict {
    // SAFETY: as in [`current_syscall_verdict`].
    let filter = on_this_hart(|cpu| unsafe { PER_CPU[cpu].current_filter.load(Ordering::Relaxed) });
    unsafe {
        if filter == 0 {
            return crate::filter::FilterVerdict::Allow;
        }
        (*(filter as *const SyscallFilter)).iface_verdict(key)
    }
}

#[inline]
pub fn current_op_verdict(kind: u8, class: u8) -> crate::filter::FilterVerdict {
    // SAFETY: as in [`current_syscall_verdict`].
    let filter = on_this_hart(|cpu| unsafe { PER_CPU[cpu].current_filter.load(Ordering::Relaxed) });
    unsafe {
        if filter == 0 {
            return crate::filter::FilterVerdict::Allow;
        }
        (*(filter as *const SyscallFilter)).op_verdict(kind, class)
    }
}

pub fn task_iface_verdict(tid: u32, key: u16) -> Option<crate::filter::FilterVerdict> {
    let idx = idx_for_tid(tid)?;
    // SAFETY: `idx` is a valid slot index from `idx_for_tid`; the copy is
    // validated by the re-check below before it is used.
    let filter = TASKS[idx].syscall_filter;
    core::sync::atomic::fence(Ordering::Acquire);
    if tid_for_idx(idx) != Some(tid) {
        return None;
    }
    Some(filter.iface_verdict(key))
}

pub fn task_op_verdict(tid: u32, kind: u8, class: u8) -> Option<crate::filter::FilterVerdict> {
    let idx = idx_for_tid(tid)?;
    // SAFETY: `idx` is a valid slot index from `idx_for_tid`; the copy is
    // validated by the re-check below before it is used.
    let filter = TASKS[idx].syscall_filter;
    core::sync::atomic::fence(Ordering::Acquire);
    if tid_for_idx(idx) != Some(tid) {
        return None;
    }
    Some(filter.op_verdict(kind, class))
}

/// `None` when the current task is a Linux task. No current task is `Allow`.
pub fn zero_word_native_verdict(num: u64) -> Option<crate::filter::FilterVerdict> {
    let Some(idx) = current_slot() else { return Some(crate::filter::FilterVerdict::Allow) };
    if slot_is_linux(idx) {
        return None;
    }
    // SAFETY: the current task's own slot; its filter is read in place, as
    // the native path reads it through the word.
    Some(unsafe { (*core::ptr::addr_of!(TASKS[idx].syscall_filter)).verdict_for(num) })
}

/// Never answers [`crate::filter::FilterVerdict::Personality`].
pub fn current_native_verdict(num: u64) -> crate::filter::FilterVerdict {
    let Some(idx) = current_slot() else { return crate::filter::FilterVerdict::Allow };
    // SAFETY: the current task's own slot, its filter read in place.
    unsafe { (*core::ptr::addr_of!(TASKS[idx].syscall_filter)).verdict_for(num) }
}

pub(crate) fn slot_is_linux(idx: usize) -> bool {
    // SAFETY: a byte of a slot, written only at slot creation under
    // POOL_LOCK; a stale read names a task that is not switching here.
    !cfg!(feature = "linux-abi-tag-canary") && TASKS[idx].abi == crate::task::ABI_LINUX
}

#[inline]
pub fn current_personality() -> u8 {
    match current_slot() {
        // SAFETY: as `slot_is_linux`.
        Some(idx) if !cfg!(feature = "linux-abi-tag-canary") => TASKS[idx].personality().0,
        _ => crate::task::ABI_NATIVE,
    }
}

/// Native while a ring-3 runtime hosting the task runs (its syscall word is not 0 then).
pub fn current_refusal_personality() -> u8 {
    match current_slot() {
        Some(idx) => TASKS[idx].refusal_personality(super::filter_word_of(idx) == 0).0,
        None => crate::task::ABI_NATIVE,
    }
}

/// Native for a hosted task: its traps go to the runtime, and its other word-0 calls are native.
#[inline]
pub fn current_dispatch_personality() -> u8 {
    match current_slot() {
        // SAFETY: as `slot_is_linux`.
        Some(idx) if !TASKS[idx].hosted() && !cfg!(feature = "linux-abi-tag-canary") => TASKS[idx].personality().0,
        _ => crate::task::ABI_NATIVE,
    }
}

/// The scheduler never reads this. 0 when no task is current.
#[inline]
pub fn current_personality_state() -> u64 {
    current_slot().map_or(0, |idx| TASKS[idx].personality_state.get())
}

#[inline]
pub fn set_current_personality_state(w: u64) {
    if let Some(idx) = current_slot() {
        TASKS[idx].personality_state.set(w);
    }
}

pub fn task_personality_state(tid: u32) -> Option<u64> {
    idx_for_tid(tid).map(|idx| TASKS[idx].personality_state.get())
}

pub fn set_task_personality_state(tid: u32, w: u64) -> bool {
    match idx_for_tid(tid) {
        Some(idx) => {
            TASKS[idx].personality_state.set(w);
            true
        }
        None => false,
    }
}

pub fn current_is_linux() -> bool {
    azos_limits::PERSONALITY_LINUX && current_slot().is_some_and(slot_is_linux)
}

/// A personality entry whose TID is not a live Linux task has outlived its process and is free.
pub fn tid_is_linux(tid: u32) -> bool {
    azos_limits::PERSONALITY_LINUX && idx_for_tid(tid).is_some_and(slot_is_linux)
}

/// The riscv64 F/D file, or the aarch64 thread pointer. A hosted task carries it in either mode.
pub(crate) fn slot_is_foreign(idx: usize) -> bool {
    // SAFETY: as `slot_is_linux`.
    !cfg!(feature = "linux-abi-tag-canary") && TASKS[idx].abi != crate::task::ABI_NATIVE
}

pub fn current_is_foreign() -> bool {
    azos_limits::PERSONALITY_LINUX && current_slot().is_some_and(slot_is_foreign)
}

pub(crate) fn current_abi() -> u8 {
    match current_slot() {
        // SAFETY: as `slot_is_linux`.
        Some(idx) if azos_limits::PERSONALITY_LINUX => TASKS[idx].abi,
        _ => crate::task::ABI_NATIVE,
    }
}


/// The ring owner's profile, not the poller's. A slot freed and reused mid-read answers `None`.
pub fn task_syscall_verdict(tid: u32, num: u64) -> Option<crate::filter::FilterVerdict> {
    let idx = idx_for_tid(tid)?;
    // SAFETY: `idx` is a valid slot index from `idx_for_tid`; the copy is
    // validated by the re-check below before it is used.
    let filter = TASKS[idx].syscall_filter;
    core::sync::atomic::fence(Ordering::Acquire);
    if tid_for_idx(idx) != Some(tid) {
        return None;
    }
    Some(filter.verdict_for(num))
}

pub fn current_syscall_filter_enabled() -> bool {
    let idx = my_idx();
    {
        if idx >= MAX_TASKS { return false; }
        TASKS[idx].syscall_filter.enabled
    }
}

#[inline]
pub fn current_syscall_filter() -> SyscallFilter {
    let idx = my_idx();
    {
        if idx == usize::MAX { return SyscallFilter::disabled(); }
        TASKS[idx].syscall_filter
    }
}

#[inline]
pub fn set_current_syscall_filter(filter: SyscallFilter) {
    let idx = my_idx();
    unsafe {
        if idx != usize::MAX {
            (*TASKS.get_mut(idx)).syscall_filter = filter;
        }
    }
}

pub fn set_task_syscall_filter(idx: usize, filter: SyscallFilter) {
    unsafe {
        if idx < MAX_TASKS && TASK_VALID[idx].load(Ordering::Relaxed) {
            (*TASKS.get_mut(idx)).syscall_filter = filter;
        }
    }
}
