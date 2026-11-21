// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::*;

/// The robust walk's shm lookup (sched -> ipc): `(region, offset)` of the
/// word at `va` of process `proc_id`, if a shm region it maps holds it.
/// Takes `MEMOBJS` only; never called under the futex table lock.
pub(super) fn robust_shm_word_of(proc_id: u32, va: u64) -> Option<(u32, u32)> {
    let (region, off) = azos_ipc::memobj::memobj_resolve_mapped(proc_id, usize::try_from(va).ok()?)?;
    Some((region, u32::try_from(off).ok()?))
}

/// `azos_ipc::memobj::ProtectHook`: take the write permission from
/// (`write == false`) or give it back to (`true`) the holder's user leaves in
/// the range, then shoot the range down on every hart
/// (`vmm::set_user_range_write`). Called with the MemObj table held, never
/// from an interrupt, as `mapping_unmap` is.
fn mapping_protect(root: usize, va: usize, pages: usize, write: bool) -> usize {
    let end = va.saturating_add(pages.saturating_mul(azos_arch::PAGE_SIZE));
    azos_mm::vmm::set_user_range_write(root, va, end, write)
}

/// `azos_ipc::memobj::UnmapHook`: remove a MOVE's, a revoke's or a shrink's
/// mapping from the holder's page table and shoot it down on every hart that may hold it. No frame
/// is freed: they are the region's, given back by the booked reference
/// afterwards. Called with the MemObj table held, never
/// from an interrupt: the walk's kernel-table guard takes `KERNEL_PT`'s plain
/// lock.
fn mapping_unmap(root: usize, va: usize, pages: usize) {
    let end = va.saturating_add(pages.saturating_mul(azos_arch::PAGE_SIZE));
    azos_mm::vmm::unmap_user_range_keep(root, va, end);
}

/// The take's second half (`memobj::ShootdownHook`), with no lock held.
fn take_shoot(root: usize, va: usize, pages: usize) {
    azos_mm::vmm::shootdown_user_range(root, va, pages.saturating_mul(azos_arch::PAGE_SIZE));
}

/// The `ioring-wk` task's TID once it runs (0 before).
static IORING_WK_TID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Set by a hand-off; ends the worker's sleep.
static IORING_WK_KICK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The io_ring worker's waker (any task context, no lock held): an RT
/// submitter's pass handed a ring off (`io_ring_worker_pass`).
fn ioring_wk_wake() {
    use core::sync::atomic::Ordering::SeqCst;
    if IORING_WK_KICK.swap(true, SeqCst) { return; }
    let tid = IORING_WK_TID.load(SeqCst);
    if tid != 0 {
        azos_sched::scheduler::wake_task_by_tid(tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
    }
}

/// Kconfig `IORING_WORKER`: runs the file entries (and the passes behind
/// them) that a real-time submitter may not run itself (owner rule: RT only
/// enqueues). Never RT. Sleeps until kicked; the 100 ms bound only covers a
/// kick that raced the sleep's start.
fn ioring_worker_task(_: usize) {
    use core::sync::atomic::Ordering::SeqCst;
    IORING_WK_TID.store(azos_sync::waitqueue::caller_tid(), SeqCst);
    let per_ms = (azos_time::TIMER_FREQ / 1000).max(1);
    loop {
        IORING_WK_KICK.store(false, SeqCst);
        azos_ipc::io_ring::io_ring_worker_pass();
        let end = azos_time::now() + 100 * per_ms;
        while azos_time::now() < end && !IORING_WK_KICK.load(SeqCst) {
            azos_sched::task_block(azos_sched::WaitReason::Timer(end));
        }
    }
}

/// Create the io_ring worker (Kconfig `IORING_WORKER`, every ISA, disk or
/// not) and arm the `ioring-rt-inline` runtime canary.
pub(crate) fn create_ioring_worker_task() {
    if canary!("ioring-rt-inline") {
        azos_syscall::ioring_ops::RT_INLINE_CANARY.store(true, core::sync::atomic::Ordering::SeqCst);
    }
    if !azos_limits::IORING_WORKER { return; }
    azos_syscall::ioring_ops::set_worker_wake(ioring_wk_wake);
    azos_sched::task_create(
        "ioring-wk", ioring_worker_task, 0, azos_limits::IORING_WORKER_PRIORITY as u32);
    kprintln!("[SCHED] Created ioring-wk task (prio {})", azos_limits::IORING_WORKER_PRIORITY);
}

/// A server claiming a named endpoint wakes the calls that waited for it
/// (Kconfig `LAZY_START`). Before the first user task.
pub(super) fn install_lazy_wakeups() {
    if azos_limits::LAZY_START {
        azos_ipc::endpoint::set_claim_hook(|ep| {
            azos_ipc::lazy_wake::claimed(ep);
        });
    }
}

#[inline(always)]
pub(super) fn install_memobj_hooks() {
    // A MOVE, a revoke or a shrink of a MemObj removes a holder's mapping
    // through this hook. Before the first user task.
    azos_ipc::memobj::install_host();
    azos_ipc::memobj::set_unmap_hook(mapping_unmap);
    // The reclaimer's take clears a page's leaves under the object table and
    // shoots them down after it.
    azos_ipc::memobj::set_take_hooks(azos_mm::vmm::clear_user_leaf_unflushed, take_shoot);
    // `SYS_MO_MAP`'s protect form changes a mapping's write permission
    // through this hook.
    azos_ipc::memobj::set_protect_hook(mapping_protect);
    // D4/L6: a MOVE of a MemObj capability hands the object's references,
    // charge and ownership to the receiver and removes the sender's mapping
    // (`azos_ipc::memobj::memobj_move`); a moved socket's owner goes with its
    // capability, in the same step. Before the first user task.
    azos_caps::cap_store::set_move_hook(azos_ipc::memobj::memobj_moved);
    azos_caps::cap_store::set_move_claim_hook(azos_syscall::handlers::socket_move_claim);
    // A revoked share loses its mapping: the sweep that revokes the
    // descendants of a warrant (`SYS_CAP_REVOKE`) hands each swept `Cap<Shm>` to
    // `azos_ipc::memobj::memobj_warrant_swept`, which unmaps the Domain's
    // holders on every hart and gives back their references. Before the first
    // user task.
    azos_caps::cap_store::set_swept_hook(azos_ipc::memobj::memobj_warrant_swept);
}
