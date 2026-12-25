// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::*;

/// `(region, offset)` of `va` in process `proc_id`. Takes `MEMOBJS` only, never under the futex table lock.
pub(super) fn robust_shm_word_of(proc_id: u32, va: u64) -> Option<(u32, u32)> {
    let (region, off) = azos_ipc::memobj::memobj_resolve_mapped(proc_id, usize::try_from(va).ok()?)?;
    Some((region, u32::try_from(off).ok()?))
}

/// No frame is freed. Called with the MemObj table held, never from an interrupt (`KERNEL_PT`'s plain lock).
fn mapping_unmap(root: usize, va: usize, pages: usize) {
    let end = va.saturating_add(pages.saturating_mul(azos_arch::PAGE_SIZE));
    azos_mm::vmm::unmap_user_range_keep(root, va, end);
}

/// [`mapping_unmap`], and the pages whose leaf read written (`vmm::leaf_written`): bit `i` is the page at `va + i * PAGE_SIZE`.
fn mapping_unmap_written(root: usize, va: usize, pages: usize) -> u64 {
    azos_mm::vmm::unmap_user_range_written(root, va, pages)
}

/// The take's shootdown, with no lock held.
fn take_shoot(root: usize, va: usize, pages: usize) {
    azos_mm::vmm::shootdown_user_range(root, va, pages.saturating_mul(azos_arch::PAGE_SIZE));
}

static IORING_WK_TID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

static IORING_WK_KICK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Any task context, no lock held.
fn ioring_wk_wake() {
    use core::sync::atomic::Ordering::SeqCst;
    if IORING_WK_KICK.swap(true, SeqCst) { return; }
    let tid = IORING_WK_TID.load(SeqCst);
    if tid != 0 {
        azos_sched::scheduler::wake_task_by_tid(tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
    }
}

/// File entries an RT submitter may not run. Never RT. The 100 ms bound only covers a kick that raced the sleep.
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

/// Arm the `ioring-rt-inline` runtime canary, then the worker when `IORING_WORKER` is on.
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

/// Before the first user task.
pub(super) fn install_lazy_wakeups() {
    azos_ipc::lend::set_hooks(
        azos_sched::port_lend::publisher,
        azos_sched::port_lend::urge_of,
        azos_sched::port_lend::lend,
        azos_sched::port_lend::unlend,
    );
    if azos_limits::LAZY_START {
        azos_ipc::endpoint::set_claim_hook(|ep| {
            azos_ipc::lazy_wake::claimed(ep);
        });
    }
}

fn lease_swept(id: u32, owner: u32) {
    if canary!("file-lease-revoke-skip") {
        return;
    }
    azos_syscall::file_lease::lease_swept(id, owner);
}

fn share_swept(resource: u32, owner: u32, kept: azos_caps::cap::CapPerms) {
    if canary!("shm-revoke-skip") {
        return;
    }
    azos_ipc::memobj::memobj_warrant_swept_keeping(resource, owner, kept);
}

const _: () = assert!(azos_caps::cap::objref::SOCKET.idx_bits() == azos_net::socket::SOCKET_ID.idx_bits());

fn sweep_socket_handles(index: u32) {
    for kind in azos_abi::cap::ty::SOCKETS {
        azos_caps::cap::objref::sweep_index(kind, index);
    }
}

/// Asked with the socket table locked: it reads the task table and takes no lock.
fn task_ended(tid: u32) -> bool {
    azos_sched::live_idx_for_tid(tid).is_none()
}

#[cfg(feature = "ktest")]
azos_ktest::ktest_late! {
    // Runtime canary `socket-owner-probe-unset`: the probe is not installed, and the ended task gets a socket.
    fn ended_task_gets_no_socket() {
        use azos_abi::net::SocketKind;
        use azos_net::{socket_close, socket_create_owned};
        use core::sync::atomic::{AtomicU32, Ordering};
        static TID: AtomicU32 = AtomicU32::new(0);
        fn exits(_: usize) {
            TID.store(azos_sched::current_task_tid(), Ordering::Release);
            azos_sched::task_exit();
        }
        let alive = socket_create_owned(SocketKind::UDP4, azos_sched::current_task_tid());
        if alive < 0 {
            return Err("a live task got no socket");
        }
        socket_close(alive);
        azos_sched::task_create_affinity("socket-ended", exits, 0, azos_limits::KTEST_LATE_PRIORITY as u32, -1);
        crate::ktest::wait("the task never ran", || TID.load(Ordering::Acquire) != 0)?;
        let tid = TID.load(Ordering::Acquire);
        crate::ktest::wait("the task never ended", || azos_sched::idx_for_tid(tid).is_none())?;
        let ended = socket_create_owned(SocketKind::UDP4, tid);
        if ended >= 0 {
            socket_close(ended);
            return Err("a task that ended was given a socket");
        }
        Ok(())
    }
}

#[inline(always)]
pub(super) fn install_memobj_hooks() {
    // Before the first user task. The take clears a leaf under the object table and shoots it down after.
    azos_ipc::memobj::install_host();
    azos_ipc::memobj::set_unmap_hook(mapping_unmap);
    azos_ipc::memobj::set_unmap_written_hook(mapping_unmap_written);
    azos_ipc::memobj::set_take_hooks(azos_mm::vmm::clear_user_leaf_unflushed, take_shoot);
    azos_ipc::memobj::set_protect_hook(azos_mm::vmm::protect_memobj_mapping);
    azos_ipc::memobj::set_reap_hook(azos_syscall::file_map::reap_idle_window);
    if azos_limits::MM_HW_DIRTY {
        azos_ipc::memobj::set_dirty_hook(azos_mm::vmm::harvest_user_dirty);
    }
    azos_caps::cap_store::set_move_hook(azos_ipc::memobj::memobj_moved);
    azos_caps::cap_store::set_move_claim_hook(azos_syscall::handlers::move_claim);
    azos_caps::cap_store::set_swept_hook(share_swept);
    azos_net::socket::set_sweep_hook(sweep_socket_handles);
    if !canary!("socket-owner-probe-unset") {
        azos_net::socket::set_owner_ended_probe(task_ended);
    }
    azos_ipc::cap_seed::set_nic_generation(azos_net::ip::iface_generation);
    azos_caps::cap_store::set_lease_hook(lease_swept);
    azos_caps::cap_store::set_end_hook(&azos_syscall::ending::END);
    azos_mm::pager::set_private_lease_hook(azos_syscall::file_map::private_lease);
}
