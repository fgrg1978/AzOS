// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::*;
use super::exit::task_release_all_resources;

/// Before `trap::RESCHED` is live, `kernel_main` is not a task. A switch away saves nothing, so the debt is dropped.
pub(crate) fn preempt_deferred() {
    if crate::trap::RESCHED.is_live() {
        azos_sched::task_preempt_deferred();
    }
}

static TASK_HOOKS: azos_sched::TaskHooks = azos_sched::TaskHooks {
    // Anything narrower leaks. Nothing reports an un-revoked capability.
    exit: task_release_all_resources,
    exec: azos_ipc::memobj::memobj_exec,
    identity: task_identity_moved,
    #[cfg(feature = "inspect")]
    view: azos_sched::view_hook(azos_limits::INSPECT_ADMIN_PAGES as usize, super::super::inspect::task_changed),
    #[cfg(not(feature = "inspect"))]
    view: None,
    exit_late: crate::drv_supervisor::exit_after_teardown,
    // Without it a forked child's cap table stays empty.
    fork: azos_ipc::task_fork_grant,
};

/// The seed row moves with the exec. The capability table and the frame budget stay in the process's domain.
fn task_identity_moved(from: usize, to: usize, tid: u32) {
    azos_syscall::seed_row::hand_over(from, to, tid);
}

#[inline(always)]
pub(in crate::boot) fn install_task_hooks() {
    azos_sched::install_task_hooks(&TASK_HOOKS);
    // An exec keeps the frames the Domain's MemObjs and io_rings hold.
    azos_sched::domain::set_retained_hook(azos_ipc::exec_retained_pages);
    // A Domain's end is told to the ports bound to it (`PORT_SRC_DOMAIN`).
    if azos_limits::DOMAIN_DEATH_NOTICE {
        azos_sched::domain::set_death_hook(azos_ipc::port::port_domain_gone);
    }
    if azos_decision::OWN_IDS {
        azos_sched::domain::set_receipt_page_hook(receipt_page);
    }
    azos_sched::domain::set_sweep_hook(sweep_domain_handles);
}

const _: () = assert!(azos_caps::cap::objref::DOMAIN.idx_bits() == azos_sched::domain::LAYOUT.idx_bits());

fn sweep_domain_handles(slot: u32) {
    azos_caps::cap::objref::sweep_index(azos_abi::cap::ty::DOMAIN, slot);
}

fn receipt_page(tid: u32, id: u64) {
    if let Some(idx) = azos_sched::idx_for_tid(tid) {
        azos_mm::vdso::task_page_set_last_decision(idx, tid, id);
    }
}

#[inline(always)]
pub(in crate::boot) fn install_ushell_hooks() {
    // The console's start timeout begins at the component manager's `SYS_SPAWN_EX`.
    azos_syscall::ushell::set_spawn_ex_hook(crate::console_mode::note_spawn_ex);
    azos_syscall::ushell::set_sup_give_up_hook(drv_supervisor::manager_gives_up);
    azos_syscall::ushell::set_console_start_hook(crate::console_mode::console_start);
}
