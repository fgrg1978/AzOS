// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::*;
use super::exit::task_release_all_resources;

/// Wire the four scheduler callbacks that `crates/core/sync`/`crates/core/sched`
/// register a function pointer for instead of depending on each other
/// directly, plus the exit hook that reclaims a dying task's resources.
///
/// Must run before any task can be woken, blocked, boosted, or can exit —
/// in practice, before `wake_harts()`/`scheduler::start()` on either ISA,
/// since task creation itself only enqueues (`install_topology` runs first
/// on both ISAs for the same "before anything spawns" reason, and this
/// follows immediately after `azos_sched::init()` on riscv64; aarch64
/// has no equivalent `init()` call at all — a separate, still-open gap,
/// not fixed by this function — so this is called as early as this
/// `kernel_main` safely can, right after `install_ring3_seams`).
///
/// Shared between both `kernel_main`s: riscv64 had all four calls inline
/// in its own body until this hoist; aarch64 never called any of them,
/// which is a silent-failure class distinct from `install_topology`'s
/// (that one halts the board on a REFUSED deadline admission — loud).
/// Every one of these degrades quietly instead:
///
///   - `preempt::set_resched_callback`: K-C29's deferred-preemption debt
///     is paid here when the outermost `PreemptGuard` drops with a tick
///     owed. INERT today on both ISAs — nothing constructs a guard until
///     `SpinLockGuard` carries one — registered anyway so the mechanism
///     is never half-wired (a deferral with no callback is a tick
///     silently dropped the day something does construct one).
///   - `azos_sched::TaskHooks::exit`: without it,
///     `task_release_all_resources` never runs on task exit, so typed
///     capabilities, legacy IPC handles, shared-memory references, file
///     descriptors and driver-server slots all leak silently on every
///     exit — `crates/core/sched/src/scheduler.rs`'s own doc for this hook
///     states there is no error and no failing test for the omission.
///   - `waitqueue::wq_set_callbacks`: without it, `WaitQueue::wait()`
///     degrades to a busy spinloop instead of blocking (`crates/core/sync/src/
///     waitqueue.rs`'s own doc, "safe for early boot" — but never
///     upgraded past that boot-time fallback on aarch64). This is what
///     `Completion` blocks on; it does NOT gate
///     `sys::sleep` (`crates/core/syscall/src/sleep.rs` blocks through
///     `task_block_outcome(WaitReason::Timer)` directly, not through a
///     WaitQueue), so `reflex`'s own 25 ms polling period is unaffected
///     by this particular gap — static analysis plus an empirical boot
///     (`aarch64: sched hooks` gate row exercises what this DOES fix; see
///     kernel/src/main.rs's task history for the reflex reboot check).
///
/// `task_release_all_resources` used to be `#[cfg(target_arch =
/// "riscv64")]` — dead code on aarch64 with no caller, same reasoning
/// `install_board_hw`'s own doc gives for its own former gate — and lost
/// that `#[cfg]` in the same change that added this function, since it is
/// now called from both `kernel_main`s.
/// The deferred-preemption callback: [`azos_sched::task_preempt_deferred`]
/// once the boot CPU has entered the scheduler (`trap::RESCHED`'s gate),
/// nothing before. `kernel_main` is no task: a switch away from it saves
/// nothing, so the rest of it never runs, `arch_enter_scheduler` included
/// (riscv64: `sie.STIE` never set, every task asleep on a timer that cannot
/// fire). The boot network self-test's loopback deliveries under
/// `loopback-preempt-probe` did exactly that (`net: loopback preempted (rv)`
/// hung with `sie=0x202`, `sip.STIP` pending, no "[SCHED] Starting
/// scheduler"); a wake that outranks the current slot during boot sets the
/// same debt. The debt is already cleared when this runs, and dropping it is
/// right: before the gate there is nothing to preempt.
pub(crate) fn preempt_deferred() {
    if crate::trap::RESCHED.is_live() {
        azos_sched::task_preempt_deferred();
    }
}

/// What the other crates keep per task, told at each lifecycle point.
static TASK_HOOKS: azos_sched::TaskHooks = azos_sched::TaskHooks {
    // The single entry point that releases typed capabilities, legacy IPC
    // handles and shared-memory references: anything narrower leaks
    // silently, because nothing reports an un-revoked capability.
    exit: task_release_all_resources,
    // An exec forgets the shared-memory mapping records of the image it leaves.
    exec: azos_ipc::memobj::memobj_exec,
    // An exec from a thread that is not its process's leader takes the
    // leader's identity; what is kept per pool slot outside `azos_sched`
    // moves with it.
    identity: task_identity_moved,
    // The admin task list; it writes nothing until the tree is published,
    // and with no admin pages there is no list.
    #[cfg(feature = "inspect")]
    view: azos_sched::view_hook(azos_limits::INSPECT_ADMIN_PAGES as usize, super::super::inspect::task_changed),
    #[cfg(not(feature = "inspect"))]
    view: None,
    // What must wait for the dying task's address space to go: the driver
    // supervisor's wake.
    exit_late: crate::drv_supervisor::exit_after_teardown,
    // Without it every forked child's cap table stays empty, silently
    // (`azos_ipc::task_fork_grant`; owner_tid == parent_tid).
    fork: azos_ipc::task_fork_grant,
};

/// The process's per-slot state outside `azos_sched`
/// moves from the leader's slot `from` to the exec'ing thread's `to`, now
/// named `tid` (`scheduler::exec_take_over`): the seed row a fork reseeds
/// from. The capability table and the frame budget stay where they are, in
/// the process's domain.
fn task_identity_moved(from: usize, to: usize, tid: u32) {
    azos_syscall::seed_row::hand_over(from, to, tid);
}

#[inline(always)]
pub(in crate::boot) fn install_task_hooks() {
    azos_sched::install_task_hooks(&TASK_HOOKS);
    // An exec keeps the frames the Domain's MemObjs and io_rings hold in its budget.
    azos_sched::domain::set_retained_hook(azos_ipc::exec_retained_pages);
    // A Domain's end is told to the ports bound to it (`PORT_SRC_DOMAIN`).
    if azos_limits::DOMAIN_DEATH_NOTICE {
        azos_sched::domain::set_death_hook(azos_ipc::port::port_domain_gone);
    }
    // A refusal's receipt reaches the refused task's per-task vDSO page.
    if azos_decision::OWN_IDS {
        azos_sched::domain::set_receipt_page_hook(receipt_page);
    }
}

fn receipt_page(tid: u32, id: u64) {
    if let Some(idx) = azos_sched::idx_for_tid(tid) {
        azos_mm::vdso::task_page_set_last_decision(idx, tid, id);
    }
}

#[inline(always)]
pub(in crate::boot) fn install_ushell_hooks() {
    // The component manager starts the console program, so the console's
    // start timeout begins at that `SYS_SPAWN_EX`, and the program gets its
    // console there (`console_mode::console_start`).
    azos_syscall::ushell::set_spawn_ex_hook(crate::console_mode::note_spawn_ex);
    azos_syscall::ushell::set_sup_give_up_hook(drv_supervisor::manager_gives_up);
    azos_syscall::ushell::set_console_start_hook(crate::console_mode::console_start);
}
