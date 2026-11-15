// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::*;

/// The dying task `tid`'s wheels: every wheel it still commands is stopped
/// (duty 0, coast) and the stop recorded with its reason; it does not latch
/// the e-stop (Kconfig `MOTOR_COMMANDER_EXIT_STOP`,
/// `azos_syscall::motor_commander`).
fn commander_exit_stop(tid: u32) {
    azos_syscall::authority_host::release(tid);
    let (taken, stopped) = azos_syscall::motor_commander::exit_stop(tid);
    if taken != 0 {
        #[cfg(all(feature = "ktest", feature = "use-robot"))]
        crate::smokes::commander_exit::note_stopped(tid);
        use azos_actuation::{estop, logger};
        let detail = estop::commander_lost_detail(tid, taken);
        let _ = logger::log_safety_violation_durable(
            logger::SAFETY_ESTOP, estop::ESTOP_ACTION_COMMANDER_LOST, detail);
        azos_drv_sys::kwarn!(
            "[MOTOR] commander tid {} exited: wheels {:#x} SAFE STOP (duty 0 on {:#x}; SAFETY_ESTOP action {} detail {:#x}, not latched)",
            tid, taken, stopped, estop::ESTOP_ACTION_COMMANDER_LOST, detail);
    }
}

/// Release every per-task resource when a task dies.
///
/// The exit hook takes a single `fn(u32)`, and two crates need to clean up:
/// `azos_ipc` (legacy handles, typed caps, shared-memory references) and
/// `azos_net` (sockets). Neither can call the other — `crates/net/stack` is
/// deliberately scheduler-agnostic and `crates/core/ipc` has no business knowing
/// about sockets — so the kernel is the only place the two can be joined.
///
/// **Ordering is deliberate: IPC first, sockets second.** `socket_release_all`
/// is not pure bookkeeping — for a socket in `Established`/`CloseWait` it
/// TRANSMITS a FIN synchronously through the NIC. Doing that after the
/// capability teardown means a task cannot be holding a half-revoked
/// capability while its connection is still being closed on the wire.
///
/// **Do not move this hook later in `task_exit`.** `cap_store::reset` resolves
/// the TID back to a task-pool slot and only works while `TASK_VALID[idx]` is
/// still true; the hook fires before the Zombie marking and long before
/// `do_schedule` frees the slot. Moved past either point it becomes a silent
/// no-op, which is exactly the failure mode this cleanup exists to prevent.
///
/// Shared between both ISAs since `install_sched_hooks` registers this on
/// both — nothing in the body below is riscv64-specific (every crate it
/// calls, `azos_syscall`/`azos_ipc`/`azos_net`, is a plain `[dependencies]`
/// entry in `kernel/Cargo.toml`, not ISA-gated). The `#[cfg(target_arch =
/// "riscv64")]` this used to carry existed only because aarch64 had no
/// caller, same as `install_board_hw`'s former gate.
pub(super) fn task_release_all_resources(tid: u32) {
    let t_ph = azos_sched::prof::t();
    // A ring-3 task that dies commanding a wheel
    // leaves it at a SAFE STOP (duty 0), first of all: before every release
    // below, the file writeback above all, which can wait on the disk while
    // the wheel would keep turning (`commander_exit_stop`). Runtime canary
    // `commander-exit-late`: the stop runs after the releases instead (ktest
    // `motor_commander_exit_stops_its_wheels`).
    let stop_late = canary!("commander-exit-late");
    if !stop_late {
        commander_exit_stop(tid);
    }
    // A `mem = "locked"` task reports its page faults when it
    // exits, the dying task being the current one here. The gate reads the
    // NUMBER: a locked task must end with `faults=0`.
    {
        let (faults, peak, locked) = azos_sched::current_mem_report();
        if locked {
            kprintln!("[MEM] locked task {} exits: faults={} peak={} pages", tid, faults, peak);
        }
    }
    // The dying task's shared file mappings go back to their files while the
    // object bookings that mark their pages dirty still stand (the references
    // are given back by `task_release_all` below).
    azos_syscall::file_map::exit_writeback(tid);
    // Its per-task vDSO page leaves the group's address space before the pool
    // slot (and the page) can go to another task.
    azos_syscall::vdso_notify::release_task_page(tid);
    // The queues the dying task attached to a `Uart` port or an `Adc` channel
    // end with it (`azos_syscall::devices`).
    azos_syscall::devices::release_all(tid);
    // The NIC queues it took from the stack go back to it.
    azos_syscall::nicq::release_all(tid);
    // The display server's claim on the screen ends with it: the text console
    // draws again and the surfaces it attached are let go (`azos_syscall::display`).
    azos_syscall::display::release_all(tid);
    #[cfg(all(feature = "ktest", feature = "use-robot"))]
    crate::smokes::commander_exit::note_released(tid);
    if stop_late {
        commander_exit_stop(tid);
    }
    // Is this a task the kernel's supervisor will restart? Then its named
    // endpoints and its service names are HELD for the successor instead of
    // released (everything else is released as for any task). Decided first; the supervisor is woken last, once
    // everything it will hand over is held.
    let sup = drv_supervisor::exit_verdict(tid);
    let held = sup.holds();
    let code = azos_sched::current_exit_code();
    // The named endpoints of a child the component manager starts again are
    // kept too (`console_mode::manager_restarts`): the manager, not the
    // kernel's supervisor, restarts every ring-3 row but its own. Runtime
    // canary `manager-hold-skip`: they are freed, and the `sup-smoke`
    // capability taken before a kill is refused after it.
    let manager_hold = !held && crate::console_mode::manager_restarts(tid, code) && !canary!("manager-hold-skip");
    let keep_endpoints = held || manager_hold;
    // The console's input owner (the user shell) releases it here,
    // and the console mode learns whether a successor is coming.
    if azos_drv_sys::uart::CONSOLE_RX.release(tid) {
        crate::console_mode::user_shell_exited(tid, held || crate::console_mode::restart_expected(tid, code));
    }
    // A job the input was lent to gives it back, and its signal
    // words go (nothing is delivered to a task that has exited).
    let _ = azos_drv_sys::uart::CONSOLE_RX.end_lend(tid);
    #[cfg(feature = "personality-linux")]
    azos_sched::scheduler::signal::detach(tid);
    // Children spawned with `SPAWN_F_DIE_WITH_PARENT` stop with
    // it, and a forced stop that ended this task is settled.
    let orphans = azos_sched::scheduler::stop_die_with_parent_children(tid);
    if orphans > 0 {
        kprintln!("[KILL] {} child(ren) of tid {} stopped with it (die-with-parent)", orphans, tid);
        // A successor of this task waits for their exit hooks.
        drv_supervisor::children_stopping(&sup, orphans);
    }
    let _ = azos_sched::scheduler::take_current_forced_exit();
    // The dying task's slot, resolved once for the per-slot releases below;
    // valid until the slot is freed, long after this hook.
    let slot = azos_sched::scheduler::idx_for_tid(tid);
    if let Some(idx) = slot {
        azos_sched::scheduler::seal_forced_stop(idx, tid);
        // The slot's endpoint resolve cache goes with its task (Kconfig
        // IPC_RESOLVE_CACHE; a later task in the slot would miss on its TID
        // anyway).
        azos_ipc::endpoint::resolve_cache::clear(idx);
    }
    // A task killed mid-flood must not take its suppressed-denial count with it.
    azos_syscall::handlers::cap_denial_task_exit(tid);
    // A restarted task's named endpoints are held for its successor.
    azos_sched::prof::add(22, t_ph);
    let t_ph = azos_sched::prof::t();
    if keep_endpoints {
        azos_ipc::task_release_all_supervised(&azos_irq::CHIP, tid);
    } else {
        azos_ipc::task_release_all(&azos_irq::CHIP, tid);
    }
    if manager_hold {
        // The receipt: written by the supervisor task, not on this path.
        drv_supervisor::manager_child_died(tid);
    }
    azos_sched::prof::add(18, t_ph);
    let t_ph = azos_sched::prof::t();
    azos_net::socket_release_all(tid);
    azos_sched::prof::add(20, t_ph);
    let t_ph = azos_sched::prof::t();
    // File descriptors were the one object table this hook did not reclaim,
    // because `FileDesc` had no owner field to reclaim by. A ring-3 task that
    // opened a file and was then killed — by the watchdog, by a fault, by
    // anything that is not a clean `exit` — left its slot in use forever,
    // against a table sized for the whole machine. Nothing could even
    // attribute the leak, since there was no owner recorded.
    //
    // Goes through the `FileOps` seam rather than touching a table directly:
    // this crate is the composition root, but `crates/core/syscall` is core and
    // must not learn that a descriptor table exists.
    if let Some(ops) = azos_syscall::file_ops::file_ops() {
        let freed = ops.release_all(tid);
        if freed > 0 {
            kprintln!("[FS] reclaimed {} fd(s) from task {}", freed, tid);
        }
    }
    // Dead client: a module host's (Linux or `.az`)
    // unused verification tokens go with it instead of holding a slot until
    // some later grant evicts them.
    #[cfg(any(feature = "lx-server", feature = "az-modules"))]
    {
        let tokens = azos_syscall::module_ops::module_tokens_release(tid);
        if tokens > 0 {
            kprintln!("[LX] dropped {} module token(s) of task {}", tokens, tid);
        }
    }
    azos_sched::prof::add(19, t_ph);
    let t_ph = azos_sched::prof::t();
    drv_supervisor::exit_done(tid, sup);
    // Stopped by its parent's death: one exit hook fewer before the parent's
    // successor may start (its endpoints are held by now).
    if let Some(parent) = azos_sched::scheduler::take_stopped_with_parent(tid) {
        drv_supervisor::child_gone(parent);
    }
    azos_sched::prof::add(21, t_ph);
}
