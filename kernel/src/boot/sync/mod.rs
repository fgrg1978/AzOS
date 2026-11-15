// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::ipc::robust_shm_word_of;
use super::sched::preempt_deferred;

#[cfg(feature = "ktest")]
mod ktests;

/// `WaitQueue::wait_if_for`'s block: sleep on a timer for at most `slice_ns`,
/// a TID wake ([`wq_wake_timed`]) ending it early. Says whether the block
/// happened at all and whether the deadline had passed when it returned; a
/// block the scheduler refuses (a critical section is open) is `Refused`.
fn wq_block_for(slice_ns: u64) -> azos_sync::waitqueue::Slept {
    use azos_sync::waitqueue::Slept;
    let ticks = slice_ns.saturating_mul(azos_drv_sys::timebase::TIMER_FREQ) / 1_000_000_000;
    let deadline = azos_drv_sys::timebase::now().saturating_add(ticks);
    match azos_sched::task_block_outcome(azos_sched::WaitReason::Timer(deadline)) {
        azos_sched::BlockOutcome::Refused => Slept::Refused,
        azos_sched::BlockOutcome::Returned if azos_drv_sys::timebase::now() >= deadline => Slept::Expired,
        azos_sched::BlockOutcome::Returned => Slept::Woken,
    }
}

/// The wake of a task asleep in [`wq_block_for`] (on a timer, not on the wait
/// queue's reason): by TID, stamped when the task has not blocked yet, so a
/// wake between the sleeper's last look and its block is not lost.
fn wq_wake_timed(tid: u32) {
    azos_sched::scheduler::wake_task_by_tid(tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
}

/// `azos_sync::kmutex::Probes`. All lock-free: the TID's
/// published slot (`idx_for_tid`, O(1) on its hint) and the per-CPU current
/// task (O(NR_CPUS)).
static KMUTEX_PROBES: azos_sync::kmutex::Probes = azos_sync::kmutex::Probes {
    on_cpu: kmutex_on_cpu,
    graph_id: kmutex_graph_id,
    attr: kmutex_attr,
};

/// The steal rule's attribute: the graph's boost of the task if it holds
/// one, else its base attribute from the dispatch classes.
fn kmutex_attr(tid: u32) -> Option<azos_sync::waitgraph::PiAttr> {
    use azos_sync::waitgraph::SchedPi;
    let i = azos_sched::scheduler::idx_for_tid(tid)? as u32;
    Some(azos_sync::waitgraph::effective(i).unwrap_or_else(|| azos_sched::classes::PI.base_attr(i)))
}

fn kmutex_on_cpu(tid: u32) -> bool {
    azos_sched::scheduler::idx_for_tid(tid)
        .is_some_and(|i| azos_sched::scheduler::classes::on_cpu(i) != azos_sched::sc::NO_CPU)
}

fn kmutex_graph_id(tid: u32) -> Option<u32> {
    azos_sched::scheduler::idx_for_tid(tid).map(|i| i as u32)
}

#[inline(always)]
pub(super) fn install_lockdep_hooks() {
    // A deferred TICK preemption, paid at the guard drop: counted as one.
    azos_sync::preempt::set_resched_callback(preempt_deferred);
    // FX12: a claim waiter (log-flush in fat32_fsync, a SPI bus caller) lends
    // its priority to the claim's owner (fs-wb, the bus session), so prio
    // 13..19 load cannot starve the owner while the waiter waits.
    azos_sync::pi_owner::set_graph_id(kmutex_graph_id);
    // Kconfig LOCKDEP: which task is real-time, by its base
    // priority (its class, not a donation). With LOCKDEP=y outside ktest
    // the `log-flush` task prints lockdep's reports (never a lock path).
    if azos_sync::lockdep::RT_CROSS_CPU {
        azos_sync::lockdep::set_rt_probe(|| {
            azos_sched::scheduler::current_task_base_priority() < azos_sched::RT_PRIORITY_THRESHOLD
        });
    }
    if azos_sync::lockdep::DRAIN_IN_LOG {
        azos_actuation::logger::logger_set_pass_hook(crate::lockdep_log::drain);
    }
}

#[inline(always)]
pub(super) fn install_waitgraph_hooks() {
    // the wait graph's scheduler side, before the first task can block
    // on a graph object.
    azos_sync::waitgraph::register_sched(&azos_sched::classes::PI);
    // N7 runtime canary: every wait-graph walk stops after one owner, so a
    // transitive chain is not boosted past its first link.
    if canary!("pi-depth-1") {
        azos_sync::waitgraph::canary_cap_depth(1);
    }
    // N8 runtime canary: `Mutex::unlocked_for_io` keeps the mutex across
    // the device wait (rule F1 broken); ktest `kmutex_unlocked_for_io` red.
    if canary!("kmutex-io-held") {
        azos_sync::kmutex::canary_io_held();
    }
    // N8b runtime canary: a contended release frees the word with a waiter
    // queued (the steal rule broken); ktest `kmutex_steal_rule_holds_for_top_waiter`.
    if canary!("kmutex-steal-any") {
        azos_sync::kmutex::canary_steal_any();
    }
    // Runtime canary: a held-back newcomer parks on its word alone, the
    // bucket's wake generation ignored, after a window that lets the queued
    // waiter take and release; the wake is lost (ktest
    // `kmutex_held_back_newcomer_is_in_the_graph`).
    if canary!("kmutex-park-aba") {
        azos_sync::kmutex::canary_park_aba();
    }
    // N7b runtime canary: the exit path keeps the task's wait-graph state
    // (ktest `waitgraph_exit_clears_state`).
    if canary!("exit-keeps-graph") {
        azos_sched::classes::canary_exit_keeps_graph();
    }
    // N7c runtime canary: an owner exiting with waiters only detaches its
    // objects, no OwnerDiedHook runs (ktest `kmutex_owner_died_wakes_waiter`).
    if canary!("owner-died-silent") {
        azos_sync::waitgraph::canary_owner_died_silent(true);
    }
    // N7d runtime canary: a dead Mutex holder stays in the held table
    // (ktest `kmutex_dead_holder_leaves_the_held_table`).
    if canary!("held-keeps-dead") {
        azos_sync::held::canary_held_keeps_dead();
    }
    // A dead claim owner stays in the F1 table (ktest
    // `claim_dead_owner_leaves_the_held_table`).
    if canary!("claim-held-keeps-dead") {
        azos_sync::claim::canary_held_keeps_dead();
    }
    // Rule F1: the gate feature `exec-bounce-pi-canary` makes the owner of
    // `EXEC_BOUNCE` keep the claim's exchange mutex, so a Mutex is held
    // across its image read; the `lat-fat` smoke's `pi_io_site` line names
    // `EXEC_BOUNCE`. (Runtime canary `claim-mutex-held` does the same for the
    // ktest's own claim, in the ktest.)
    if cfg!(feature = "exec-bounce-pi-canary") {
        azos_sync::claim::canary_mutex_held(azos_syscall::handlers::exec_bounce_addr());
    }
}

#[inline(always)]
pub(super) fn install_futex_hooks() {
    // The robust exit walk keys a word of a shm region
    // by (region, offset), as the Linux personality keys a shared futex.
    if azos_sched::futex_table::SHARED {
        azos_sched::futex::register_shm_word_of(robust_shm_word_of);
    }
    // N10, Kconfig FUTEX_PI: the PI futex operations, and the futex table's
    // PiTable that runs them under the key's lock for the native calls, the
    // Linux personality and the robust exit.
    // Runtime canary: a PI waiter never boosts the word's owner.
    if azos_sync::pi_futex::ENABLED {
        azos_sync::pi_futex::register(&azos_sync::pi_futex::PI_FUTEX);
        azos_sync::pi_futex::register_table(&azos_sched::futex::PI_TABLE);
        if canary!("futex-pi-no-edge") {
            azos_sync::pi_futex::canary_no_edge();
        }
        // an owner that exits holding a PI word with waiters hands it
        // to the top waiter (Linux exit_pi_state_list; the graph calls the
        // hook after the robust walk). Runtime canary: the hook does nothing.
        azos_sync::waitgraph::register_owner_died(
            azos_sync::waitgraph::EdgeKind::FutexPi,
            &azos_sched::futex::PI_TABLE,
        );
        if canary!("futex-pi-exit-silent") {
            azos_sync::pi_futex::canary_exit_silent();
        }
        if canary!("futex-requeue-pi-plain") {
            azos_sched::futex::canary_requeue_pi_plain();
        }
        if canary!("futex-requeue-pi-no-proxy") {
            azos_sched::futex::canary_requeue_pi_no_proxy();
        }
    }
}

#[inline(always)]
pub(super) fn install_waitqueue_hooks() {
    // Page tables charged to the task that owns them, and user
    // page faults counted per task. Before the first user address space.
    azos_sched::install_mm_hooks();
    azos_sync::waitqueue::wq_set_callbacks(
        azos_sched::wq_block_current,
        azos_sched::wq_wake_by_tid,
        // Per-CPU, deliberately: see `WQ_TID_FN`'s own note on why the
        // global current-tid is wrong the moment a second core exists.
        <azos_sched::Current as azos_percpu::CurrentTask>::tid,
    );
    // The timed half: a sleep that waits for another task or a device blocks
    // on a timer for at most one slice (`WaitQueue::wait_if_for`).
    azos_sync::waitqueue::wq_set_timed_callbacks(wq_block_for, wq_wake_timed);
    // The kernel mutex's adaptive-spin probe and wait-graph ids.
    azos_sync::kmutex::set_probes(&KMUTEX_PROBES);
    // a Mutex owner that exits holding it hands
    // it to its top waiter (EOWNERDEAD).
    azos_sync::kmutex::register_owner_died();
}
