// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::ipc::robust_shm_word_of;
use super::sched::preempt_deferred;

#[cfg(feature = "ktest")]
mod ktests;

/// `Refused` when a critical section is open.
fn wq_block_for(slice_ns: u64) -> azos_sync::waitqueue::Slept {
    use azos_sync::waitqueue::Slept;
    let ticks = slice_ns.saturating_mul(azos_time::TIMER_FREQ) / 1_000_000_000;
    let deadline = azos_time::now().saturating_add(ticks);
    match azos_sched::task_block_outcome(azos_sched::WaitReason::Timer(deadline)) {
        azos_sched::BlockOutcome::Refused => Slept::Refused,
        azos_sched::BlockOutcome::Returned if azos_time::now() >= deadline => Slept::Expired,
        azos_sched::BlockOutcome::Returned => Slept::Woken,
    }
}

/// Stamped if the task has not blocked yet, so a wake between the last look and the block is not lost.
fn wq_wake_timed(tid: u32) {
    azos_sched::scheduler::wake_task_by_tid(tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
}


static KMUTEX_PROBES: azos_sync::kmutex::Probes = azos_sync::kmutex::Probes {
    on_cpu: kmutex_on_cpu,
    graph_id: kmutex_graph_id,
    attr: kmutex_attr,
};

/// The graph's boost if it holds one, else the base attribute.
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
    azos_sync::preempt::set_resched_callback(preempt_deferred);
    // A claim waiter lends its priority to the owner, so prio 13..19 cannot starve the owner.
    azos_sync::pi_owner::set_graph_id(kmutex_graph_id);
    // Base priority, not a donation. Outside ktest, `log-flush` prints the reports, never a lock path.
    if azos_sync::lockdep::RT_CROSS_CPU {
        azos_sync::lockdep::set_rt_probe(|| {
            azos_sched::scheduler::current_task_base_priority() < azos_sched::RT_PRIORITY_THRESHOLD
        });
    }
    if azos_sync::lockdep::DRAIN_IN_LOG {
        azos_actuation::logger::logger_set_pass_hook(azos_sched::lockdep_log::drain);
    }
}

#[inline(always)]
pub(super) fn install_waitgraph_hooks() {
    azos_sync::waitgraph::register_sched(&azos_sched::classes::PI);
    // N7 runtime canary: every walk stops after one owner, so a transitive chain is not boosted past its first link.
    if canary!("pi-depth-1") {
        azos_sync::waitgraph::canary_cap_depth(1);
    }
    // N8 runtime canary: `Mutex::unlocked_for_io` keeps the mutex across the device wait. Ktest `kmutex_unlocked_for_io` goes red.
    if canary!("kmutex-io-held") {
        azos_sync::kmutex::canary_io_held();
    }
    // N8b runtime canary: a contended release frees the word with a waiter queued. Ktest `kmutex_steal_rule_holds_for_top_waiter`.
    if canary!("kmutex-steal-any") {
        azos_sync::kmutex::canary_steal_any();
    }
    // Runtime canary: an unlocking task loses the CPU before the wake. Ktest `held_back_owner_runs_for_its_waiter`.
    if canary!("kmutex-late-wake") {
        azos_sync::kmutex::canary_late_wake();
    }
    // Runtime canary: a held-back newcomer parks on its word alone and the wake is lost. Ktest `kmutex_held_back_newcomer_is_in_the_graph`.
    if canary!("kmutex-park-aba") {
        azos_sync::kmutex::canary_park_aba();
    }
    // Runtime canary: an asynchronous lend is never ended by its bound. Ktest `async_lend_is_bounded_and_capped`.
    if canary!("async-lend-unbounded") {
        azos_sync::waitgraph::canary_async_unbounded(true);
    }
    // Runtime canary: the port's ceiling does not hold an asynchronous lend back.
    if canary!("async-lend-above-ceiling") {
        azos_sync::pi_attr::canary_async_above_ceiling();
    }
    // Runtime canary: a server with no declared band is lent a level inside the real-time band.
    if canary!("async-lend-into-rt-band") {
        azos_sync::pi_attr::canary_async_into_rt_band();
    }
    // N7b runtime canary: the exit path keeps the task's wait-graph state. Ktest `waitgraph_exit_clears_state`.
    if canary!("exit-keeps-graph") {
        azos_sched::classes::canary_exit_keeps_graph();
    }
    // N7c runtime canary: an owner exiting with waiters only detaches its objects. Ktest `kmutex_owner_died_wakes_waiter`.
    if canary!("owner-died-silent") {
        azos_sync::waitgraph::canary_owner_died_silent(true);
    }
    // N7d runtime canary: a dead Mutex holder stays in the held table. Ktest `kmutex_dead_holder_leaves_the_held_table`.
    if canary!("held-keeps-dead") {
        azos_sync::held::canary_held_keeps_dead();
    }

    if canary!("claim-held-keeps-dead") {
        azos_sync::claim::canary_held_keeps_dead();
    }
    // Gate feature `exec-bounce-pi-canary`: the owner of `EXEC_BOUNCE` keeps the exchange mutex across the image read.
    // Runtime canary `claim-mutex-held` does the same for the ktest's own claim, in the ktest.
    if cfg!(feature = "exec-bounce-pi-canary") {
        azos_sync::claim::canary_mutex_held(azos_syscall::handlers::exec_bounce_addr());
    }
}

#[inline(always)]
pub(super) fn install_futex_hooks() {
    // Keyed by (region, offset), as the Linux personality keys a shared futex.
    if azos_sched::futex_table::SHARED {
        azos_sched::futex::register_shm_word_of(robust_shm_word_of);
    }
    // Runtime canary: a PI waiter never boosts the word's owner.
    if azos_sync::pi_futex::ENABLED {
        azos_sync::pi_futex::register(&azos_sync::pi_futex::PI_FUTEX);
        azos_sync::pi_futex::register_table(&azos_sched::futex::PI_TABLE);
        if canary!("futex-pi-no-edge") {
            azos_sync::pi_futex::canary_no_edge();
        }
        // Runtime canary: the hook does nothing. An exiting owner otherwise hands the word to the top waiter.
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
        if canary!("futex-requeue-pi-tid-name") {
            azos_sched::futex::canary_requeue_pi_tid_name(true);
        }
    }
}

#[inline(always)]
pub(super) fn install_waitqueue_hooks() {
    azos_sched::install_mm_hooks();
    azos_sync::waitqueue::wq_set_callbacks(
        azos_sched::wq_block_current,
        azos_sched::wq_wake_by_tid,
        // Per-CPU. A global current tid is wrong once a second core exists.
        <azos_sched::Current as azos_percpu::CurrentTask>::tid,
    );
    azos_sync::waitqueue::wq_set_timed_callbacks(wq_block_for, wq_wake_timed);
    azos_sync::kmutex::set_probes(&KMUTEX_PROBES);
    // An exiting holder hands it to the top waiter (`EOWNERDEAD`).
    azos_sync::kmutex::register_owner_died();
}
