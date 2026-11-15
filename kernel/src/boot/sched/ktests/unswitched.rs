// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// A block `do_schedule` could not switch away from returns to its caller with
// the task executing, and a caller that then finds its condition true runs on
// with no wake to stamp it: the word must say `Running`, or the next switch
// parks it for good (a kmutex's new holder, and every waiter behind it). A
// helper queued here with its save held "in progress" makes the pick wait out
// the save gate and give up, the one route that needs no timing. The same for a
// yield, which must keep the task out of the queue. Late. Canary
// `unswitched-block-stays`: `not ok`.

use azos_sync::waitqueue::WaitQueue;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// The prober is more urgent than the runner and the daemons, so its CPU
/// runs nothing else; the helper more urgent still, so the pick takes it.
const PROBER_PRIO: u32 = 3;
const HELPER_PRIO: u32 = 2;
static Q: WaitQueue = WaitQueue::new();
static GO: AtomicBool = AtomicBool::new(false);
static HELPER: AtomicU32 = AtomicU32::new(0);
static HELPER_RAN: AtomicBool = AtomicBool::new(false);
static DONE: AtomicBool = AtomicBool::new(false);
/// What the probe found wrong.
static REASON: azos_sync::SpinLock<Option<&'static str>> = azos_sync::SpinLock::new(None);

fn helper(_: usize) {
    HELPER.store(azos_sched::current_task_tid(), Ordering::Release);
    while !GO.load(Ordering::Acquire) {
        Q.wait_if(|| !GO.load(Ordering::Acquire));
    }
    HELPER_RAN.store(true, Ordering::Release);
}

fn prober(cpu: usize) {
    let slot = azos_sched::task_create_affinity("unswitched-h", helper, 0, HELPER_PRIO, cpu as i8);
    let tid = loop {
        let t = HELPER.load(Ordering::Acquire);
        if t != 0 && azos_sched::scheduler::ktest_parked(t) {
            break t;
        }
        // Sleeping: the helper needs the CPU to reach its wait.
        let until = azos_drv_sys::timebase::now() + azos_drv_sys::timebase::TIMER_FREQ / 500;
        azos_sched::task_block(azos_sched::WaitReason::Timer(until));
    };
    GO.store(true, Ordering::Release);
    let got = azos_sched::scheduler::ktest_unswitched_block(slot, tid);
    *REASON.lock() = got.err();
    while !HELPER_RAN.load(Ordering::Acquire) {
        azos_sched::task_yield();
    }
    DONE.store(true, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn unswitched_block_returns_running() {
        // Alone with the daemons a blocked prober is never picked again:
        // every pick takes the helper it holds unsaved, gives it up and
        // returns to the task on the CPU.
        if azos_percpu::nr_cpu_ids() < 2 {
            return Err("needs 2 CPUs (a CPU the daemons are not pinned to)");
        }
        let cpu = azos_percpu::nr_cpu_ids() - 1;
        azos_sched::task_create_affinity("unswitched-p", prober, cpu, PROBER_PRIO, cpu as i8);
        crate::ktest::wait("the probe never finished", || DONE.load(Ordering::Acquire))?;
        match *REASON.lock() {
            Some(reason) => Err(reason),
            None => Ok(()),
        }
    }
}

// A task that outlasts the save gate on the queue top must not starve the
// ones below it: the lower task runs while the top one's save is held, and
// the top one runs once it is done. Canary `save-gate-no-redraw`: `not ok`.
const STUCK_PRIO: u32 = 2;
const LOWER_PRIO: u32 = 4;
static Q2: WaitQueue = WaitQueue::new();
static GO2: AtomicBool = AtomicBool::new(false);
static STUCK: AtomicU32 = AtomicU32::new(0);
static STUCK_RAN: AtomicBool = AtomicBool::new(false);
static LOWER_RAN: AtomicBool = AtomicBool::new(false);
static DONE2: AtomicBool = AtomicBool::new(false);
static REASON2: azos_sync::SpinLock<Option<&'static str>> = azos_sync::SpinLock::new(None);

fn stuck_task(_: usize) {
    STUCK.store(azos_sched::current_task_tid(), Ordering::Release);
    while !GO2.load(Ordering::Acquire) {
        Q2.wait_if(|| !GO2.load(Ordering::Acquire));
    }
    STUCK_RAN.store(true, Ordering::Release);
}

fn lower_task(_: usize) {
    LOWER_RAN.store(true, Ordering::Release);
}

/// Sleep 2 ms at a time, at most `ROUNDS` times, until `done`.
fn sleep_until(done: impl Fn() -> bool) -> bool {
    const ROUNDS: u32 = 50;
    for _ in 0..ROUNDS {
        if done() {
            return true;
        }
        let until = azos_drv_sys::timebase::now() + azos_drv_sys::timebase::TIMER_FREQ / 500;
        azos_sched::task_block(azos_sched::WaitReason::Timer(until));
    }
    done()
}

fn prober2(cpu: usize) {
    let slot = azos_sched::task_create_affinity("save-gate-s", stuck_task, 0, STUCK_PRIO, cpu as i8);
    let found = sleep_until(|| {
        let t = STUCK.load(Ordering::Acquire);
        t != 0 && azos_sched::scheduler::ktest_parked(t)
    });
    let reason = if !found {
        Some("the stuck task never parked")
    } else {
        GO2.store(true, Ordering::Release);
        azos_sched::task_create_affinity("save-gate-l", lower_task, 0, LOWER_PRIO, cpu as i8);
        azos_sched::scheduler::ktest_wake_held(slot, STUCK.load(Ordering::Acquire));
        let lower = sleep_until(|| LOWER_RAN.load(Ordering::Acquire));
        azos_sched::scheduler::ktest_release_save(slot);
        let stuck = sleep_until(|| STUCK_RAN.load(Ordering::Acquire));
        if !lower {
            Some("a task whose save is held on the queue top starved the one below it")
        } else if !stuck {
            Some("the task did not run once its save was done")
        } else {
            None
        }
    };
    *REASON2.lock() = reason;
    DONE2.store(true, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn save_gate_stuck_top_lets_lower_run() {
        if azos_percpu::nr_cpu_ids() < 2 {
            return Err("needs 2 CPUs (a CPU the daemons are not pinned to)");
        }
        let cpu = azos_percpu::nr_cpu_ids() - 1;
        azos_sched::task_create_affinity("save-gate-p", prober2, cpu, PROBER_PRIO, cpu as i8);
        crate::ktest::wait("the probe never finished", || DONE2.load(Ordering::Acquire))?;
        match *REASON2.lock() {
            Some(reason) => Err(reason),
            None => Ok(()),
        }
    }
}
