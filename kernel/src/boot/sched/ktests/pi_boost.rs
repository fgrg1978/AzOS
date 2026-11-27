// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// The wake runs inside `apply_prio`'s window, IRQs masked, so nothing dispatches the task first.
// Canary `pi-boost-stale-bucket`: `not ok`.

use azos_arch::Interrupts;
use azos_sync::waitqueue::WaitQueue;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const TARGET_PRIO: u32 = 20;
const BOOST: u32 = 10;
const DRIVER_PRIO: u32 = 4;
static Q: WaitQueue = WaitQueue::new();
static GO: AtomicBool = AtomicBool::new(false);
static TID: AtomicU32 = AtomicU32::new(0);
static ANSWER: AtomicU32 = AtomicU32::new(0);
const PASSED: u32 = 1;
const STALE: u32 = 2;

fn target(_: usize) {
    TID.store(azos_sched::current_task_tid(), Ordering::Release);
    while !GO.load(Ordering::Acquire) {
        Q.wait_if(|| !GO.load(Ordering::Acquire));
    }
    while ANSWER.load(Ordering::Acquire) == 0 {
        azos_sched::task_yield();
    }
}

fn driver(_: usize) {
    let tid = loop {
        let t = TID.load(Ordering::Acquire);
        if t != 0 && azos_sched::scheduler::ktest_parked(t) {
            break t;
        }
        // Sleeping: a yield never hands the CPU to a worse priority.
        let until = azos_time::now() + azos_time::TIMER_FREQ / 500;
        azos_sched::task_block(azos_sched::WaitReason::Timer(until));
    };
    GO.store(true, Ordering::Release);
    let irq = azos_arch::ARCH.disable_all();
    let good = azos_sched::scheduler::ktest_boost_during_wake(tid, BOOST);
    azos_arch::ARCH.restore(irq);
    azos_sched::scheduler::restore_ready_task(tid);
    ANSWER.store(if good { PASSED } else { STALE }, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn pi_boost_lands_on_a_racing_wake() {
        let cpu = azos_percpu::nr_cpu_ids() - 1;
        azos_sched::task_create_affinity("pi-target", target, 0, TARGET_PRIO, cpu as i8);
        azos_sched::task_create_affinity("pi-driver", driver, 0, DRIVER_PRIO, cpu as i8);
        crate::ktest::wait("the boost driver never finished", || ANSWER.load(Ordering::Acquire) != 0)?;
        if ANSWER.load(Ordering::Acquire) != PASSED {
            return Err("the boost left the woken task in its old priority's list");
        }
        Ok(())
    }
}
