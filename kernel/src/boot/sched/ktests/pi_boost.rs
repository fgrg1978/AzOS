// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// The wake runs inside `apply_prio`'s window, IRQs masked, so nothing dispatches the task first.
// Canary `pi-boost-stale-bucket`: `not ok`.

use azos_arch::Interrupts;
use azos_sched::sc::Class;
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
    azos_sched::scheduler::ktest_graph_boost(tid, u32::MAX);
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

static FLOOR_Q: WaitQueue = WaitQueue::new();
static FLOOR_GO: AtomicBool = AtomicBool::new(false);
static FLOOR_TID: AtomicU32 = AtomicU32::new(0);

fn floor_target(_: usize) {
    FLOOR_TID.store(azos_sched::current_task_tid(), Ordering::Release);
    while !FLOOR_GO.load(Ordering::Acquire) {
        FLOOR_Q.wait_if(|| !FLOOR_GO.load(Ordering::Acquire));
    }
}

// The floor is the most urgent waiter the graph holds: it comes, moves and goes with it, and the base is what is left.
azos_ktest::ktest_late! {
    fn graph_floor_comes_and_goes() {
        azos_sched::task_create_affinity("floor-target", floor_target, 0, TARGET_PRIO, -1);
        crate::ktest::wait("the floor target never started", || FLOOR_TID.load(Ordering::Acquire) != 0)?;
        let tid = FLOOR_TID.load(Ordering::Acquire);
        let prio = || azos_sched::task_priority(tid);
        azos_sched::scheduler::ktest_graph_boost(tid, 5);
        let high = prio();
        azos_sched::scheduler::ktest_graph_boost(tid, BOOST);
        let lower = prio();
        azos_sched::scheduler::ktest_graph_boost(tid, u32::MAX);
        let none = prio();
        FLOOR_GO.store(true, Ordering::Release);
        FLOOR_Q.wake_all();
        match (high, lower, none) {
            (Some(5), Some(BOOST), Some(TARGET_PRIO)) => Ok(()),
            (_, Some(5), _) => Err("the target kept a floor the graph took away"),
            _ => Err("a floor or its removal did not land on the target's priority"),
        }
    }
}

static MM_GO: AtomicBool = AtomicBool::new(false);
static MM_HELD: AtomicBool = AtomicBool::new(false);
static MM_TRYING: AtomicBool = AtomicBool::new(false);
static MM_GOT: AtomicBool = AtomicBool::new(false);
static MM_SLEPT: AtomicBool = AtomicBool::new(false);
static MM_FINISH: AtomicBool = AtomicBool::new(false);
static MM_TIDS: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];

// False when the test gave up first (MM_FINISH), so a task left waiting on a failure path ends.
fn nap_until(flag: &AtomicBool) -> bool {
    while !flag.load(Ordering::Acquire) {
        if MM_FINISH.load(Ordering::Acquire) {
            return false;
        }
        let until = azos_time::now() + azos_time::TIMER_FREQ / 1000;
        azos_sched::task_block(azos_sched::WaitReason::Timer(until));
    }
    true
}

fn mm_holder(_: usize) {
    MM_TIDS[0].store(azos_sched::current_task_tid(), Ordering::Release);
    if !nap_until(&MM_GO) {
        return;
    }
    let g = azos_sched::group::mm_lock();
    MM_HELD.store(true, Ordering::Release);
    // Released only once the waiter has tried, so a holder that ran out its hold before the waiter woke proves nothing.
    let until = azos_time::now() + azos_time::TIMER_FREQ / 1000 * 2 * mm_bound_ms();
    while !MM_TRYING.load(Ordering::Acquire) && azos_time::now() < until {
        core::hint::spin_loop();
    }
    // One CPU: the holder runs again either because the waiter sleeps on the lock or because the band ran out.
    MM_SLEPT.store(azos_sched::group::ktest_mm_has_waiter(MM_TIDS[0].load(Ordering::Acquire)), Ordering::Release);
    drop(g);
    nap_until(&MM_FINISH);
}

fn mm_waiter(_: usize) {
    MM_TIDS[1].store(azos_sched::current_task_tid(), Ordering::Release);
    if !nap_until(&MM_HELD) {
        return;
    }
    MM_TRYING.store(true, Ordering::Release);
    drop(azos_sched::group::mm_lock());
    MM_GOT.store(true, Ordering::Release);
    nap_until(&MM_FINISH);
}

// The band is never throttled, so a waiter that only yields starves its fair holder for good: only the lock's own boost lets it run.
fn mm_bound_ms() -> u64 {
    500
}

// The holder is fair and the waiter RT on one CPU.
azos_ktest::ktest_late! {
    fn an_rt_waiter_for_the_group_mm_lock_lets_its_holder_run() {
        let cpu = (azos_percpu::nr_cpu_ids() - 1) as i8;
        azos_sched::task_create_affinity("mm-holder", mm_holder, 0, TARGET_PRIO, cpu);
        azos_sched::task_create_affinity("mm-waiter", mm_waiter, 0, DRIVER_PRIO, cpu);
        crate::ktest::wait("the mm tasks never started", || MM_TIDS.iter().all(|t| t.load(Ordering::Acquire) != 0))?;
        let (lead, member) = (MM_TIDS[0].load(Ordering::Acquire), MM_TIDS[1].load(Ordering::Acquire));
        if !azos_sched::group::ktest_group(lead, member) {
            MM_FINISH.store(true, Ordering::Release);
            return Err("the two tasks could not form a group");
        }
        let class = |tid| azos_sched::scheduler::idx_for_tid(tid).and_then(azos_sched::classes::class_of);
        if azos_limits::SCHED_CLASS_RT && (class(lead), class(member)) != (Some(Class::Fair), Some(Class::Rt)) {
            MM_FINISH.store(true, Ordering::Release);
            azos_sched::group::ktest_ungroup(lead, member);
            return Err("the holder is not fair or the waiter not RT");
        }
        MM_GO.store(true, Ordering::Release);
        let got = crate::ktest::until_for(mm_bound_ms(), || MM_GOT.load(Ordering::Acquire));
        MM_FINISH.store(true, Ordering::Release);
        azos_sched::group::ktest_ungroup(lead, member);
        match (got, MM_SLEPT.load(Ordering::Acquire)) {
            (true, true) => Ok(()),
            (true, false) => Err("the RT waiter got the mm lock without sleeping on it"),
            _ => Err("the RT waiter never got the mm lock from its fair holder"),
        }
    }
}
