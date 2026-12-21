// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A tick deferred inside a `SpinLock` counts as a preemption when the guard drops.

use core::sync::atomic::{AtomicBool, Ordering};

use azos_records::kprintln;
use azos_time::{now, TIMER_FREQ};

const HART: i8 = 1;
const SETTLE_MS: u64 = 1_500;
const HOLD_MAX_MS: u64 = 1_000;

static STOP: AtomicBool = AtomicBool::new(false);
static DV: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(u32::MAX);
static DP: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(u32::MAX);
static LOCK: azos_sync::SpinLock<u32> = azos_sync::SpinLock::new(0);

fn ms(n: u64) -> u64 {
    n * (TIMER_FREQ / 1000)
}

pub(crate) fn spawn() {
    azos_sched::task_create_affinity("pacct-spin", spinner, 0,
        azos_sched::DEFAULT_PRIORITY, HART);
    azos_sched::task_create_affinity("pacct-hold", holder, 0,
        azos_sched::DEFAULT_PRIORITY, HART);
}

fn spinner(_: usize) {
    while !STOP.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
}

fn holder(_: usize) {
    let t = now() + ms(SETTLE_MS);
    while now() < t {
        azos_sched::task_block(azos_sched::WaitReason::Timer(t));
    }
    let (v0, p0) = azos_sched::scheduler::current_task_switches();
    {
        let mut g = LOCK.lock();
        // Held across ticks on purpose: lockdep does not bound it by LOCK_MAX_HOLD_US.
        azos_sync::lockdep::hold_unbounded();
        let end = now() + ms(HOLD_MAX_MS);
        while !azos_sync::preempt::need_resched() && now() < end {
            *g = g.wrapping_add(1);
            core::hint::spin_loop();
        }
    } // the deferred preemption is paid here
    let (v1, p1) = azos_sched::scheduler::current_task_switches();
    STOP.store(true, Ordering::Release);
    let (dv, dp) = (v1.wrapping_sub(v0), p1.wrapping_sub(p0));
    DP.store(dp as u32, Ordering::Release);
    DV.store(dv as u32, Ordering::Release);
    if dv == 0 && dp >= 1 {
        kprintln!("[PACCT] PASS voluntary +{} preempted +{}", dv, dp);
    } else {
        kprintln!("[PACCT] FAIL voluntary +{} preempted +{} (want +0 / >= +1)", dv, dp);
    }
}

// Canary (by hand, reverted): the deferred-resched callback back to `task_yield` gave 3 of 3 boots "voluntary +1 preempted +0".
#[cfg(feature = "ktest")]
azos_ktest::ktest_late! {
    fn sched_deferred_tick_counted_as_preemption() {
        if azos_percpu::nr_cpu_ids() < 2 {
            return azos_ktest::skip!("needs 2 CPUs (the scenario runs on CPU 1)");
        }
        spawn();
        crate::ktest::wait("the holder did not measure", || DV.load(Ordering::Acquire) != u32::MAX)?;
        let (dv, dp) = (DV.load(Ordering::Acquire), DP.load(Ordering::Acquire));
        if dv != 0 {
            Err("the holder was counted as switching voluntarily across the hold")
        } else if dp == 0 {
            Err("no preemption counted for the ticks deferred by the lock")
        } else {
            Ok(())
        }
    }
}
