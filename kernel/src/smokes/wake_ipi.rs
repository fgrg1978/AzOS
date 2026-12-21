// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Tickless, so an idle hart sits in `wfi` until its doorbell rings.
//! The bound is virtual time only: host load moves a wall-clock delay by more than a tenth of a tick, so this runs only under `-icount` (`canary=wake-ipi-virtual-time`).
//! Canary `canary=wake-no-ipi` withholds the doorbell. The task runs on its own two-second deadline, and the test fails the wait or shows a tick-order delay. It does not pass.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use azos_time::{freq, now};

const WAKES: usize = 9;
const PRIO: u32 = 20;

/// The CPU the waiter is pinned to: not the one the test runs on.
static THERE: AtomicUsize = AtomicUsize::new(0);
static WAITER_TID: AtomicU32 = AtomicU32::new(0);
static WAITER_RAN_AT: AtomicU64 = AtomicU64::new(0);
static WAITER_BLOCKED: AtomicBool = AtomicBool::new(false);
static WAITER_STOP: AtomicBool = AtomicBool::new(false);
static WAITER_DONE: AtomicBool = AtomicBool::new(false);
static WAKER_DONE: AtomicBool = AtomicBool::new(false);
static DELAYS_NS: [AtomicU64; WAKES] = [const { AtomicU64::new(0) }; WAKES];

fn waiter(_: usize) {
    WAITER_TID.store(azos_sched::current_task_tid(), Ordering::Release);
    while !WAITER_STOP.load(Ordering::Acquire) {
        WAITER_BLOCKED.store(true, Ordering::Release);
        let far = now() + 2 * freq();
        azos_sched::task_block(azos_sched::WaitReason::Timer(far));
        WAITER_RAN_AT.store(now(), Ordering::Release);
        WAITER_BLOCKED.store(false, Ordering::Release);
    }
    WAITER_DONE.store(true, Ordering::Release);
}

fn waker(_: usize) {
    for d in DELAYS_NS.iter() {
        let parked = crate::ktest::until_for(2_000, || {
            WAITER_BLOCKED.load(Ordering::Acquire)
                && azos_sched::scheduler::ktest_parked(WAITER_TID.load(Ordering::Acquire))
        });
        if !parked {
            return;
        }
        azos_syscall::sleep::sleep_ms(3);
        WAITER_RAN_AT.store(0, Ordering::Release);
        azos_sched::scheduler::wake_ipi_probe(Some(THERE.load(Ordering::Acquire)));
        let t0 = now();
        azos_sched::wait::wake_port_timed_waiter(WAITER_TID.load(Ordering::Acquire));
        let ran = crate::ktest::until_for(2_000, || WAITER_RAN_AT.load(Ordering::Acquire) != 0);
        azos_sched::scheduler::wake_ipi_probe(None);
        if !ran {
            return;
        }
        let dt = WAITER_RAN_AT.load(Ordering::Acquire).saturating_sub(t0);
        d.store(dt.saturating_mul(1_000_000_000) / freq().max(1), Ordering::Release);
    }
    WAKER_DONE.store(true, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn a_cross_hart_wake_reaches_an_idle_hart_at_once() {
        if !canary!("wake-ipi-virtual-time") {
            return azos_ktest::skip!("wall-clock boot: the bound is judged under -icount (canary=wake-ipi-virtual-time)");
        }
        if azos_percpu::nr_cpu_ids() < 2 {
            return azos_ktest::skip!("needs two harts");
        }
        let here = azos_sched::smp::current_cpu_id();
        let there = (here + 1) % azos_percpu::nr_cpu_ids();
        THERE.store(there, Ordering::Release);
        azos_sched::task_create_affinity("wi-waiter", waiter, 0, PRIO, there as i8);
        crate::ktest::wait("the waiter never parked", || WAITER_BLOCKED.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("wi-waker", waker, 0, PRIO, here as i8);
        let ok = crate::ktest::until(|| WAKER_DONE.load(Ordering::Acquire));
        WAITER_STOP.store(true, Ordering::Release);
        azos_sched::wait::wake_port_timed_waiter(WAITER_TID.load(Ordering::Acquire));
        if !ok {
            return Err("a wake never ran its task");
        }
        let mut v = [0u64; WAKES];
        for (o, d) in v.iter_mut().zip(DELAYS_NS.iter()) {
            *o = d.load(Ordering::Acquire);
        }
        v.sort_unstable();
        let median = v[WAKES / 2];
        let bound = 1_000_000_000 / azos_limits::SCHED_HZ as u64 / 10;
        azos_records::kprintln!("# cross-hart wake: median {} ns, worst {} ns, bound {} ns (a tenth of a tick)", median, v[WAKES - 1], bound);
        if median > bound {
            return Err("a task woken on an idle hart ran only a tick-order time later: the hart was not rung");
        }
        Ok(())
    }
}
