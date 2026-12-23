// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// A fair wake on a CPU whose running fair task keeps it, with the slice end programmed there, sends no interrupt, and the woken task still runs.
// Canary `doorbell-every-wake`: every wake on another CPU rings, so none is skipped. Canary `slice-timer-off` skips none either: no slice end is
// programmed, so nothing covers a wake.

use azos_arch::Interrupts;
use azos_ktest::skip;
use azos_sched::scheduler;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

const ROUNDS: u32 = 32;

static STOP: AtomicBool = AtomicBool::new(false);
static HOGS: AtomicU32 = AtomicU32::new(0);
static SLEEPER: AtomicU32 = AtomicU32::new(0);
static RAN: AtomicU32 = AtomicU32::new(0);
static SKIPPED: AtomicU64 = AtomicU64::new(0);
static WOKEN: AtomicU32 = AtomicU32::new(0);
static OVER: AtomicBool = AtomicBool::new(false);

fn hog(_: usize) {
    HOGS.fetch_add(1, Ordering::AcqRel);
    while !STOP.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
}

fn sleeper(_: usize) {
    SLEEPER.store(azos_sched::current_task_tid(), Ordering::Release);
    while !STOP.load(Ordering::Acquire) {
        azos_sched::wq_block_current();
        RAN.fetch_add(1, Ordering::AcqRel);
    }
}

/// On `cpu`, away from the hogs.
fn waker(cpu: usize) {
    for _ in 0..ROUNDS {
        let tid = SLEEPER.load(Ordering::Acquire);
        if !crate::ktest::until_for(1000, || scheduler::ktest_parked(tid)) {
            break;
        }
        let ran = RAN.load(Ordering::Acquire);
        // Masked: only this wake moves this CPU's counters between the samples.
        let irq = azos_arch::ARCH.disable_all();
        let before = scheduler::ktest_wake_counts_on(cpu).ipis_skipped;
        azos_sched::wq_wake_by_tid(tid);
        let after = scheduler::ktest_wake_counts_on(cpu).ipis_skipped;
        azos_arch::ARCH.restore(irq);
        SKIPPED.fetch_add(after.wrapping_sub(before), Ordering::AcqRel);
        if !crate::ktest::until_for(1000, || RAN.load(Ordering::Acquire) != ran) {
            break;
        }
        WOKEN.fetch_add(1, Ordering::AcqRel);
    }
    OVER.store(true, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn covered_wake_sends_no_ipi() {
        if !(azos_limits::SCHED_FAIR_SLICE_TIMER && azos_limits::SCHED_FAIR_WAKE_PREEMPT) {
            return skip!("the slice-end timer or the fair wake rule is off");
        }
        let cpus = azos_sched::smp::NUM_ONLINE_CPUS.load(Ordering::Acquire);
        if cpus < 2 {
            return skip!("needs two CPUs");
        }
        for f in [&STOP, &OVER] {
            f.store(false, Ordering::Release);
        }
        for c in [&HOGS, &SLEEPER, &RAN, &WOKEN] {
            c.store(0, Ordering::Release);
        }
        SKIPPED.store(0, Ordering::Release);
        let (near, far) = (0usize, (cpus - 1) as i8);
        for (name, body) in [("db-hog-a", hog as fn(usize)), ("db-hog-b", hog), ("db-sleep", sleeper)] {
            azos_sched::task_create_affinity(name, body, 0, azos_sched::DEFAULT_PRIORITY, far);
        }
        let r = crate::ktest::wait("the hogs or the sleeper never started", || {
            HOGS.load(Ordering::Acquire) == 2 && SLEEPER.load(Ordering::Acquire) != 0
        })
        .and_then(|()| {
            azos_sched::task_create_affinity("db-wake", waker, near, azos_sched::DEFAULT_PRIORITY, near as i8);
            crate::ktest::wait("the waker never finished", || OVER.load(Ordering::Acquire))
        });
        STOP.store(true, Ordering::Release);
        azos_sched::wq_wake_by_tid(SLEEPER.load(Ordering::Acquire));
        r?;
        let (woken, skipped) = (WOKEN.load(Ordering::Acquire), SKIPPED.load(Ordering::Acquire));
        azos_records::kprintln!("# covered_wake_sends_no_ipi: {} wakes ran, {} rang nothing", woken, skipped);
        if woken != ROUNDS {
            return Err("a woken task did not run");
        }
        if skipped == 0 {
            return Err("every wake on the busy CPU sent an interrupt");
        }
        Ok(())
    }
}
