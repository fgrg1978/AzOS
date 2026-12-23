// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// A wake of an idle CPU that polls its word is a store: no interrupt goes out and the task runs. Polling is asked for here, so the
// protocol is proven on every ISA, with or without an instruction that waits on a word.
// Canary `idle-word-ignored`: the waker rings instead, so none is skipped.

use azos_arch::Interrupts;
use azos_ktest::skip;
use azos_sched::scheduler;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

const ROUNDS: u32 = 16;
/// Longer than the pause before each wake.
const POLL_US: u32 = 50_000;

static STOP: AtomicBool = AtomicBool::new(false);
static OVER: AtomicBool = AtomicBool::new(false);
static SLEEPER: AtomicU32 = AtomicU32::new(0);
static RAN: AtomicU32 = AtomicU32::new(0);
static WOKEN: AtomicU32 = AtomicU32::new(0);
static SKIPPED: AtomicU64 = AtomicU64::new(0);

fn sleeper(_: usize) {
    SLEEPER.store(azos_sched::current_task_tid(), Ordering::Release);
    while !STOP.load(Ordering::Acquire) {
        azos_sched::wq_block_current();
        RAN.fetch_add(1, Ordering::AcqRel);
    }
}

fn waker(cpu: usize) {
    for _ in 0..ROUNDS {
        let tid = SLEEPER.load(Ordering::Acquire);
        if tid == 0 || !crate::ktest::until_for(1000, || scheduler::ktest_parked(tid)) {
            break;
        }
        // Its CPU goes idle and starts to poll.
        let _ = crate::ktest::until_for(2, || false);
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
    fn polling_idle_wakes_without_ipi() {
        let cpus = azos_sched::smp::NUM_ONLINE_CPUS.load(Ordering::Acquire);
        if cpus < 2 {
            return skip!("needs two CPUs");
        }
        for f in [&STOP, &OVER] {
            f.store(false, Ordering::Release);
        }
        for c in [&SLEEPER, &RAN, &WOKEN] {
            c.store(0, Ordering::Release);
        }
        SKIPPED.store(0, Ordering::Release);
        let (near, far) = (0usize, (cpus - 1) as i8);
        scheduler::ktest_idle_poll_us(POLL_US);
        azos_sched::task_create_affinity("iw-sleep", sleeper, 0, azos_sched::DEFAULT_PRIORITY, far);
        let r = crate::ktest::wait("the sleeper never started", || SLEEPER.load(Ordering::Acquire) != 0).and_then(|()| {
            azos_sched::task_create_affinity("iw-wake", waker, near, azos_sched::DEFAULT_PRIORITY, near as i8);
            crate::ktest::wait("the waker never finished", || OVER.load(Ordering::Acquire))
        });
        scheduler::ktest_idle_poll_us(0);
        STOP.store(true, Ordering::Release);
        azos_sched::wq_wake_by_tid(SLEEPER.load(Ordering::Acquire));
        r?;
        let (woken, skipped) = (WOKEN.load(Ordering::Acquire), SKIPPED.load(Ordering::Acquire));
        azos_records::kprintln!("# polling_idle_wakes_without_ipi: {} wakes ran, {} rang nothing", woken, skipped);
        if woken != ROUNDS {
            return Err("a woken task did not run");
        }
        if skipped == 0 {
            return Err("every wake of a polling idle CPU sent an interrupt");
        }
        Ok(())
    }
}
