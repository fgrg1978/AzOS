// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::sync::atomic::{AtomicUsize, Ordering};
use azos_arch::cpu::{read_sstatus, UserAccess, SSTATUS_SUM};
use azos_arch::{Interrupts, ARCH};

const NONE: usize = usize::MAX;
const YIELDS: usize = 100_000;

/// 1 the reader runs, 2 the holder's window is open, 3 the reader has looked.
static STEP: AtomicUsize = AtomicUsize::new(0);
static DONE: AtomicUsize = AtomicUsize::new(0);
static OPEN: AtomicUsize = AtomicUsize::new(NONE);
static SEEN: AtomicUsize = AtomicUsize::new(NONE);
static RESUMED: AtomicUsize = AtomicUsize::new(NONE);

/// Yields, so the other task is always Ready and gets the CPU straight from `context_switch`.
fn yield_until(step: usize) -> bool {
    for _ in 0..YIELDS {
        if STEP.load(Ordering::Acquire) >= step {
            return true;
        }
        azos_sched::task_yield();
    }
    false
}

fn holder(_: usize) {
    if yield_until(1) {
        // A preemption in here would be a switch too, and its interrupt return rightly gives the window back open.
        let irqs = ARCH.disable_all();
        let window = UserAccess::enable();
        OPEN.store(read_sstatus() & SSTATUS_SUM, Ordering::Relaxed);
        STEP.store(2, Ordering::Release);
        if yield_until(3) {
            RESUMED.store(read_sstatus() & SSTATUS_SUM, Ordering::Relaxed);
        }
        drop(window);
        ARCH.restore(irqs);
    }
    DONE.fetch_add(1, Ordering::Release);
}

fn reader(_: usize) {
    STEP.store(1, Ordering::Release);
    if yield_until(2) {
        SEEN.store(read_sstatus() & SSTATUS_SUM, Ordering::Relaxed);
        STEP.store(3, Ordering::Release);
    }
    DONE.fetch_add(1, Ordering::Release);
}

fn spawn(name: &str, entry: fn(usize), cpu: i8) -> Result<(), &'static str> {
    azos_sched::try_task_create_init(name, entry, 0, azos_sched::DEFAULT_PRIORITY, cpu,
        azos_sched::filter::TaskInit::default())
        .map(|_| ())
        .ok_or("no slot for a test task")
}

fn take_turns(cpu: i8) -> Result<(), &'static str> {
    spawn("ktest-sum-reader", reader, cpu)?;
    spawn("ktest-sum-holder", holder, cpu)?;
    crate::ktest::wait("the two tasks did not finish within KTEST_LATE_TIMEOUT_MS",
        || DONE.load(Ordering::Acquire) == 2)
}

// A task that yields inside a `UserAccess` window hands the next task `SUM`
// clear, and gets it back clear. Canary `rv-sum-switch-canary` (the switch
// without the clear): this test alone goes not ok.
azos_ktest::ktest_late! {
    fn rv_context_switch_clears_sum() {
        let cpu = (azos_percpu::nr_cpu_ids() - 1) as i8;
        STEP.store(0, Ordering::Relaxed);
        DONE.store(0, Ordering::Relaxed);
        for s in [&OPEN, &SEEN, &RESUMED] {
            s.store(NONE, Ordering::Relaxed);
        }
        // The holder's switch with its window open is the one under test, not a fault for lockdep.
        azos_sync::lockdep::plant_user_window(true);
        let turns = take_turns(cpu);
        azos_sync::lockdep::plant_user_window(false);
        turns?;
        match (OPEN.load(Ordering::Relaxed), SEEN.load(Ordering::Relaxed), RESUMED.load(Ordering::Relaxed)) {
            (NONE, ..) | (_, NONE, _) | (.., NONE) => Err("the two tasks did not take turns"),
            (0, ..) => Err("UserAccess::enable left SUM clear"),
            (_, 0, 0) => Ok(()),
            (_, 0, _) => Err("the holder came back from a switch with its window still open"),
            _ => Err("a task switched in while another task's user-access window was open ran with SUM set"),
        }
    }
}
