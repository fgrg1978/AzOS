// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// A fair task that sleeps and wakes while the CPU it ran on is idle goes back to it, also when more tasks live there, asleep.
// Only the wakes that found that CPU idle count: another task may be there, more often when a host stops the CPU and its timers come due together.
// Canary `wake-place-by-residents`: the wake goes where the fewest tasks live, so it leaves.

use azos_ktest::skip;
use azos_sched::scheduler::{self, watch};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const RESIDENTS: usize = 6;
/// Wakes to judge.
const WAKES: u32 = 16;
/// Rounds to look for them in.
const ROUNDS: u32 = 8 * WAKES;

static STOP: AtomicBool = AtomicBool::new(false);
static OVER: AtomicBool = AtomicBool::new(false);
static ASLEEP: [AtomicU32; RESIDENTS] = [const { AtomicU32::new(0) }; RESIDENTS];
static STAYED: AtomicU32 = AtomicU32::new(0);

fn resident(k: usize) {
    ASLEEP[k].store(azos_sched::current_task_tid(), Ordering::Release);
    while !STOP.load(Ordering::Acquire) {
        azos_sched::wq_block_current();
    }
}

fn traveller(home: usize) {
    let me = azos_sched::current_task_tid();
    watch::start(me, home);
    for _ in 0..ROUNDS {
        // Pinned for one sleep, so each round starts at home.
        scheduler::ktest_set_pin(me, home as i8);
        azos_syscall::sleep::sleep_ms(3);
        scheduler::ktest_set_pin(me, -1);
        let before = watch::counts().0;
        azos_syscall::sleep::sleep_ms(3);
        let idle = watch::counts().0;
        if idle != before {
            STAYED.fetch_add(u32::from(azos_sched::smp::current_cpu_id() == home), Ordering::AcqRel);
        }
        if idle >= WAKES {
            break;
        }
    }
    OVER.store(true, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn idle_previous_cpu_keeps_the_task() {
        if azos_limits::SCHED_WAKE_SCAN == 0 {
            return skip!("fair wakes ask every CPU");
        }
        let cpus = azos_sched::smp::NUM_ONLINE_CPUS.load(Ordering::Acquire);
        if cpus < 2 || azos_sched::topo::differs() {
            return skip!("needs two CPUs of the same capacity");
        }
        for f in [&STOP, &OVER] {
            f.store(false, Ordering::Release);
        }
        for c in ASLEEP.iter().chain([&STAYED]) {
            c.store(0, Ordering::Release);
        }
        let home = cpus - 1;
        for k in 0..RESIDENTS {
            azos_sched::task_create_affinity("wp-resident", resident, k, azos_sched::DEFAULT_PRIORITY, home as i8);
        }
        let r = crate::ktest::wait("the residents never started", || ASLEEP.iter().all(|t| t.load(Ordering::Acquire) != 0))
            .and_then(|()| {
                azos_sched::task_create_affinity("wp-travel", traveller, home, azos_sched::DEFAULT_PRIORITY, home as i8);
                crate::ktest::wait("the task never finished its rounds", || OVER.load(Ordering::Acquire))
            });
        let (idle, kept) = watch::counts();
        watch::start(0, home);
        STOP.store(true, Ordering::Release);
        for t in &ASLEEP {
            azos_sched::wq_wake_by_tid(t.load(Ordering::Acquire));
        }
        r?;
        let stayed = STAYED.load(Ordering::Acquire);
        azos_records::kprintln!("# idle_previous_cpu_keeps_the_task: {} wakes with cpu {} idle, {} placed there, {} ran there", idle, home, kept, stayed);
        if idle < WAKES {
            return Err("the CPU it ran on was seldom idle at its wakes");
        }
        if kept != idle {
            return Err("a task left the idle CPU it ran on");
        }
        // Balancing may still move one of them.
        if stayed * 4 < idle * 3 {
            return Err("a task placed on the idle CPU it ran on did not run there");
        }
        Ok(())
    }
}
