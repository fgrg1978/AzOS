// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// A fair task that wakes beside a fair task that has used its slice owes a reschedule at the wake, not at the next tick.
// Canary `fair-wake-preempt`: a fair wake never asks, so no round owes it.

use azos_ktest::skip;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

const ROUNDS: u32 = 8;

static SLEEPER_TID: AtomicUsize = AtomicUsize::new(0);
static ARMED: AtomicBool = AtomicBool::new(false);
static STOP: AtomicBool = AtomicBool::new(false);
static RAN: AtomicU32 = AtomicU32::new(0);
static OWED: AtomicU32 = AtomicU32::new(0);
static PREEMPTED: AtomicU32 = AtomicU32::new(0);
static ROUNDS_DONE: AtomicU32 = AtomicU32::new(0);

fn sleeper(_: usize) {
    SLEEPER_TID.store(azos_sync::waitqueue::caller_tid() as usize, Ordering::Release);
    while !STOP.load(Ordering::Acquire) {
        ARMED.store(true, Ordering::Release);
        azos_sched::wq_block_current();
        RAN.fetch_add(1, Ordering::AcqRel);
    }
}

/// Burns more than a slice, so the runner's protection is over.
fn burn() {
    let span = azos_time::TIMER_FREQ * 2 * azos_limits::FAIR_SLICE_US as u64 / 1_000_000;
    let t0 = azos_time::now();
    while azos_time::now().wrapping_sub(t0) < span {
        core::hint::spin_loop();
    }
}

/// The runner: same hart and level as the sleeper, always on the CPU while the sleeper is parked.
fn runner(cpu: usize) {
    use azos_arch::Interrupts;
    use azos_sync::preempt;
    azos_sched::task_create_affinity("fw-sleep", sleeper, 0, azos_sched::DEFAULT_PRIORITY, cpu as i8);
    for _ in 0..ROUNDS {
        if crate::ktest::wait("the sleeper never parked", || ARMED.load(Ordering::Acquire)).is_err() {
            return;
        }
        // Armed is set just before the block: let that commit, or the wake is only stamped.
        let _ = azos_syscall::sleep::wait_until_ms(20, 5, || false);
        burn();
        let (_, before) = azos_sched::scheduler::current_task_switches();
        let ran = RAN.load(Ordering::Acquire);
        // Before the wake: the sleeper may take the CPU at it, and arm again before this task runs.
        ARMED.store(false, Ordering::Release);
        let irqs = azos_arch::ARCH.disable_all();
        preempt::clear_need_resched();
        azos_sched::wq_wake_by_tid(SLEEPER_TID.load(Ordering::Acquire) as u32);
        let owed = preempt::need_resched();
        azos_arch::ARCH.restore(irqs);
        drop(azos_sync::critical_section());
        let _ = crate::ktest::until_for(100, || RAN.load(Ordering::Acquire) != ran);
        let (_, after) = azos_sched::scheduler::current_task_switches();
        OWED.fetch_add(u32::from(owed), Ordering::AcqRel);
        PREEMPTED.fetch_add(u32::from(after > before), Ordering::AcqRel);
        ROUNDS_DONE.fetch_add(1, Ordering::AcqRel);
    }
}

azos_ktest::ktest_late! {
    fn fair_wake_takes_the_cpu() {
        if !azos_limits::SCHED_FAIR_WAKE_PREEMPT {
            return skip!("the fair wake rule is off");
        }
        if !azos_sync::preempt::irqs_enabled() {
            return Err("the late runner runs with interrupts off: no preemption point can fire");
        }
        SLEEPER_TID.store(0, Ordering::Release);
        for c in [&OWED, &PREEMPTED, &ROUNDS_DONE, &RAN] {
            c.store(0, Ordering::Release);
        }
        ARMED.store(false, Ordering::Release);
        STOP.store(false, Ordering::Release);
        let cpu = {
            let _g = azos_sync::critical_section();
            azos_arch::Cpu::hart_id(&azos_arch::ARCH) as usize
        };
        let verdict = crate::ktest::probe("fw-run", runner, cpu, azos_sched::DEFAULT_PRIORITY, cpu as i8);
        STOP.store(true, Ordering::Release);
        azos_sched::wq_wake_by_tid(SLEEPER_TID.load(Ordering::Acquire) as u32);
        verdict?;
        let (rounds, owed, preempted) =
            (ROUNDS_DONE.load(Ordering::Acquire), OWED.load(Ordering::Acquire), PREEMPTED.load(Ordering::Acquire));
        azos_records::kprintln!("# fair_wake_takes_the_cpu: hart {}: {} rounds, owed at the wake {}, runner preempted {}", cpu, rounds, owed, preempted);
        if rounds != ROUNDS {
            return Err("the rounds did not all finish");
        }
        if owed == 0 {
            return Err("no fair wake beside a runner past its slice left a reschedule owed");
        }
        if azos_limits::SCHED_SWITCH_COUNTERS && preempted == 0 {
            return Err("the runner was never preempted by a woken fair task");
        }
        Ok(())
    }
}
