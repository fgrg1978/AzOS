// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// Three tasks of one Domain share one CPU: some of them always waits, so the Domain's "some" time is the span they were
// ready together once, not the sum of their waits, and it stays put once they are gone (every enqueue met a removal).

use azos_ktest::skip;
use azos_sched::domain;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

const BURNERS: u32 = 3;

static DOMAIN_KEY: AtomicU32 = AtomicU32::new(0);
static GONE: AtomicU32 = AtomicU32::new(0);
/// What the Domain had used before it had a task.
static BORN: AtomicU64 = AtomicU64::new(0);
static SPAN: AtomicU64 = AtomicU64::new(0);
static SOME: AtomicU64 = AtomicU64::new(0);
static RUN: AtomicU64 = AtomicU64::new(0);
static BUSY: AtomicU64 = AtomicU64::new(0);
static LATER: AtomicU64 = AtomicU64::new(0);
static OK: AtomicU32 = AtomicU32::new(0);

fn burner(_: usize) {
    let span = azos_time::TIMER_FREQ * 4 * azos_limits::FAIR_SLICE_US as u64 / 1_000_000;
    let t0 = azos_time::now();
    while azos_time::now().wrapping_sub(t0) < span {
        core::hint::spin_loop();
    }
    GONE.fetch_add(1, Ordering::AcqRel);
    azos_sched::task_exit();
}

fn runner(cpu: usize) {
    let Some(key) = azos_sched::scheduler::new_domain(domain::NONE) else { return };
    DOMAIN_KEY.store(key, Ordering::Release);
    if let Some((_, s)) = azos_sched::scheduler::cpu_pressure_at(domain::index(key), azos_time::now()) {
        BORN.store(s.busy, Ordering::Release);
    }
    let t0 = azos_time::now();
    for _ in 0..BURNERS {
        let init = azos_sched::filter::TaskInit { domain: Some(key), ..Default::default() };
        if azos_sched::try_task_create_init("psi-burn", burner, 0, azos_sched::DEFAULT_PRIORITY, cpu as i8, init).is_none() {
            domain::leave(key);
            return;
        }
    }
    if crate::ktest::wait("the burners never finished", || GONE.load(Ordering::Acquire) == BURNERS).is_err() {
        domain::leave(key);
        return;
    }
    let now = azos_time::now();
    SPAN.store(now - t0, Ordering::Release);
    if let Some((_, s)) = azos_sched::scheduler::cpu_pressure_at(domain::index(key), now) {
        SOME.store(s.some, Ordering::Release);
        RUN.store(s.run, Ordering::Release);
        BUSY.store(s.busy, Ordering::Release);
    }
    let _ = azos_syscall::sleep::wait_until_ms(20, 5, || false);
    if let Some((_, s)) = azos_sched::scheduler::cpu_pressure_at(domain::index(key), azos_time::now()) {
        LATER.store(s.some, Ordering::Release);
    }
    domain::leave(key);
    OK.store(1, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn cpu_pressure_counts_a_stall_once() {
        if !azos_limits::SCHED_PSI {
            return skip!("CPU pressure is off");
        }
        if !azos_sync::preempt::irqs_enabled() {
            return Err("the late runner runs with interrupts off: the burners could not preempt each other");
        }
        for c in [&DOMAIN_KEY, &GONE, &OK] {
            c.store(0, Ordering::Release);
        }
        for c in [&BORN, &SPAN, &SOME, &RUN, &BUSY, &LATER] {
            c.store(0, Ordering::Release);
        }
        let cpu = {
            let _g = azos_sync::critical_section();
            azos_arch::Cpu::hart_id(&azos_arch::ARCH) as usize
        };
        crate::ktest::probe("psi-run", runner, cpu, azos_sched::DEFAULT_PRIORITY, cpu as i8)?;
        if OK.load(Ordering::Acquire) == 0 {
            return Err("the Domain was not made, a burner was not created, or they never finished");
        }
        let (born, span, some, run, busy, later) = (
            BORN.load(Ordering::Acquire),
            SPAN.load(Ordering::Acquire),
            SOME.load(Ordering::Acquire),
            RUN.load(Ordering::Acquire),
            BUSY.load(Ordering::Acquire),
            LATER.load(Ordering::Acquire),
        );
        azos_records::kprintln!("# cpu_pressure_counts_a_stall_once: hart {}: born {} span {} some {} run {} busy {} later {}", cpu, born, span, some, run, busy, later);
        if born != 0 {
            return Err("a new Domain began with the CPU time of the one that had its slot before");
        }
        if some == 0 || run == 0 {
            return Err("three tasks on one CPU left no stall or no run time");
        }
        if some > busy || busy > span {
            return Err("the Domain waited longer than it was busy, or was busy longer than the test lasted");
        }
        if later != some {
            return Err("the stall kept growing after every task of the Domain was gone: an enqueue lost its removal");
        }
        Ok(())
    }
}
