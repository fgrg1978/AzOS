// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! While the TSC is the clock, compare it with the HPET or the ACPI PM timer every `X86_TSC_WATCHDOG_MS` and demote it past the bound. A wrapping reference (24-bit PM timer, 32-bit HPET) is read each interval so its count extends.
//! Under a hypervisor that states the TSC's scale, each interval also asks it for the rate, and a new one becomes the clock's and the vDSO page's.
//! Runtime canary `x86-tsc-skew`: the TSC is made to run four times the bound fast, so the task must demote it.

use azos_arch::irq::encode::ClockPlan;
use azos_arch::timer::{self, Clocksource, Watch};
use azos_decision::{Rule, Verdict};
use azos_records::kprintln;

const NOT_INVARIANT: u64 = 1;
const RAN_FAST: u64 = 2;
const RAN_SLOW: u64 = 3;
const KEPT_ALONE: u64 = 4;
/// The guest moved to a machine whose TSC runs at another rate; the clock follows.
const RATE_FOLLOWED: u64 = 5;

fn record(verdict: Verdict, clock: Clocksource, reason: u64, drift_ppm: u64, limit_ppm: u64) {
    azos_decision::record(Rule::Clocksource, verdict, clock as u32, [reason, drift_ppm, limit_ppm]);
}

/// Lowest CPU outside the real-time set.
pub(crate) fn start() {
    let clock = timer::clock();
    let reference = timer::reference();
    let invariant = timer::clock_plan() == ClockPlan::Stated;
    match (clock, reference) {
        (Clocksource::Tsc, None) if !invariant && !timer::follows_pv() => {
            azos_records::kwarn!("[TIMER] clock: TSC, not invariant, and no HPET or PM timer to replace or watch it");
            record(Verdict::Admit, clock, KEPT_ALONE, 0, 0);
        }
        (Clocksource::Tsc, _) => {}
        (c, _) => {
            kprintln!("[TIMER] clock: {} (the TSC is not invariant; Kconfig X86_TSC_CLOCK)", c.name());
            record(Verdict::Refuse, c, NOT_INVARIANT, 0, 0);
        }
    }
    let watching = clock == Clocksource::Tsc && azos_limits::X86_TSC_WATCHDOG && reference.is_some();
    if !watching && !timer::reference_wraps() && !timer::follows_pv() {
        return;
    }
    let rt = azos_sync::qsbr::rt_cpus();
    let Some(cpu) = azos_sync::qsbr_core::callback_cpu(azos_percpu::nr_cpu_ids(), rt, azos_percpu::cpu_possible) else {
        azos_records::kwarn!("[TIMER] every CPU is real-time ({:#x}): no tsc-watchdog task, the {} is not {}", rt,
            if watching { "TSC" } else { "reference" }, if watching { "watched" } else { "extended past its wraps" });
        return;
    };
    let prio = azos_limits::X86_TSC_WATCHDOG_PRIORITY as u32;
    azos_sched::task_create_affinity("tsc-watchdog", task, usize::from(watching), prio, cpu as i8);
    if watching {
        kprintln!("[TIMER] watchdog: TSC against the {} every {} ms, bound {} ppm (prio {}, CPU {})",
            reference.map_or("-", Clocksource::name), azos_limits::X86_TSC_WATCHDOG_MS, timer::watch_bound_ppm(), prio, cpu);
    }
}

fn task(watching: usize) {
    let per_ms = (azos_time::TIMER_FREQ / 1000).max(1);
    let inject = if canary!("x86-tsc-skew") { 4 * timer::watch_bound_ppm() } else { 0 };
    let mut w = timer::Watchdog::new();
    // The clock when the TSC was demoted: the next wake says how far the new clock went in one interval.
    let mut demoted_at = None;
    loop {
        let end = azos_time::now() + azos_limits::X86_TSC_WATCHDOG_MS as u64 * per_ms;
        while azos_time::now() < end {
            azos_sched::task_block(azos_sched::WaitReason::Timer(end));
        }
        if timer::clock() != Clocksource::Tsc {
            if let Some(at) = demoted_at.take() {
                kprintln!("[TIMER] the {} clock runs: {} ms over one {} ms interval",
                    timer::clock().name(), (azos_time::now() - at) / per_ms, azos_limits::X86_TSC_WATCHDOG_MS);
            }
            // The reference is the clock: the reads above extended its count.
            if !timer::reference_wraps() {
                return;
            }
            continue;
        }
        if let Some(hz) = follow_pv() {
            kprintln!("[TIMER] the TSC runs at {} Hz since the machine moved; the clock goes on with it", hz);
            record(Verdict::Admit, Clocksource::Tsc, RATE_FOLLOWED, 0, 0);
            w = timer::Watchdog::new();
            continue;
        }
        if watching == 0 {
            continue;
        }
        if let Watch::Skewed(ppm) = timer::watch(&mut w, inject) {
            if demote(ppm) {
                demoted_at = Some(azos_time::now());
            }
        }
    }
}

/// The kernel's scale and ring 3's change with interrupts off, one right after the other.
fn follow_pv() -> Option<u64> {
    let _irq = azos_sync::scope::IrqOff::new();
    let hz = timer::follow_pv()?;
    let (counter_base, ticks_base, mult) = timer::counter_scale();
    azos_mm::vdso::vdso_set_counter_scale(counter_base, ticks_base, mult);
    Some(hz)
}

fn demote(ppm: i64) -> bool {
    let Some(clock) = timer::demote() else {
        return false;
    };
    azos_mm::vdso::vdso_drop_counter();
    let bound = timer::watch_bound_ppm();
    azos_records::kwarn!("[TIMER] TSC demoted: it ran {:+} ppm from the {} (bound {} ppm); the clock is the {} from now on",
        ppm, clock.name(), bound, clock.name());
    record(Verdict::Refuse, clock, if ppm > 0 { RAN_FAST } else { RAN_SLOW }, ppm.unsigned_abs(), bound);
    true
}
