// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// Two fair hogs on one hart trade the CPU at the end of their slice, not at the tick. Turns in which a host stopped the hart are left out.
// Canary `slice-timer-off`: no dispatch arms the slice end, so they trade at the tick.

use super::steady::Turns;
use azos_arch::Interrupts;
use azos_ktest::skip;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Turns to time, added up.
const WINDOW_MS: u64 = 400;
/// How long to look for them on a hart that is stopped again and again.
const LIMIT_MS: u64 = 10 * WINDOW_MS;

static STOP: AtomicBool = AtomicBool::new(false);
static STARTED: AtomicU32 = AtomicU32::new(0);
static TURNS: Turns = Turns::new();

fn ticks(us: u64) -> u64 {
    azos_time::TIMER_FREQ.saturating_mul(us) / 1_000_000
}

fn hog(k: usize) {
    let gap = ticks(azos_limits::FAIR_SLICE_US / 3);
    STARTED.fetch_add(1, Ordering::AcqRel);
    while !STOP.load(Ordering::Acquire) {
        let irq = azos_arch::ARCH.disable_all();
        TURNS.look(k as u64 + 1, azos_time::now(), gap);
        azos_arch::ARCH.restore(irq);
        core::hint::spin_loop();
    }
}

azos_ktest::ktest_late! {
    fn fair_slice_ends_by_timer() {
        if !azos_limits::SCHED_FAIR_SLICE_TIMER {
            return skip!("the slice-end timer is off");
        }
        // Two hogs that reach the same virtual runtime may leave the running one its CPU for a second slice, never a third.
        let (tick, slices) = (azos_time::TIMER_FREQ / azos_time::sched_hz_get().max(1), ticks(2 * azos_limits::FAIR_SLICE_US));
        if tick <= slices {
            return skip!("the tick is not longer than two slices");
        }
        STOP.store(false, Ordering::Release);
        STARTED.store(0, Ordering::Release);
        TURNS.reset();
        let cpu = (azos_percpu::nr_cpu_ids() - 1) as i8;
        azos_sched::task_create_affinity("slice-a", hog, 0, azos_sched::DEFAULT_PRIORITY, cpu);
        azos_sched::task_create_affinity("slice-b", hog, 1, azos_sched::DEFAULT_PRIORITY, cpu);
        let up = crate::ktest::wait("the hogs never started", || STARTED.load(Ordering::Acquire) == 2);
        let enough = up.is_ok() && crate::ktest::until_for(LIMIT_MS, || TURNS.timed().ticks >= ticks(WINDOW_MS * 1000));
        STOP.store(true, Ordering::Release);
        up?;
        let t = TURNS.timed();
        let us = |n: u64| n / ticks(1).max(1);
        azos_records::kprintln!("# fair_slice_ends_by_timer: {} turns in {} us, longest {} us; tick {} us, two slices {} us; hart stopped {} times",
            t.count, us(t.ticks), us(t.longest), us(tick), us(slices), t.stops);
        if !enough {
            return Err("the hart was stopped too often to time the turns");
        }
        if !t.beats(tick, slices) {
            return Err("the hogs traded no faster than the tick");
        }
        Ok(())
    }
}
