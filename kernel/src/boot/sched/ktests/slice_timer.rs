// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// Two fair hogs on one hart trade the CPU at the end of their slice, not at the tick. Turns in which a host stopped the hart are left out.
// At each tick rate the hogs run with a slice two of which fit in the tick: the default one, or the one of the latency hint.
// Canary `slice-timer-off`: no dispatch arms the slice end, so they trade at the tick.

use super::steady::{two_in_a_tick, Timed, Turns};
use azos_abi::syscall_nr::{QOS_DEFAULT, QOS_LATENCY};
use azos_arch::Interrupts;
use azos_ktest::skip;
use azos_time::{sched_hz_get, sched_hz_set, TIMER_FREQ};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

/// Turns to time, added up.
const WINDOW_MS: u64 = 400;
/// How long to look for them on a hart that is stopped again and again.
const LIMIT_MS: u64 = 10 * WINDOW_MS;
/// Tick rates to time beside the one this kernel runs at: the default one and the one of the boards with a faster tick.
const RATES: [u64; 2] = [100, 250];
const SLICES: [(u64, u32); 2] = [(azos_limits::FAIR_SLICE_US, QOS_DEFAULT), (azos_limits::FAIR_SLICE_LATENCY_US, QOS_LATENCY)];

static STOP: AtomicBool = AtomicBool::new(false);
static STARTED: AtomicU32 = AtomicU32::new(0);
static ENDED: AtomicU32 = AtomicU32::new(0);
static HINT: AtomicU32 = AtomicU32::new(QOS_DEFAULT);
/// Reads this far apart are a stop of the hart.
static GAP: AtomicU64 = AtomicU64::new(0);
static TURNS: Turns = Turns::new();

fn ticks(us: u64) -> u64 {
    TIMER_FREQ.saturating_mul(us) / 1_000_000
}

fn hog(k: usize) {
    let idx = azos_sched::scheduler::idx_for_tid(azos_sched::current_task_tid());
    if let Some(sc) = idx.and_then(azos_sched::scheduler::classes::sc_of) {
        sc.set_qos(HINT.load(Ordering::Acquire));
    }
    let gap = GAP.load(Ordering::Acquire);
    STARTED.fetch_add(1, Ordering::AcqRel);
    while !STOP.load(Ordering::Acquire) {
        let irq = azos_arch::ARCH.disable_all();
        TURNS.look(k as u64 + 1, azos_time::now(), gap);
        azos_arch::ARCH.restore(irq);
        core::hint::spin_loop();
    }
    ENDED.fetch_add(1, Ordering::AcqRel);
}

/// The tick rate for as long as this lives.
struct Rate(u64);

impl Rate {
    fn set(hz: u64) -> Self {
        let was = sched_hz_get();
        sched_hz_set(hz);
        Self(was)
    }
}

impl Drop for Rate {
    fn drop(&mut self) {
        sched_hz_set(self.0);
    }
}

/// The turns two hogs of slice `slice` (ticks) and hint `hint` take on one hart.
fn trade(slice: u64, hint: u32) -> Result<Timed, &'static str> {
    STOP.store(false, Ordering::Release);
    STARTED.store(0, Ordering::Release);
    ENDED.store(0, Ordering::Release);
    HINT.store(hint, Ordering::Release);
    GAP.store(slice / 2, Ordering::Release);
    TURNS.reset();
    let cpu = (azos_percpu::nr_cpu_ids() - 1) as i8;
    azos_sched::task_create_affinity("slice-a", hog, 0, azos_sched::DEFAULT_PRIORITY, cpu);
    azos_sched::task_create_affinity("slice-b", hog, 1, azos_sched::DEFAULT_PRIORITY, cpu);
    let up = crate::ktest::wait("the hogs never started", || STARTED.load(Ordering::Acquire) == 2);
    let enough = up.is_ok() && crate::ktest::until_for(LIMIT_MS, || TURNS.timed().ticks >= ticks(WINDOW_MS * 1000));
    STOP.store(true, Ordering::Release);
    up?;
    crate::ktest::wait("the hogs never ended", || ENDED.load(Ordering::Acquire) == 2)?;
    if enough { Ok(TURNS.timed()) } else { Err("the hart was stopped too often to time the turns") }
}

azos_ktest::ktest_late! {
    fn fair_slice_ends_by_timer() {
        if !azos_limits::SCHED_FAIR_SLICE_TIMER {
            return skip!("the slice-end timer is off");
        }
        let own = sched_hz_get();
        let mut timed = 0;
        for hz in core::iter::once(own).chain(RATES.into_iter().filter(|&hz| hz != own)) {
            let tick = TIMER_FREQ / hz.max(1);
            let Some(k) = two_in_a_tick(tick, SLICES.map(|(us, _)| ticks(us))) else { continue };
            let (slice, hint) = (ticks(SLICES[k].0), SLICES[k].1);
            let t = {
                let _rate = Rate::set(hz);
                trade(slice, hint)?
            };
            let us = |n: u64| n / ticks(1).max(1);
            azos_records::kprintln!("# fair_slice_ends_by_timer: {} Hz: {} turns in {} us, longest {} us; tick {} us, two slices {} us; hart stopped {} times",
                hz, t.count, us(t.ticks), us(t.longest), us(tick), us(2 * slice), t.stops);
            // Two hogs that reach the same virtual runtime may leave the running one its CPU for a second slice, never a third.
            if !t.beats(tick, 2 * slice) {
                return Err("the hogs traded no faster than the tick");
            }
            timed += 1;
        }
        if timed == 0 {
            return skip!("no tick is longer than two slices");
        }
        Ok(())
    }
}
