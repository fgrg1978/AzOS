// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `time` CSR scaled to `TIMER_FREQ`. Its rate is the firmware's (`/cpus/timebase-frequency`, ACPI RHCT).

use azos_arch_api::clock_scale::COUNTER;
use core::sync::atomic::{AtomicU64, Ordering};

pub const TICK_HZ: u64 = azos_limits::TIMER_FREQ as u64;

static COUNTER_HZ: AtomicU64 = AtomicU64::new(azos_limits::RV_TIMEBASE_HZ as u64);

/// Once, on the boot hart, before another hart runs. False for a rate outside [`azos_arch_api::clock_scale::COUNTER_HZ_RANGE`].
#[must_use]
pub fn clock_init(counter_hz: u64) -> bool {
    if !azos_arch_api::clock_scale::COUNTER_HZ_RANGE.contains(&counter_hz) || !COUNTER.calibrate(counter_hz, TICK_HZ) {
        return false;
    }
    COUNTER_HZ.store(counter_hz, Ordering::Relaxed);
    true
}

/// Runtime canary `clock-scale-skip`: the counter is taken for the clock.
pub fn clock_unscaled() {
    COUNTER.unscale();
}

pub fn clock_calibrated() -> bool {
    COUNTER.runs_at(counter_hz(), TICK_HZ)
}

/// Rate of the `time` CSR.
pub fn counter_hz() -> u64 {
    COUNTER_HZ.load(Ordering::Relaxed)
}

/// 32.32 multiplier from the counter to the clock, the factor ring 3 applies.
pub fn counter_to_ticks_mult() -> u64 {
    COUNTER.to_ticks().mult
}

/// The raw `time` CSR, the unit of `stimecmp`.
#[inline(always)]
pub fn counter() -> u64 {
    let t: u64;
    // SAFETY: one CSR read; firmware gives S-mode `time` (`mcounteren.TM`) or emulates it.
    unsafe { core::arch::asm!("rdtime {}", out(reg) t, options(nomem, nostack)) };
    t
}

#[inline(always)]
pub fn now_ticks() -> u64 {
    COUNTER.ticks(counter())
}

/// The `time` value at which the clock reaches `deadline`, never earlier.
#[inline(always)]
pub fn ticks_to_counter(deadline: u64) -> u64 {
    COUNTER.counter_at(deadline, counter)
}
