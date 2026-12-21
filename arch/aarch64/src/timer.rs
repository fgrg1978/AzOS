// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `CNTVCT_EL0` scaled to `TIMER_FREQ` (`counter * mult >> 32`), no base.
//! A deadline is a distance from now: scaling the absolute value would bake `mult`'s rounding into every arm.

#[cfg(target_arch = "aarch64")]
use crate::sysregs;
#[cfg(target_arch = "aarch64")]
use azos_arch_api::clock_scale::Scale;
#[cfg(target_arch = "aarch64")]
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const NS_PER_S: u64 = 1_000_000_000;

pub const TICK_HZ: u64 = azos_limits::TIMER_FREQ as u64;

#[cfg(target_arch = "aarch64")]
static SCALED: AtomicBool = AtomicBool::new(false);
#[cfg(target_arch = "aarch64")]
static TO_TICKS: AtomicU64 = AtomicU64::new(Scale::IDENTITY.mult);
#[cfg(target_arch = "aarch64")]
static TO_COUNTER: AtomicU64 = AtomicU64::new(Scale::IDENTITY.mult);

/// Once, on the boot CPU, before any read. `CNTFRQ_EL0` is system-wide; 0 stays 1:1.
#[cfg(target_arch = "aarch64")]
pub fn clock_init() {
    let hz = sysregs::read_cntfrq_el0();
    if let (Some(to_ticks), Some(to_counter)) = (Scale::new(hz, TICK_HZ), Scale::new_up(TICK_HZ, hz)) {
        TO_TICKS.store(to_ticks.mult, Ordering::Relaxed);
        TO_COUNTER.store(to_counter.mult, Ordering::Relaxed);
        SCALED.store(to_ticks != Scale::IDENTITY, Ordering::Relaxed);
    }
}

/// Runtime canary `clock-scale-skip`: the counter is taken for the clock, as if `CNTFRQ_EL0` were `TIMER_FREQ`.
#[cfg(target_arch = "aarch64")]
pub fn clock_unscaled() {
    TO_TICKS.store(Scale::IDENTITY.mult, Ordering::Relaxed);
    TO_COUNTER.store(Scale::IDENTITY.mult, Ordering::Relaxed);
    SCALED.store(false, Ordering::Relaxed);
}

/// 32.32 multiplier from the counter to the clock, the factor ring 3 applies.
#[cfg(target_arch = "aarch64")]
pub fn counter_to_ticks_mult() -> u64 {
    TO_TICKS.load(Ordering::Relaxed)
}

/// Does `now_ticks` run at `TICK_HZ`: the multiplier in use is the one `CNTFRQ_EL0` asks for.
#[cfg(target_arch = "aarch64")]
pub fn clock_calibrated() -> bool {
    Scale::new(counter_hz(), TICK_HZ).is_some_and(|s| s.mult == TO_TICKS.load(Ordering::Relaxed))
}

#[cfg(target_arch = "aarch64")]
pub fn freq_hz() -> u64 {
    TICK_HZ
}

#[cfg(target_arch = "aarch64")]
pub fn counter_hz() -> u64 {
    sysregs::read_cntfrq_el0()
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub fn now_ticks() -> u64 {
    let counter = sysregs::read_cntvct_el0();
    if !SCALED.load(Ordering::Relaxed) {
        return counter;
    }
    Scale { mult: TO_TICKS.load(Ordering::Relaxed) }.apply(counter)
}

#[cfg(target_arch = "aarch64")]
pub(crate) fn ticks_to_counter_scale() -> Scale {
    Scale { mult: TO_COUNTER.load(Ordering::Relaxed) }
}

/// Counter value at which the clock reaches `deadline`, never earlier. `u64::MAX` if it is out of range.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn ticks_to_counter(deadline: u64) -> u64 {
    if !SCALED.load(Ordering::Relaxed) {
        return deadline;
    }
    let counter = sysregs::read_cntvct_el0();
    let now = Scale { mult: TO_TICKS.load(Ordering::Relaxed) }.apply(counter);
    let distance = ticks_to_counter_scale().apply_ceil(deadline.saturating_sub(now));
    counter.saturating_add(distance)
}

#[cfg(target_arch = "aarch64")]
pub fn now_ns() -> u64 {
    let hz = freq_hz();
    if hz == 0 {
        return 0;
    }
    // Split so `t * NS_PER_S` cannot overflow a `u64`.
    let t = now_ticks();
    let secs = t / hz;
    let rem  = t % hz;
    secs * NS_PER_S + (rem * NS_PER_S) / hz
}

#[cfg(target_arch = "aarch64")]
pub fn disarm() {
    unsafe {
        // Bit 0 = ENABLE, bit 1 = IMASK, bit 2 = ISTATUS (RO). 0 disables. `CVAL` is left alone.
        core::arch::asm!(
            "msr CNTV_CTL_EL0, xzr",
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// `CNTV_*` is banked per PE. PSCI `CPU_ON` does not guarantee `CNTV_CTL_EL0` starts at 0.
#[cfg(target_arch = "aarch64")]
pub fn init_percpu() {
    disarm();
}
#[cfg(not(target_arch = "aarch64"))]
pub fn init_percpu() {}

#[cfg(not(target_arch = "aarch64"))]
pub fn freq_hz() -> u64 { 0 }
#[cfg(not(target_arch = "aarch64"))]
pub fn counter_hz() -> u64 { 0 }
#[cfg(not(target_arch = "aarch64"))]
pub fn now_ticks() -> u64 { 0 }
#[cfg(not(target_arch = "aarch64"))]
pub fn now_ns() -> u64 { 0 }
#[cfg(not(target_arch = "aarch64"))]
pub fn disarm() {}
