// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Clock and per-CPU timer.
//!
//! [`now_ticks`] is `CNTVCT_EL0` scaled to Kconfig `TIMER_FREQ`
//! (`ticks = counter * mult >> 32`), with no base: the counter is readable
//! at reset. The 128-bit product saturates after `2^64 / TIMER_FREQ` seconds.
//! Truncating `mult` loses at most `counter / 2^32` ticks. A deadline is a
//! distance from the counter now ([`ticks_to_counter`]): scaling the absolute
//! deadline would bake `mult`'s rounding into every arm. Pair a raw-counter
//! reader with [`counter_hz`].

#[cfg(target_arch = "aarch64")]
use crate::sysregs;
#[cfg(target_arch = "aarch64")]
use azos_arch_api::clock_scale::Scale;
#[cfg(target_arch = "aarch64")]
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const NS_PER_S: u64 = 1_000_000_000;

/// The clock's rate (Kconfig `TIMER_FREQ`).
pub const TICK_HZ: u64 = azos_limits::TIMER_FREQ as u64;

/// `CNTFRQ_EL0` is not `TIMER_FREQ`: one load and a branch on the clock's path
/// when they match, the boards whose Kconfig states their rate and TCG.
#[cfg(target_arch = "aarch64")]
static SCALED: AtomicBool = AtomicBool::new(false);
#[cfg(target_arch = "aarch64")]
static TO_TICKS: AtomicU64 = AtomicU64::new(Scale::IDENTITY.mult);
#[cfg(target_arch = "aarch64")]
static TO_COUNTER: AtomicU64 = AtomicU64::new(Scale::IDENTITY.mult);

/// Take the clock's scale from `CNTFRQ_EL0`. Once, on the boot CPU, before the
/// clock is read: the register is system-wide, so the secondaries share it.
/// A rate that cannot be scaled (a firmware that left it 0) stays 1:1.
#[cfg(target_arch = "aarch64")]
pub fn clock_init() {
    let hz = sysregs::read_cntfrq_el0();
    if let (Some(to_ticks), Some(to_counter)) = (Scale::new(hz, TICK_HZ), Scale::new_up(TICK_HZ, hz)) {
        TO_TICKS.store(to_ticks.mult, Ordering::Relaxed);
        TO_COUNTER.store(to_counter.mult, Ordering::Relaxed);
        SCALED.store(to_ticks != Scale::IDENTITY, Ordering::Relaxed);
    }
}

/// Runtime canary `clock-scale-skip`: the counter is taken for the clock, as if
/// `CNTFRQ_EL0` were `TIMER_FREQ`.
#[cfg(target_arch = "aarch64")]
pub fn clock_unscaled() {
    TO_TICKS.store(Scale::IDENTITY.mult, Ordering::Relaxed);
    TO_COUNTER.store(Scale::IDENTITY.mult, Ordering::Relaxed);
    SCALED.store(false, Ordering::Relaxed);
}

/// The 32.32 multiplier from the counter to the clock, as ring 3 applies it.
#[cfg(target_arch = "aarch64")]
pub fn counter_to_ticks_mult() -> u64 {
    TO_TICKS.load(Ordering::Relaxed)
}

/// The clock's rate: what a [`now_ticks`] difference is divided by.
#[cfg(target_arch = "aarch64")]
pub fn freq_hz() -> u64 {
    TICK_HZ
}

/// The rate of the raw counter, `CNTFRQ_EL0`.
#[cfg(target_arch = "aarch64")]
pub fn counter_hz() -> u64 {
    sysregs::read_cntfrq_el0()
}

/// The clock, in `TIMER_FREQ` ticks. Monotonic, as `CNTVCT_EL0` is.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub fn now_ticks() -> u64 {
    let counter = sysregs::read_cntvct_el0();
    if !SCALED.load(Ordering::Relaxed) {
        return counter;
    }
    Scale { mult: TO_TICKS.load(Ordering::Relaxed) }.apply(counter)
}

/// The raw counter value at which the clock reaches `deadline`, never earlier;
/// the counter now for a deadline already past, `u64::MAX` for one past the
/// counter's range.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn ticks_to_counter(deadline: u64) -> u64 {
    if !SCALED.load(Ordering::Relaxed) {
        return deadline;
    }
    let counter = sysregs::read_cntvct_el0();
    let now = Scale { mult: TO_TICKS.load(Ordering::Relaxed) }.apply(counter);
    let distance = Scale { mult: TO_COUNTER.load(Ordering::Relaxed) }.apply_ceil(deadline.saturating_sub(now));
    counter.saturating_add(distance)
}

/// Nanoseconds from [`now_ticks`] and [`freq_hz`].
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

/// Clear `CNTV_CTL_EL0.ENABLE`. `CVAL` is left alone.
#[cfg(target_arch = "aarch64")]
pub fn disarm() {
    unsafe {
        // Bit 0 = ENABLE, bit 1 = IMASK, bit 2 = ISTATUS (RO). 0 disables.
        core::arch::asm!(
            "msr CNTV_CTL_EL0, xzr",
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Disarm this PE's virtual timer. `CNTV_*` is banked per PE, and PSCI
/// `CPU_ON` does not guarantee `CNTV_CTL_EL0` starts at 0.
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
