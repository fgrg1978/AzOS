// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `out = in * mult >> 32`. `mult` fits 64 bits for any ratio below 2^32.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Scale {
    pub mult: u64,
}

impl Scale {
    pub const IDENTITY: Scale = Scale { mult: 1 << 32 };

    /// `from_hz` ticks to `to_hz`. `None` for a zero rate or a ratio of 2^32 or more.
    pub const fn new(from_hz: u64, to_hz: u64) -> Option<Scale> {
        if from_hz == 0 || to_hz == 0 {
            return None;
        }
        let m = ((to_hz as u128) << 32) / from_hz as u128;
        if m == 0 || m > u64::MAX as u128 {
            return None;
        }
        Some(Scale { mult: m as u64 })
    }

    /// As [`Self::new`], rounding `mult` up so a timeout never comes out early.
    pub const fn new_up(from_hz: u64, to_hz: u64) -> Option<Scale> {
        if from_hz == 0 || to_hz == 0 {
            return None;
        }
        let m = (((to_hz as u128) << 32) + from_hz as u128 - 1) / from_hz as u128;
        if m > u64::MAX as u128 {
            return None;
        }
        Some(Scale { mult: m as u64 })
    }

    /// Back from this scale, rounded up: `self.apply(inverse.apply_ceil(x)) >= x` for every `x`. The scale of the opposite ratio does not
    /// give that: `self` is truncated, so its clock runs behind by a share of all the time elapsed.
    pub const fn inverse_up(self) -> Option<Scale> {
        if self.mult < 2 {
            return None;
        }
        Some(Scale { mult: (((1u128 << 64) + self.mult as u128 - 1) / self.mult as u128) as u64 })
    }

    /// Rounded down, saturating at `u64::MAX`.
    #[inline(always)]
    pub const fn apply(self, x: u64) -> u64 {
        let p = (x as u128 * self.mult as u128) >> 32;
        if p > u64::MAX as u128 { u64::MAX } else { p as u64 }
    }

    /// Rounded up, so a deadline is never earlier than the one asked for.
    #[inline(always)]
    pub const fn apply_ceil(self, x: u64) -> u64 {
        let p = (x as u128 * self.mult as u128 + 0xFFFF_FFFF) >> 32;
        if p > u64::MAX as u128 { u64::MAX } else { p as u64 }
    }
}

/// Counter rates a machine is believed about, 1 kHz to 10 GHz. Outside it the firmware's word is wrong and no clock can be kept.
pub const COUNTER_HZ_RANGE: core::ops::RangeInclusive<u64> = 1_000..=10_000_000_000;

/// The kernel's clock on an ISA whose counter starts at reset and never stops
/// (riscv64 `time`, aarch64 `CNTVCT_EL0`): the counter in `TIMER_FREQ` ticks,
/// with no base. 1:1 until [`CounterClock::calibrate`].
pub static COUNTER: CounterClock = CounterClock::identity();

pub struct CounterClock {
    scaled: AtomicBool,
    to_ticks: AtomicU64,
    to_counter: AtomicU64,
}

impl CounterClock {
    pub const fn identity() -> CounterClock {
        CounterClock {
            scaled: AtomicBool::new(false),
            to_ticks: AtomicU64::new(Scale::IDENTITY.mult),
            to_counter: AtomicU64::new(Scale::IDENTITY.mult),
        }
    }

    /// Once, on the boot CPU, before another CPU runs. False, and still 1:1, for a rate no multiplier serves.
    pub fn calibrate(&self, counter_hz: u64, tick_hz: u64) -> bool {
        let (Some(to_ticks), Some(to_counter)) = (Scale::new(counter_hz, tick_hz), Scale::new_up(tick_hz, counter_hz)) else {
            return false;
        };
        self.to_ticks.store(to_ticks.mult, Ordering::Relaxed);
        self.to_counter.store(to_counter.mult, Ordering::Relaxed);
        self.scaled.store(to_ticks != Scale::IDENTITY, Ordering::Relaxed);
        true
    }

    /// Back to 1:1, whatever the counter's rate (the `clock-scale-skip` canary).
    pub fn unscale(&self) {
        self.to_ticks.store(Scale::IDENTITY.mult, Ordering::Relaxed);
        self.to_counter.store(Scale::IDENTITY.mult, Ordering::Relaxed);
        self.scaled.store(false, Ordering::Relaxed);
    }

    /// Does the clock run at `tick_hz` on a counter of `counter_hz`?
    pub fn runs_at(&self, counter_hz: u64, tick_hz: u64) -> bool {
        Scale::new(counter_hz, tick_hz).is_some_and(|s| s == self.to_ticks())
    }

    /// Counter to clock: the factor ring 3 applies.
    #[inline(always)]
    pub fn to_ticks(&self) -> Scale {
        Scale { mult: self.to_ticks.load(Ordering::Relaxed) }
    }

    #[inline(always)]
    pub fn to_counter(&self) -> Scale {
        Scale { mult: self.to_counter.load(Ordering::Relaxed) }
    }

    /// The clock when the counter reads `counter`.
    #[inline(always)]
    pub fn ticks(&self, counter: u64) -> u64 {
        if self.scaled.load(Ordering::Relaxed) { self.to_ticks().apply(counter) } else { counter }
    }

    /// The first tick at or after the instant the counter reads `counter`. `u64::MAX` stays never.
    #[inline]
    pub fn ticks_ceil(&self, counter: u64) -> u64 {
        if !self.scaled.load(Ordering::Relaxed) || counter == u64::MAX {
            return counter;
        }
        self.to_ticks().apply_ceil(counter)
    }

    /// The counter value at which the clock reaches `deadline`, never earlier. `counter` reads it now.
    /// A distance from now: scaling the absolute value would bake the multiplier's rounding into every arm.
    #[inline(always)]
    pub fn counter_at(&self, deadline: u64, counter: impl FnOnce() -> u64) -> u64 {
        if !self.scaled.load(Ordering::Relaxed) {
            return deadline;
        }
        let counter = counter();
        let distance = deadline.saturating_sub(self.to_ticks().apply(counter));
        counter.saturating_add(self.to_counter().apply_ceil(distance))
    }
}
