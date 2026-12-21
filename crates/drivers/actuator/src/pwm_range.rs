// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Period and duty are checked and stored under the same channel lock. A check must not see a stale partner.
//! Duty past the period is rejected. Clamping either value can come out as full duty.

/// `Pwm` maps this to `BAD_ARGUMENT`. A missing channel or unrealizable clock rate uses the backend's `-1`.
pub const OUT_OF_RANGE: i32 = -2;

pub const fn period_fits(period_ns: u32, duty_ns: u32) -> bool {
    period_ns != 0 && duty_ns <= period_ns
}

pub const fn duty_fits(duty_ns: u32, period_ns: u32) -> bool {
    duty_ns <= period_ns
}
