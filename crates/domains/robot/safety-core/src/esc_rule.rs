// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The throttle a flight mixer's ESC write may carry, pure: the motor layer's
//! halt rule and envelope applied to an ESC channel. `flight_ctrl.rs` reads
//! the state; the host suite (`tests/host/behavior-tests`) pulls this file in
//! by `#[path]`.

/// The throttle, in tenths of a percent, an ESC write may carry when `asked`
/// was asked: 0 while the halt rule holds, otherwise at most the envelope's
/// permitted percent.
pub const fn esc_allowed_tenths(asked: u16, halted: bool, envelope_pct: u32) -> u16 {
    #[cfg(not(feature = "esc-halt-canary"))]
    if halted {
        return 0;
    }
    let cap = if envelope_pct > 100 { 1000 } else { envelope_pct as u16 * 10 };
    if asked < cap { asked } else { cap }
}

/// How far (tenths of a percent) a throttle may move from the one last
/// recorded before the move is a new effect. A mixer output changes on every
/// tick; a record per tick would fill the ring and refuse the throttle.
pub const ESC_RECORD_STEP_TENTHS: u16 = 50;

/// Does a write of `now` need its own record, given the throttle `last`
/// recorded for the channel (the applied throttle when the channel is at
/// zero)? Leaving or reaching zero always does.
pub const fn esc_needs_record(last: u16, now: u16) -> bool {
    #[cfg(not(feature = "esc-record-canary"))]
    {
        (last == 0) != (now == 0) || last.abs_diff(now) >= ESC_RECORD_STEP_TENTHS
    }
    #[cfg(feature = "esc-record-canary")]
    {
        false
    }
}

/// The ESCs follow the flight controller: `arm_escs` runs only when the
/// controller accepted the arm, so a refusal (the e-stop latch) leaves the
/// outputs as they were.
pub fn arm_escs_if_accepted(accepted: bool, arm_escs: fn()) {
    #[cfg(not(feature = "esc-arm-unconditional-canary"))]
    if !accepted {
        return;
    }
    #[cfg(feature = "esc-arm-unconditional-canary")]
    let _ = accepted;
    arm_escs();
}
