// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

/// Allowed throttle, in tenths of a percent: 0 while halted, otherwise `asked` capped by the envelope.
pub const fn esc_allowed_tenths(asked: u16, halted: bool, envelope_pct: u32) -> u16 {
    #[cfg(not(feature = "esc-halt-canary"))]
    if halted {
        return 0;
    }
    let cap = if envelope_pct > 100 { 1000 } else { envelope_pct as u16 * 10 };
    if asked < cap { asked } else { cap }
}

/// Throttle step, in tenths of a percent, before another record is worth it. A record every tick fills the ring, and later throttles get refused.
pub const ESC_RECORD_STEP_TENTHS: u16 = 50;

/// Whether `now` needs a record against `last`. Crossing zero always does. `last` is the applied throttle, and 0 when the channel reads zero.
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

/// The five steps of an arm, so the console and a smoke run the same order.
pub struct ArmSteps {
    pub arm_escs: fn(),
    pub disarm_escs: fn(),
    pub arm_flight: fn() -> bool,
    pub disarm_flight: fn(),
    pub latched: fn() -> bool,
}

/// Arms the ESCs, then the controller: the 1 kHz flight tick writes throttles the moment the controller is armed, and an unarmed ESC refuses them.
/// `false` leaves nothing armed. A held latch is refused before any output is touched, and one seen after the arm disarms both.
/// The latch is stored before its stop runs, so this read and that stop cover the gap. No lock is held across the steps.
pub fn arm_escs_then_flight(s: &ArmSteps) -> bool {
    #[cfg(not(feature = "esc-arm-unconditional-canary"))]
    if (s.latched)() {
        return false;
    }
    #[cfg(not(feature = "esc-arm-order-canary"))]
    let accepted = {
        (s.arm_escs)();
        (s.arm_flight)()
    };
    #[cfg(feature = "esc-arm-order-canary")]
    let accepted = {
        let accepted = (s.arm_flight)();
        (s.arm_escs)();
        accepted
    };
    #[cfg(feature = "esc-arm-unconditional-canary")]
    let accepted = {
        let _ = accepted;
        true
    };
    #[cfg(not(any(feature = "esc-arm-recheck-canary", feature = "esc-arm-unconditional-canary")))]
    let accepted = {
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        accepted && !(s.latched)()
    };
    if !accepted {
        (s.disarm_flight)();
        (s.disarm_escs)();
    }
    accepted
}
