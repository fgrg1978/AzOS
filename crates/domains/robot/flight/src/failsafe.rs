// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[derive(Clone, Copy, PartialEq)]
pub enum FailsafeAction {
    None,
    /// Server link is gone. Hold position.
    PosHold,
    /// RC link is gone. Return to launch.
    RTL,
    /// Attitude estimate is stale. Level and descend.
    Land,
    /// Hardware watchdog, or another fault that is not recoverable in the air. Cut the motors.
    Disarm,
}

/// A failsafe frame means the transmitter is gone. Publishing it refreshes the link age, so RTL never fires and Stabilize flies those sticks.
#[inline]
pub const fn rc_frame_is_fresh_input(failsafe: bool) -> bool {
    !failsafe
}

/// How long a drone with a lost companion link holds position before it lands, in microseconds.
pub const HANDOFF_HOLD_US: u64 = 10_000_000;

pub const fn handoff_action(server_driven: bool, held_us: u64) -> FailsafeAction {
    if !server_driven {
        FailsafeAction::None
    } else if held_us < HANDOFF_HOLD_US {
        FailsafeAction::PosHold
    } else if cfg!(feature = "handoff-disarm-canary") {
        FailsafeAction::Disarm
    } else {
        FailsafeAction::Land
    }
}

const fn severity(a: FailsafeAction) -> u8 {
    match a {
        FailsafeAction::None => 0,
        FailsafeAction::PosHold => 1,
        FailsafeAction::RTL => 2,
        FailsafeAction::Land => 3,
        FailsafeAction::Disarm => 4,
    }
}

/// `ticks` of a `freq` Hz clock, in microseconds. Divide before multiplying: `ticks * 1_000_000` overflows on a GHz timebase.
pub const fn ticks_to_us(ticks: u64, freq: u64) -> u64 {
    (ticks / freq).saturating_mul(1_000_000).saturating_add((ticks % freq) * 1_000_000 / freq)
}

/// Age chain, or the lost-link handoff when that is more severe.
/// `handoff_held_ticks` is ticks of `freq`. Losing the link stales the server target, so the chain stops at PosHold and the handoff has to raise that into a landing.
pub fn flight_failsafe(
    attitude_age_us: u64, rc_age_us: u64, server_age_us: u64,
    server_driven: bool, handoff_held_ticks: Option<u64>, freq: u64,
) -> FailsafeAction {
    let chain = check_failsafe(attitude_age_us, rc_age_us, server_age_us);
    let Some(held) = handoff_held_ticks else { return chain };
    if cfg!(feature = "handoff-poshold-canary") && chain != FailsafeAction::None {
        return chain;
    }
    let handoff = handoff_action(server_driven, ticks_to_us(held, freq));
    if severity(handoff) > severity(chain) { handoff } else { chain }
}

pub fn check_failsafe(attitude_age_us: u64, rc_age_us: u64, server_age_us: u64) -> FailsafeAction {
    if attitude_age_us > 50_000 {
        return FailsafeAction::Land;
    }

    if rc_age_us > 1_000_000 {
        return FailsafeAction::RTL;
    }

    // RC is still live here, so hold rather than RTL.
    if server_age_us > 3_000_000 {
        return FailsafeAction::PosHold;
    }

    FailsafeAction::None
}
