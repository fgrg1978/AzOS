// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Failsafe priority chain, and the RC-frame check that feeds its RC branch.
//!
//! `lib.rs` names `azos_drv_*`, whose acquire paths contain RV64 assembly,
//! so that file cannot be built for the host. This module names no external
//! crate. `tests/host/flight-tests` therefore pulls it in with `#[path]`,
//! the same way it pulls in `path3d`.

/// What the flight task should do about a failed link or estimate.
#[derive(Clone, Copy, PartialEq)]
pub enum FailsafeAction {
    /// Nothing tripped.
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

/// Whether a just-decoded RC frame may be published as fresh input.
///
/// The publish site is inside `safety-core`'s flight task, which no host
/// test can enter, and [`check_failsafe`]'s RC branch is unreachable
/// unless this answer is right.
///
/// Link loss is an age. A frame with the failsafe flag set is the receiver
/// saying the transmitter is gone. Publishing it refreshes the age, so
/// `FailsafeAction::RTL` never fires, and Stabilize then flies the sticks
/// inside that frame. A failsafe frame is missing input. Age is how this
/// design says so.
#[inline]
pub const fn rc_frame_is_fresh_input(failsafe: bool) -> bool {
    !failsafe
}

/// How long a drone with a lost companion link holds position before it lands, in microseconds.
pub const HANDOFF_HOLD_US: u64 = 10_000_000;

/// Failsafe for a lost companion link, `held_us` after the handoff was requested.
///
/// Only a server-driven flight (Auto, PosHold) follows it. Under the
/// pilot's sticks, or while already landing, the link was not what flew
/// the drone. Hold position, then land. Motors are cut only on the ground
/// or by an e-stop, so this does not disarm.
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

/// `ticks` of a `freq` Hz clock, in microseconds.
///
/// Divide before multiplying. A stale request can sit for hours on a GHz
/// timebase, and `ticks * 1_000_000` overflows.
pub const fn ticks_to_us(ticks: u64, freq: u64) -> u64 {
    (ticks / freq).saturating_mul(1_000_000).saturating_add((ticks % freq) * 1_000_000 / freq)
}

/// Action for this tick: the age chain, or the lost-link handoff when that is more severe.
///
/// `handoff_held_ticks` is how long the handoff has stood, in ticks of `freq`.
/// A lost companion link also makes the server target stale, so the chain
/// on its own answers PosHold. The handoff has to be able to raise that
/// hold into a landing.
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
    // No attitude newer than 50 ms. The estimate is not flyable.
    if attitude_age_us > 50_000 {
        return FailsafeAction::Land;
    }

    // RC quiet for more than a second.
    if rc_age_us > 1_000_000 {
        return FailsafeAction::RTL;
    }

    // Server quiet for more than three seconds. RC is still live, so hold rather than RTL.
    if server_age_us > 3_000_000 {
        return FailsafeAction::PosHold;
    }

    FailsafeAction::None
}
