// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[derive(Clone, Copy, PartialEq)]
pub enum FlightMode {
    Disarmed,
    /// Sticks go to the mixer. Rate loop only.
    Manual,
    /// Sticks are target angles. Angle loop over the rate loop.
    Stabilize,
    /// Not wired. The flight task never calls `FlightPid::update_alt`, so this mode flies like Stabilize.
    AltHold,
    /// Not wired. The flight task never calls `position::PositionController`, so the last roll, pitch, and throttle on `CH_FLIGHT_TARGET` is what flies.
    PosHold,
    Auto,
    RTL,
    Land,
}

impl FlightMode {
    pub fn name(&self) -> &'static str {
        match self {
            FlightMode::Disarmed  => "Disarmed",
            FlightMode::Manual    => "Manual",
            FlightMode::Stabilize => "Stabilize",
            FlightMode::AltHold   => "AltHold",
            FlightMode::PosHold   => "PosHold",
            FlightMode::Auto      => "Auto",
            FlightMode::RTL       => "RTL",
            FlightMode::Land      => "Land",
        }
    }

    pub fn from_str(s: &[u8]) -> Option<FlightMode> {
        match s {
            b"disarmed"  | b"off"  => Some(FlightMode::Disarmed),
            b"manual"              => Some(FlightMode::Manual),
            b"stabilize" | b"stab" => Some(FlightMode::Stabilize),
            b"althold"   | b"alt"  => Some(FlightMode::AltHold),
            b"poshold"   | b"pos"  => Some(FlightMode::PosHold),
            b"auto"                => Some(FlightMode::Auto),
            b"rtl"                 => Some(FlightMode::RTL),
            b"land"                => Some(FlightMode::Land),
            _ => None,
        }
    }
}

/// The mode the controls return to when the pilot ends a landing. Only a stick mode comes back: a server-driven one would fly the server's target, and RTL has no end.
pub const fn handback_mode(prior: FlightMode) -> FlightMode {
    if cfg!(feature = "handback-prior-canary") {
        return prior;
    }
    match prior {
        FlightMode::Manual | FlightMode::Stabilize | FlightMode::AltHold => prior,
        _ => FlightMode::Stabilize,
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum FailsafeAction {
    None,
    /// Server link is gone. Hold position.
    PosHold,
    /// RC link is gone. Level, at a fixed throttle: there is no home position to fly to.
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

/// The stamp the flight loop gives the receiver's last sample, `None` when it publishes nothing this tick.
/// A transmitter's link is as old as its last frame: the sample is stamped with the time the driver took it and published once, so a receiver gone silent ages out. Without a frame ever taken (the simulated receiver) there is no link to lose and the sample is current.
pub const fn rc_publish_stamp(failsafe: bool, frames_seen: bool, last_update: u64, published: u64, now: u64) -> Option<u64> {
    if !rc_frame_is_fresh_input(failsafe) {
        return None;
    }
    if cfg!(feature = "rc-restamp-canary") || !frames_seen {
        return Some(now);
    }
    if last_update == published { None } else { Some(last_update) }
}

/// One flight-loop tick of the receiver's publish: the stamp to publish with, and `published` moved to it. A stamp that is not recorded here would be published again every tick.
pub fn rc_publish_step(published: &core::sync::atomic::AtomicU64, failsafe: bool, frames_seen: bool, last_update: u64, now: u64) -> Option<u64> {
    use core::sync::atomic::Ordering;
    let stamp = rc_publish_stamp(failsafe, frames_seen, last_update, published.load(Ordering::Relaxed), now)?;
    published.store(stamp, Ordering::Relaxed);
    Some(stamp)
}

/// An attitude older than this is not steered by.
pub const ATTITUDE_STALE_US: u64 = 50_000;

/// The receiver link is lost when its last frame is older than this.
pub const RC_LOST_US: u64 = 1_000_000;

/// Throttle the controller commands in return to launch and in landing, in the units of `RcInput::channel_unsigned`.
pub const RTL_THROTTLE: u16 = 400;
pub const LAND_THROTTLE: u16 = 300;
/// The least throttle a program flies with in the air. Under it the corrections, which add no lift, have too little room to hold the attitude.
pub const STEER_THROTTLE: u16 = 200;

/// The link a disarmed vehicle needs to arm: a frame within this age, not merely one that has not yet aged into a loss.
pub const ARM_LINK_US: u64 = 200_000;

/// `age_us` is `None` for a receiver that is not ready or in failsafe.
pub const fn rc_link_usable(age_us: Option<u64>, limit_us: u64) -> bool {
    match age_us {
        Some(age) => age <= limit_us,
        None => false,
    }
}

/// The pilot takes the controls from a hold only with roll, pitch and yaw sticks at centre (microseconds from it) and the throttle stick within a band of the throttle the controller holds, so the hand-over does not move the vehicle.
pub const fn sticks_match(roll: i32, pitch: i32, yaw: i32, throttle: i32, held: i32) -> bool {
    const CENTRE_US: i32 = 50;
    const BAND_US: i32 = 100;
    if cfg!(feature = "rc-handover-canary") {
        return true;
    }
    roll.abs() <= CENTRE_US && pitch.abs() <= CENTRE_US && yaw.abs() <= CENTRE_US && (throttle - held).abs() <= BAND_US
}

/// The throttle stick, in microseconds above its low end, an arm accepts: a raised stick arms into a climb.
pub const ARM_THROTTLE_MAX_US: u16 = 100;

/// Arming needs a live link and the throttle stick down. `link_age_us` is `None` for a receiver that is not ready or in failsafe.
pub const fn arm_allowed(link_age_us: Option<u64>, throttle_us: u16) -> bool {
    rc_link_usable(link_age_us, ARM_LINK_US) && throttle_us <= ARM_THROTTLE_MAX_US
}

/// How long a drone with a lost companion link holds position before it lands, in microseconds.
pub const HANDOFF_HOLD_US: u64 = 10_000_000;

/// The commanded throttle past which an armed vehicle may have left the ground: more than the stick an arm accepts.
pub const LEFT_GROUND_THROTTLE: u16 = ARM_THROTTLE_MAX_US;

pub const fn leaves_ground(throttle: u16) -> bool {
    throttle > LEFT_GROUND_THROTTLE
}

/// The throttle a companion's target flies with. In the air not below `floor`: a throttle of 0 there is a cut, and only a person cuts. The pilot's stick has no floor.
pub const fn companion_throttle(asked: u16, airborne: bool, floor: u16) -> u16 {
    if airborne && asked < floor { floor } else { asked }
}

/// Whether an arm is refused by the safety layer's `gate`. No gate refuses: nobody has said that this robot may fly.
pub fn gate_refuses(gate: Option<fn() -> bool>) -> bool {
    gate.map_or(true, |refused| refused())
}

/// How long the pilot holds the disarm sticks. The throttle is down meanwhile, so the vehicle counts as down.
/// Only the pilot, who sees it, may say so: nothing else that asks for a disarm is given this rule.
pub const STICK_DISARM_US: u64 = 5_000_000;

/// The disarm sticks: throttle down, as for an arm, and yaw at its left end. `yaw_us` is from centre.
pub const fn sticks_ask_disarm(throttle_us: u16, yaw_us: i32) -> bool {
    throttle_us <= ARM_THROTTLE_MAX_US && yaw_us <= -400
}

/// Since when the pilot has held the disarm sticks, in counter ticks.
#[derive(Default)]
pub struct StickDisarm(Option<u64>);

impl StickDisarm {
    /// One flight-loop tick. `true` once `asked` has held for [`STICK_DISARM_US`] without a break.
    pub fn step(&mut self, asked: bool, now: u64, freq: u64) -> bool {
        if !asked {
            self.0 = None;
            return false;
        }
        let since = *self.0.get_or_insert(now);
        ticks_to_us(now.saturating_sub(since), freq) >= STICK_DISARM_US
    }
}

/// Lean one stick asks for: `us` from centre, `full_cdeg` at the end of its travel.
pub const fn stick_lean(us: i32, full_cdeg: i32) -> i32 {
    const HALF_TRAVEL_US: i32 = 500;
    us * full_cdeg / HALF_TRAVEL_US
}

/// Whether an armed controller's flight is over because a stop took the ESCs from it: the latch holds, or it was released again and the ESCs are still off.
/// The controller disarms and latches nothing of its own. Left armed, its next throttle after the release would be refused and read as a flight failure.
pub const fn stopped_under(latched: bool, escs_armed: bool) -> bool {
    latched || !escs_armed
}

/// Write every motor's throttle. Returns the first motor that refused its own: the others still get theirs, or they would hold the last one.
pub fn throttle_all(count: u8, mut write: impl FnMut(u8) -> bool) -> Option<u8> {
    let mut refused = None;
    for motor in 0..count {
        if !write(motor) {
            refused = refused.or(Some(motor));
        }
    }
    refused
}

/// Whether a refused throttle is a flight failure. One a stop explains is not: the latch holds now, or the arming number moved since the tick's permit.
pub const fn refusal_is_failure(refused: bool, latched: bool, permit_holds: bool) -> bool {
    refused && !latched && permit_holds
}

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
    if attitude_age_us > ATTITUDE_STALE_US {
        return FailsafeAction::Land;
    }

    if rc_age_us > RC_LOST_US {
        return FailsafeAction::RTL;
    }

    // RC is still live here, so hold rather than RTL.
    if server_age_us > 3_000_000 {
        return FailsafeAction::PosHold;
    }

    FailsafeAction::None
}
