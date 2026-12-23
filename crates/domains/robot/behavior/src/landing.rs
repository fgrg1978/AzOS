// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A drone in the air is asked to land where a ground robot is stopped or capped: its motors are its lift.
//! On the ground the same causes keep it from arming.

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};

use crate::estop::{self, Held, KEEP_LANDING};
use crate::safety::{self, SafetyResult, SafetyViolation};
use crate::types::SensorState;
use azos_flight_math::trig::cos1000;

/// Why a drone comes down: the action byte of a `SAFETY_LANDING` record.
/// A cause that is also an e-stop source keeps that number, and a fault of the machine (`azos_actuation::fault_stop`) writes its own. The others start at 32, above every `ESTOP_ACTION_*`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum LandCause {
    /// `detail`: metres beyond the fence.
    Geofence = safety::ESTOP_ACTION_GEOFENCE,
    /// A degrade order or a semantic level above full. `detail`: the level.
    Degrade = 32,
    /// The companion that flies the drone doubts its own command.
    LowConfidence = 33,
    /// `detail`: millivolts, here and in `CriticalBattery`.
    LowBattery = 34,
    CriticalBattery = 35,
    Spinning = 37,
    Tilt = 38,
    /// `detail`: hundredths of a degree Celsius.
    Overheated = 39,
    SensorLost = 40,
    /// Lying past [`OVERTURNED_CDEG`] without moving.
    Overturned = 43,
    /// A kernel panic was contained. `detail`: how many since boot.
    ContainedPanic = 44,
    /// A program or the console asked to disarm.
    DisarmAsked = 45,
}

/// What a cause does to a drone whose motors run.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Answer {
    Land,
    Disarm,
}

/// The one place that says which cause cuts the motors instead of landing.
pub const fn answer(cause: LandCause) -> Answer {
    match cause {
        LandCause::Overturned => Answer::Disarm,
        _ => Answer::Land,
    }
}

/// The one place that says which degrade level lands a drone. The first level only bars the arm of one its pilot flies by stick.
pub const fn degrade_lands(level: u8, server_driven: bool) -> bool {
    level > azos_degrade_policy::DEGRADE_LEVEL_CAUTIOUS
        || (server_driven && level != azos_degrade_policy::DEGRADE_LEVEL_FULL)
}

/// Period of the enforcement pass the counts below are in.
pub const PASS_MS: u32 = 100;

impl LandCause {
    const SENSED: [LandCause; 6] = [
        LandCause::LowBattery, LandCause::CriticalBattery, LandCause::Spinning,
        LandCause::Tilt, LandCause::Overheated, LandCause::SensorLost,
    ];

    /// What the console says when it refuses an arm.
    pub const fn why(self) -> &'static str {
        match self {
            LandCause::Geofence => "outside the geofence",
            LandCause::Degrade => "degraded mode or a semantic level holds until the operator clears it",
            LandCause::LowConfidence => "the companion marked its command low-confidence",
            LandCause::LowBattery | LandCause::CriticalBattery => "the battery is low",
            LandCause::Spinning | LandCause::Tilt | LandCause::Overturned => "the vehicle is not level and still",
            LandCause::Overheated => "too hot",
            LandCause::SensorLost => "no fresh inertial sample",
            LandCause::ContainedPanic => "a kernel panic was contained",
            LandCause::DisarmAsked => "a disarm was asked for in the air",
        }
    }

    /// Passes in a row a sensor cause must stand. A pack sags under a climb for seconds, and a stick reversal overshoots for less than one.
    pub const fn stand_passes(self) -> u32 {
        match self {
            LandCause::LowBattery | LandCause::CriticalBattery => 5_000 / PASS_MS,
            LandCause::Spinning | LandCause::Tilt => 1_000 / PASS_MS,
            LandCause::Overturned => 3_000 / PASS_MS,
            _ => 300 / PASS_MS,
        }
    }
}

/// How far a drone leans when it lies on its side or its back. In the air the accelerometer reads thrust, along the vertical axis, so no attitude flown reads as this.
pub const OVERTURNED_CDEG: u16 = 7_500;
/// Below this on every axis the vehicle is not moving, millidegrees per second.
const STILL_MDPS: u32 = 5_000;

/// Whether the vehicle lies overturned at rest: one g, far from the vertical axis, and no rotation.
pub fn overturned(state: &SensorState) -> bool {
    state.imu_valid
        && safety::tilted_past(state.accel_mg, OVERTURNED_CDEG)
        && (900..=1_100).contains(&safety::accel_magnitude(state.accel_mg))
        && state.gyro_mdps.iter().all(|r| r.unsigned_abs() < STILL_MDPS)
}

/// How many passes in a row each kind of sensor cause has stood, in the order [`sensed`] looks. Written by the enforcement task alone.
static RUNS: [AtomicU32; 5] = [const { AtomicU32::new(0) }; 5];
static OVERTURNED_RUN: AtomicU32 = AtomicU32::new(0);
/// Code of the first sensor cause that stands now, 0 for none.
static SENSED: AtomicU8 = AtomicU8::new(0);
/// Bit per cause already recorded in this flight.
static RECORDED: AtomicU64 = AtomicU64::new(0);

pub fn is_drone() -> bool {
    safety::safety_robot_type() == safety::ROBOT_TYPE_DRONE
}

/// Whether a landing is the answer for an armed vehicle, or a disarm: a drone whose throttle never left the ground's range since the arm would be spun up by the landing's throttle.
pub fn descends(airborne: bool) -> bool {
    airborne || !is_drone()
}

/// What a throttle an ESC refused with no stop behind it does. In the air the other motors still hold the drone up; a refusal that is there from the arm shows on the ground.
pub fn refused_throttle(airborne: bool) -> Answer {
    if is_drone() && airborne { Answer::Land } else { Answer::Disarm }
}

/// The halt and the cap, in percent, an ESC throttle is written under. In the air only the e-stop latch stops a drone's motors and nothing caps them: every other cause lands it ([`landing_pass`]).
pub fn esc_bounds(airborne: bool, halted: bool, pct: i32) -> (bool, u32) {
    if airborne && is_drone() {
        return (estop::estop_is_active(), 100);
    }
    (halted, safety::motor_envelope(pct, pct).0.max(0) as u32)
}

/// The flight as the enforcement task sees it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Flight {
    pub armed: bool,
    pub airborne: bool,
    /// The companion's target flies it, not the sticks.
    pub server_driven: bool,
    /// Roll and pitch the flight loop steers by, in centidegrees. `None` when stale, which that loop lands on its own.
    pub attitude: Option<[i32; 2]>,
}

/// In the air the accelerometer reads thrust and drag, and easing the throttle in fast flight looks like a lean. The attitude the loop holds does not: past the limit for long, it is no longer held.
/// On the ground the accelerometer reads gravity.
fn tilted(flight: Flight, state: &SensorState) -> bool {
    if !flight.airborne {
        return state.imu_valid && safety::tilted_past(state.accel_mg, safety::SAFETY_DRONE_MAX_TILT_CDEG);
    }
    let Some([roll, pitch]) = flight.attitude else { return false };
    // The cosine of the lean is the product of the two.
    (cos1000(roll) as i64) * (cos1000(pitch) as i64) < 1_000 * cos1000(safety::SAFETY_DRONE_MAX_TILT_CDEG as i32) as i64
}

/// The sensor causes that have stood for their time, each on its own count: one does not hide another, nor start its count again.
fn sensed(flight: Flight, state: &SensorState, verdict: SafetyResult) -> [Option<(LandCause, u32)>; 5] {
    let battery = match safety::drone_battery(state) {
        SafetyViolation::CriticalBattery => Some((LandCause::CriticalBattery, state.battery_mv as u32)),
        SafetyViolation::LowBattery => Some((LandCause::LowBattery, state.battery_mv as u32)),
        _ => None,
    };
    let mut found = [
        battery,
        (state.imu_valid && safety::spins(state)).then_some((LandCause::Spinning, 0)),
        tilted(flight, state).then_some((LandCause::Tilt, 0)),
        safety::overheats(state).then_some((LandCause::Overheated, state.temp_cdeg as u32)),
        (verdict.violation == SafetyViolation::SensorIncoherent).then_some((LandCause::SensorLost, 0)),
    ];
    for (cause, run) in found.iter_mut().zip(&RUNS) {
        let n = if cause.is_some() { run.load(Ordering::Relaxed).saturating_add(1) } else { 0 };
        run.store(n, Ordering::Relaxed);
        *cause = cause.filter(|(c, _)| n >= c.stand_passes());
    }
    SENSED.store(found.iter().flatten().next().map_or(0, |(c, _)| *c as u8), Ordering::Release);
    found
}

fn lies_overturned(state: &SensorState) -> bool {
    let run = if overturned(state) { OVERTURNED_RUN.load(Ordering::Relaxed).saturating_add(1) } else { 0 };
    OVERTURNED_RUN.store(run, Ordering::Relaxed);
    run >= LandCause::Overturned.stand_passes()
}

/// One enforcement pass over a drone: while a cause stands, hold the wheels and the pump and ask the flight loop to land. The motors stay on until the vehicle is disarmed or stopped.
/// `Some` names a cause the first time it stands in this flight, for the caller's record; one whose [`answer`] is `Disarm` is the caller's to carry out. A cause that ends does not end the landing.
pub fn landing_pass(flight: Flight, state: &SensorState, verdict: SafetyResult) -> Option<(LandCause, u32)> {
    if !is_drone() {
        return None;
    }
    let level = safety::standing_degrade_level();
    let sensed = sensed(flight, state, verdict);
    let overturned = lies_overturned(state).then_some((LandCause::Overturned, 0));
    if !flight.armed || estop::estop_is_active() {
        RECORDED.store(0, Ordering::Relaxed);
        if !estop::landing() {
            estop::lift_ground_hold(KEEP_LANDING);
        }
        return None;
    }
    if overturned.is_some() {
        return overturned;
    }
    let ordered = [
        degrade_lands(level, flight.server_driven).then_some((LandCause::Degrade, level as u32)),
        (safety::cmd_low_confidence() && flight.server_driven).then_some((LandCause::LowConfidence, 0)),
    ];
    let mut causes = ordered.into_iter().chain(sensed).flatten().peekable();
    causes.peek()?;
    estop::keep_ground(KEEP_LANDING);
    estop::request_land();
    causes.find(|(c, _)| {
        let bit = 1u64 << *c as u8;
        RECORDED.fetch_or(bit, Ordering::Relaxed) & bit == 0
    })
}

/// What a disarm that a program or the console asked for does.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Disarm {
    /// Nothing is in the air: the caller disarms at once.
    Now,
    /// The drone may be in the air: it lands, and a person's stop ends the landing. `first`: the caller records it.
    Lands { first: bool },
}

/// A program or the console asks to disarm. Neither sees the vehicle, so a drone that left the ground is taken to be in the air however low its throttle: only the pilot's own disarm (`failsafe::StickDisarm`) may say that it is down.
pub fn disarm(airborne: bool) -> Disarm {
    if !(airborne && is_drone()) || estop::estop_is_active() {
        return Disarm::Now;
    }
    estop::keep_ground(KEEP_LANDING);
    estop::request_land();
    let bit = 1u64 << LandCause::DisarmAsked as u8;
    Disarm::Lands { first: RECORDED.fetch_or(bit, Ordering::Relaxed) & bit == 0 }
}

/// The end of a flight that a program asked for. `on_ground` disarms the controller unless the vehicle is in the air, in one step with that look, and answers whether it did; `cut` disarms it whatever it does.
/// `Now`: the controller is disarmed, and the caller may zero the ESCs.
pub fn end_flight(on_ground: impl FnOnce() -> bool, cut: impl FnOnce()) -> Disarm {
    if on_ground() {
        return Disarm::Now;
    }
    let did = disarm(true);
    if did == Disarm::Now {
        cut();
    }
    did
}

/// Why an arm is refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ArmRefusal {
    /// The image is not a drone's, so a fault in the air would be answered as on the ground: with a cut.
    NotADrone,
    Latched,
    /// No stop pin is read on this board. After a landing only a person ends the flight, and a radio can be lost.
    NoStopPin,
    /// The task that reads the signed stop has not begun, or was not made.
    NoStopReader,
    /// It would land the drone at once.
    Cause(LandCause),
}

impl ArmRefusal {
    /// What the console says.
    pub const fn why(self) -> &'static str {
        match self {
            ArmRefusal::NotADrone => "this image is not configured as a drone (Kconfig ROBOT_DRONE)",
            ArmRefusal::Latched => "the e-stop latch holds",
            ArmRefusal::NoStopPin => "no stop pin is read: wire the button and name its line in CONFIG.INI (estop_gpio_pin)",
            ArmRefusal::NoStopReader => "the reader of the signed stop has not begun",
            ArmRefusal::Cause(cause) => cause.why(),
        }
    }
}

/// Why an arm is refused now, `None` when it is not.
/// Never a cause, nor a stop pin or a reader that went away, in the air, where a refused arm would disarm a flying vehicle.
pub fn arm_refusal(flying: bool) -> Option<ArmRefusal> {
    if !is_drone() {
        return Some(ArmRefusal::NotADrone);
    }
    if estop::estop_is_active() {
        return Some(ArmRefusal::Latched);
    }
    if flying {
        return None;
    }
    if !estop::stop_pin_is_read() {
        return Some(ArmRefusal::NoStopPin);
    }
    if estop::stop_reader_missing() {
        return Some(ArmRefusal::NoStopReader);
    }
    barred().map(ArmRefusal::Cause)
}

/// The companion's doubt is no bar: an armed drone starts under the sticks.
fn barred() -> Option<LandCause> {
    if Held::Geofence.asserted() {
        return Some(LandCause::Geofence);
    }
    if safety::standing_degrade_level() != azos_degrade_policy::DEGRADE_LEVEL_FULL {
        return Some(LandCause::Degrade);
    }
    let code = SENSED.load(Ordering::Acquire);
    LandCause::SENSED.into_iter().find(|c| *c as u8 == code)
}

#[cfg(test)]
pub fn test_reset_landing() {
    for n in RUNS.iter().chain([&OVERTURNED_RUN]) {
        n.store(0, Ordering::Relaxed);
    }
    SENSED.store(0, Ordering::Relaxed);
    RECORDED.store(0, Ordering::Relaxed);
}
