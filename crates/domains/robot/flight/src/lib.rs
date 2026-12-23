// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

//! Integer only. PID gains are stored × 1000.

pub mod ekf;
pub mod sitl;
pub mod path3d;
pub mod terrain;
pub mod slam;
mod arm_state;
// Lives in `azos_flight_math` (no kernel deps, so the host can build it). Re-exported so `azos_flight::{trig,wind}` and `crate::trig` keep resolving.
pub use azos_flight_math::{position, trig, wind};

use core::sync::atomic::{AtomicU8, Ordering};
use azos_channel::Channel;
use azos_robot_drivers::rc::{RC_PULSE_MAX_US, RC_PULSE_MIN_US};

pub const RC_PULSE_CENTER_US: u16 = (RC_PULSE_MIN_US + RC_PULSE_MAX_US) / 2;

const _: () = assert!(
    RC_PULSE_CENTER_US - RC_PULSE_MIN_US == 500,
    "RC half-span moved: the half travel in stick_lean and the ×60 yaw scaling in rc_to_target no longer match it"
);

// Pulse microseconds and per-motor throttle match only by coincidence. Nothing converts between them.
const _: () = assert!(
    RC_PULSE_MAX_US - RC_PULSE_MIN_US == THROTTLE_MAX,
    "RC pulse span no longer equals THROTTLE_MAX: rc_to_target needs a scaling step"
);

pub static CH_FLIGHT_TARGET: Channel<FlightTarget> = Channel::new(FlightTarget::new());

pub static CH_RC_INPUT: Channel<RcInput> = Channel::new(RcInput::new());

#[derive(Clone, Copy)]
pub struct FlightTarget {
    /// Roll to the right, centi-degrees, -18000..=18000.
    pub roll_cdeg: i32,
    /// Pitch forward, nose down, centi-degrees, -9000..=9000.
    pub pitch_cdeg: i32,
    /// Yaw rate to the right, milli-degrees per second.
    pub yaw_rate_mdps: i32,
    /// Throttle, 0 off through 1000 full.
    pub throttle: u16,
    /// Altitude target, mm.
    pub alt_mm: i32,
}

impl FlightTarget {
    pub const fn new() -> Self {
        FlightTarget {
            roll_cdeg: 0,
            pitch_cdeg: 0,
            yaw_rate_mdps: 0,
            throttle: 0,
            alt_mm: 0,
        }
    }
}

#[derive(Clone, Copy)]
pub struct RcInput {
    /// Pulse widths in microseconds, `RC_PULSE_MIN_US`..=`RC_PULSE_MAX_US`.
    pub channels: [u16; 16],
    /// Link quality, 0..=100.
    pub rssi: u8,
    pub failsafe: bool,
}

impl RcInput {
    pub const fn new() -> Self {
        RcInput {
            channels: [RC_PULSE_CENTER_US; 16],
            rssi: 0,
            failsafe: true,
        }
    }

    pub fn channel_signed(&self, ch: usize) -> i32 {
        if ch >= 16 { return 0; }
        self.channels[ch] as i32 - RC_PULSE_CENTER_US as i32
    }

    pub fn channel_unsigned(&self, ch: usize) -> u16 {
        if ch >= 16 { return 0; }
        let v = self.channels[ch];
        if v <= RC_PULSE_MIN_US { 0 }
        else if v >= RC_PULSE_MAX_US { RC_PULSE_MAX_US - RC_PULSE_MIN_US }
        else { v - RC_PULSE_MIN_US }
    }
}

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

static STATE: arm_state::ArmState = arm_state::ArmState::new();
static FLIGHT_MODE: AtomicU8 = AtomicU8::new(0);

azos_common::ro_hook! {
    /// Whether an arm is refused now: a robot that does not fly, the e-stop latch, or a cause that would land the vehicle at once. `None` until `set_arm_gate`. The gate says why. A missing gate refuses.
    /// Sits here because depending on the safety layer would cycle.
    static ARM_GATE: fn() -> bool;
}
pub fn set_arm_gate(f: fn() -> bool) {
    ARM_GATE.set(f);
}

fn arm_refused() -> bool {
    gate_refuses(ARM_GATE.get())
}

pub fn is_armed() -> bool {
    STATE.is_armed()
}

/// Whether the vehicle may be in the air. There is no ground detector: it stays true until a disarm.
pub fn is_airborne() -> bool {
    STATE.is_airborne()
}

/// The flight loop, with each target before the throttle it leads to is written.
pub fn note_throttle(throttle: u16) {
    if leaves_ground(throttle) {
        STATE.take_off();
    }
}

/// The companion's target flies the vehicle, not the sticks.
pub fn server_driven() -> bool {
    matches!(flight_mode(), FlightMode::Auto | FlightMode::PosHold)
}

/// False while the arm gate refuses, so the armed flag cannot come up under a latch.
pub fn flight_arm() -> bool {
    if arm_refused() {
        return false;
    }
    // Never refuse in the air: the refusal disarms.
    let throttle_us = match azos_robot_drivers::rc::rc_read() {
        Some((channels, failsafe)) => RcInput { channels, rssi: 0, failsafe }.channel_unsigned(RC_CH_THROTTLE),
        None => u16::MAX,
    };
    if !is_armed() && !arm_allowed(azos_robot_drivers::rc::rc_link_age_us(), throttle_us) {
        azos_records::kwarn!("[FLIGHT] ARM refused — no receiver link, or the throttle stick is raised");
        return false;
    }
    if !STATE.arm() {
        return true;
    }
    set_flight_mode(FlightMode::Stabilize);
    azos_records::kprintln!("[FLIGHT] ARMED — Stabilize mode");
    true
}

pub fn flight_disarm() {
    STATE.disarm();
    disarmed();
}

/// [`flight_disarm`] for whoever does not see the vehicle. `false`: it is in the air, and it flies on.
pub fn flight_disarm_grounded() -> bool {
    let done = STATE.disarm_grounded();
    if done {
        disarmed();
    }
    done
}

fn disarmed() {
    set_flight_mode(FlightMode::Disarmed);
    azos_records::kprintln!("[FLIGHT] DISARMED");
}

/// Discriminant written by `set_flight_mode`. Any other value is Disarmed.
pub fn flight_mode() -> FlightMode {
    match FLIGHT_MODE.load(Ordering::Acquire) {
        1 => FlightMode::Manual,
        2 => FlightMode::Stabilize,
        3 => FlightMode::AltHold,
        4 => FlightMode::PosHold,
        5 => FlightMode::Auto,
        6 => FlightMode::RTL,
        7 => FlightMode::Land,
        _ => FlightMode::Disarmed,
    }
}

pub fn set_flight_mode(mode: FlightMode) {
    let val = match mode {
        FlightMode::Disarmed  => 0,
        FlightMode::Manual    => 1,
        FlightMode::Stabilize => 2,
        FlightMode::AltHold   => 3,
        FlightMode::PosHold   => 4,
        FlightMode::Auto      => 5,
        FlightMode::RTL       => 6,
        FlightMode::Land      => 7,
    };
    FLIGHT_MODE.store(val, Ordering::Release);
}

// Own files so the host tests can `#[path]` them without AHRS, GPS, or the drivers.
mod mixer;
mod pid;
mod steer;
pub use mixer::{FrameType, MixerOutput, MAX_MOTORS, THROTTLE_IDLE, THROTTLE_MAX};
pub use pid::{FlightPid, Pid};
pub use steer::{steer, Ask, Held, FRAME};

/// The floor of a motor command now. A hard mix must not command 0 while armed: motor-off lets an ESC desync when a prop stops in the air.
pub fn mixer_floor() -> u16 {
    if is_armed() { THROTTLE_IDLE } else { 0 }
}

pub mod failsafe;
pub use failsafe::{check_failsafe, companion_throttle, gate_refuses, flight_failsafe, handoff_action, leaves_ground, refusal_is_failure, stick_lean, sticks_ask_disarm, stopped_under, StickDisarm, throttle_all, ticks_to_us, ATTITUDE_STALE_US, rc_frame_is_fresh_input, arm_allowed, rc_link_usable, ARM_THROTTLE_MAX_US, rc_publish_stamp, rc_publish_step, FailsafeAction, ARM_LINK_US, LAND_THROTTLE, RC_LOST_US, RTL_THROTTLE, STEER_THROTTLE};

/// Stick order on a mode-2 receiver. Roll, pitch, throttle, yaw, then mode and an aux channel.
pub const RC_CH_ROLL:     usize = 0;
pub const RC_CH_PITCH:    usize = 1;
pub const RC_CH_THROTTLE: usize = 2;
pub const RC_CH_YAW:      usize = 3;
pub const RC_CH_MODE:     usize = 4;
pub const RC_CH_AUX1:     usize = 5;

/// A half-stick of 500 µs is `lean_cdeg` of roll or pitch and 30°/s of yaw, either way. Throttle passes through. `alt_mm` stays 0: the sticks do not command a height.
pub fn rc_to_target(rc: &RcInput, lean_cdeg: i32) -> FlightTarget {
    FlightTarget {
        roll_cdeg:     stick_lean(rc.channel_signed(RC_CH_ROLL), lean_cdeg),
        pitch_cdeg:    stick_lean(rc.channel_signed(RC_CH_PITCH), lean_cdeg),
        yaw_rate_mdps: rc.channel_signed(RC_CH_YAW) * 60,
        throttle:      rc.channel_unsigned(RC_CH_THROTTLE),
        alt_mm:        0,
    }
}

pub fn flight_info() {
    let mode = flight_mode();
    let armed = is_armed();
    azos_records::kconsoleln!("[FLIGHT] Mode: {} | Armed: {}", mode.name(), armed);

    let target_snap = CH_FLIGHT_TARGET.read();
    if target_snap.seq > 0 {
        let t = target_snap.val;
        azos_records::kconsoleln!("[FLIGHT] Target: roll={} pitch={} yaw_rate={} thr={}",
            t.roll_cdeg, t.pitch_cdeg, t.yaw_rate_mdps, t.throttle);
    }

    let rc_snap = CH_RC_INPUT.read();
    if rc_snap.seq > 0 {
        let rc = rc_snap.val;
        azos_records::kconsoleln!("[FLIGHT] RC: ch1={} ch2={} ch3={} ch4={} rssi={} fs={}",
            rc.channels[0], rc.channels[1], rc.channels[2], rc.channels[3],
            rc.rssi, rc.failsafe);
    } else {
        azos_records::kconsoleln!("[FLIGHT] RC: no data");
    }
}
