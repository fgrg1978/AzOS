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
// Lives in `azos_flight_math` (no kernel deps, so the host can build it). Re-exported so `azos_flight::{trig,wind}` and `crate::trig` keep resolving.
pub use azos_flight_math::{position, trig, wind};

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use azos_channel::Channel;
use azos_robot_drivers::rc::{RC_PULSE_MAX_US, RC_PULSE_MIN_US};

pub const MAX_MOTORS: usize = 8;

pub const RC_PULSE_CENTER_US: u16 = (RC_PULSE_MIN_US + RC_PULSE_MAX_US) / 2;

const _: () = assert!(
    RC_PULSE_CENTER_US - RC_PULSE_MIN_US == 500,
    "RC half-span moved: the ×9 and ×60 scalings in rc_to_target no longer land on ±4500 cdeg / ±30000 mdps"
);

pub const THROTTLE_MAX: u16 = 1000;

// Pulse microseconds and per-motor throttle match only by coincidence. Nothing converts between them.
const _: () = assert!(
    RC_PULSE_MAX_US - RC_PULSE_MIN_US == THROTTLE_MAX,
    "RC pulse span no longer equals THROTTLE_MAX: rc_to_target needs a scaling step"
);

/// Lowest armed motor command. Keeps the props turning so the next correction is not a start from stopped.
pub const THROTTLE_IDLE: u16 = 50;

pub static CH_FLIGHT_TARGET: Channel<FlightTarget> = Channel::new(FlightTarget::new());

pub static CH_RC_INPUT: Channel<RcInput> = Channel::new(RcInput::new());

#[derive(Clone, Copy)]
pub struct FlightTarget {
    /// Roll, centi-degrees, -18000..=18000.
    pub roll_cdeg: i32,
    /// Pitch, centi-degrees, -9000..=9000.
    pub pitch_cdeg: i32,
    /// Yaw rate, milli-degrees per second.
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

#[derive(Clone, Copy)]
pub struct MixerOutput {
    /// Throttle, 0..=1000. Entries past `count` are unused.
    pub motors: [u16; MAX_MOTORS],
    pub count: u8,
}

impl MixerOutput {
    pub const fn new() -> Self {
        MixerOutput { motors: [0; MAX_MOTORS], count: 0 }
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum FrameType {
    QuadX,
    QuadPlus,
    Hex,
    Octo,
    /// Two front motors and a rear motor. Yaw is a tilt servo on the rear, not a fourth motor.
    Tri,
    /// Three arms, two motors each. Top of a pair spins CW, bottom CCW.
    Y6,
    /// Six motors at 60° spacing, rotation direction alternating, X orientation.
    HexX,
    /// Four arms, two motors each. Top of a pair spins CW, bottom CCW.
    Coax,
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

static ARMED: AtomicBool = AtomicBool::new(false);
static FLIGHT_MODE: AtomicU8 = AtomicU8::new(0);

azos_common::ro_hook! {
    /// E-stop query before arming. `None` until `set_arm_gate`. A missing gate means arming is allowed.
    /// Sits here because depending on the safety layer would cycle.
    static ARM_GATE: fn() -> bool;
}
pub fn set_arm_gate(f: fn() -> bool) {
    ARM_GATE.set(f);
}

fn estop_latched() -> bool {
    let g = ARM_GATE.get();
    match g { Some(f) => f(), None => false }
}

pub fn is_armed() -> bool {
    ARMED.load(Ordering::Acquire)
}

/// False while the e-stop latch holds, so the armed flag cannot come up under it.
pub fn flight_arm() -> bool {
    if estop_latched() {
        azos_records::kwarn!("[FLIGHT] ARM refused — e-stop latch holds");
        return false;
    }
    if flight_mode() != FlightMode::Disarmed {
        ARMED.store(true, Ordering::Release);
        return true;
    }
    ARMED.store(true, Ordering::Release);
    set_flight_mode(FlightMode::Stabilize);
    azos_records::kprintln!("[FLIGHT] ARMED — Stabilize mode");
    true
}

pub fn flight_disarm() {
    ARMED.store(false, Ordering::Release);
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

/// `throttle` is 0..=1000. `roll`, `pitch`, and `yaw` are corrections in -1000..=1000. Each motor comes back in 0..=1000.
pub fn mixer_compute(
    frame: FrameType,
    throttle: i32,
    roll: i32,
    pitch: i32,
    yaw: i32,
) -> MixerOutput {
    let mut out = MixerOutput::new();

    match frame {
        FrameType::QuadX => {
            out.count = 4;
            // QuadX, looking down, front up: front-right CW, front-left CCW, rear-left CCW, rear-right CW.
            let m1 = throttle - roll + pitch - yaw;
            let m2 = throttle + roll + pitch + yaw;
            let m3 = throttle + roll - pitch - yaw;
            let m4 = throttle - roll - pitch + yaw;

            out.motors[0] = clamp_throttle(m1);
            out.motors[1] = clamp_throttle(m2);
            out.motors[2] = clamp_throttle(m3);
            out.motors[3] = clamp_throttle(m4);
        }
        FrameType::QuadPlus => {
            out.count = 4;
            // Quad+, front up: front CW, left CCW, right CCW, rear CW.
            let m1 = throttle + pitch - yaw;
            let m2 = throttle + roll  + yaw;
            let m3 = throttle - roll  + yaw;
            let m4 = throttle - pitch - yaw;

            out.motors[0] = clamp_throttle(m1);
            out.motors[1] = clamp_throttle(m2);
            out.motors[2] = clamp_throttle(m3);
            out.motors[3] = clamp_throttle(m4);
        }
        FrameType::Hex => {
            out.count = 6;
            // Equal 60° spacing. Off-axis arms take half the roll and half the pitch.
            let m1 = throttle + pitch - yaw;
            let m2 = throttle + roll / 2 + pitch / 2 + yaw;
            let m3 = throttle + roll / 2 - pitch / 2 - yaw;
            let m4 = throttle - pitch + yaw;
            let m5 = throttle - roll / 2 - pitch / 2 - yaw;
            let m6 = throttle - roll / 2 + pitch / 2 + yaw;

            out.motors[0] = clamp_throttle(m1);
            out.motors[1] = clamp_throttle(m2);
            out.motors[2] = clamp_throttle(m3);
            out.motors[3] = clamp_throttle(m4);
            out.motors[4] = clamp_throttle(m5);
            out.motors[5] = clamp_throttle(m6);
        }
        FrameType::Octo => {
            out.count = 8;
            for i in 0..8 {
                out.motors[i] = clamp_throttle(throttle);
            }
            // 45° mix. The third column is the yaw sign.
            let s45: i32 = 707; // sin(45°) × 1000
            let corrections: [(i32, i32, i32); 8] = [
                ( 0,     1000,  -1), // front
                ( s45,   s45,    1), // front-left
                ( 1000,  0,     -1), // left
                ( s45,  -s45,    1), // rear-left
                ( 0,    -1000,  -1), // rear
                (-s45,  -s45,    1), // rear-right
                (-1000,  0,     -1), // right
                (-s45,   s45,    1), // front-right
            ];
            for (i, &(cr, cp, cy)) in corrections.iter().enumerate() {
                let m = throttle + roll * cr / 1000 + pitch * cp / 1000 + yaw * cy;
                out.motors[i] = clamp_throttle(m);
            }
        }
        // Yaw belongs on a rear tilt servo, which this mix does not model. The front pair takes a half-yaw differential instead.
        FrameType::Tri => {
            out.count = 3;
            // Front-right CW, front-left CCW, rear.
            out.motors[0] = clamp_throttle(throttle - roll + pitch - yaw / 2);
            out.motors[1] = clamp_throttle(throttle + roll + pitch + yaw / 2);
            out.motors[2] = clamp_throttle(throttle - pitch);
        }

        // Arms at 0° (front), 120° (rear-left), 240° (rear-right). Odd indices are the CCW bottom motors. sin(120°)=866/1000, cos(120°)=-500/1000.
        FrameType::Y6 => {
            out.count = 6;
            const S120: i32 = 866;
            const C120: i32 = -500;
            let t = throttle / 2; // shared across the coaxial pair
            out.motors[0] = clamp_throttle(t + pitch - yaw); // front top, CW
            out.motors[1] = clamp_throttle(t + pitch + yaw); // front bottom, CCW
            // Rear-left, top then bottom.
            out.motors[2] = clamp_throttle(t - roll * S120/1000 + pitch * C120/1000 - yaw);
            out.motors[3] = clamp_throttle(t - roll * S120/1000 + pitch * C120/1000 + yaw);
            // Rear-right, top then bottom.
            out.motors[4] = clamp_throttle(t + roll * S120/1000 + pitch * C120/1000 - yaw);
            out.motors[5] = clamp_throttle(t + roll * S120/1000 + pitch * C120/1000 + yaw);
        }

        // Arms at 30, 90, 150, 210, 270, 330 degrees. Columns are sin(angle), cos(angle), and the yaw sign, ×1000. CW starts at 30°.
        FrameType::HexX => {
            out.count = 6;
            const ARMS: [(i32, i32, i32); 6] = [
                ( 500,  866, -1),
                ( 1000, 0,    1),
                ( 500, -866, -1),
                (-500, -866,  1),
                (-1000, 0,   -1),
                (-500,  866,  1),
            ];
            for (i, &(sr, cp, cy)) in ARMS.iter().enumerate() {
                let m = throttle
                    + roll  * sr / 1000
                    + pitch * cp / 1000
                    + yaw   * cy;
                out.motors[i] = clamp_throttle(m);
            }
        }

        // Each arm is a coaxial pair, top CW then bottom CCW, at 45°, 135°, 225°, and 315°.
        FrameType::Coax => {
            out.count = 8;
            let s45: i32 = 707;
            let arms: [(i32, i32); 4] = [
                (-s45,  s45), // front-right
                ( s45,  s45), // front-left
                ( s45, -s45), // rear-left
                (-s45, -s45), // rear-right
            ];
            for (i, &(ar, ap)) in arms.iter().enumerate() {
                let t = throttle / 2;
                let m_top = t + roll * ar / 1000 + pitch * ap / 1000 - yaw;
                let m_bot = t + roll * ar / 1000 + pitch * ap / 1000 + yaw;
                out.motors[i * 2]     = clamp_throttle(m_top);
                out.motors[i * 2 + 1] = clamp_throttle(m_bot);
            }
        }
    }

    out
}

fn clamp_throttle(v: i32) -> u16 {
    // A hard mix must not command 0 while armed. Motor-off lets an ESC desync when a prop stops in the air.
    let floor = if is_armed() { THROTTLE_IDLE as i32 } else { 0 };
    if v <= floor { floor as u16 }
    else if v >= THROTTLE_MAX as i32 { THROTTLE_MAX }
    else { v as u16 }
}

// Own file so the host tests can `#[path]` the PID without AHRS, GPS, or the drivers.
mod pid;
pub use pid::Pid;

pub struct FlightPid {
    /// Roll, pitch, yaw. Outer loop, around 250 Hz. Its output is a rate setpoint.
    pub angle_pid: [Pid; 3],
    /// Roll, pitch, yaw. Inner loop, around 1 kHz. Its output is a mixer correction.
    pub rate_pid: [Pid; 3],
    /// Altitude hold, around 50 Hz. Its output is a throttle offset.
    pub alt_pid: Pid,
}

impl FlightPid {
    /// The clamps are the units each loop speaks.
    pub const fn new() -> Self {
        // Output is a rate setpoint, milli-degrees per second.
        let angle = Pid::new(4500, 500, 0, -30000, 30000);
        // Output is a mixer correction.
        let rate = Pid::new(1200, 300, 100, -500, 500);
        // Output is a throttle offset.
        let alt = Pid::new(2000, 200, 500, -300, 300);

        FlightPid {
            angle_pid: [angle, angle, angle],
            rate_pid: [rate, rate, rate],
            alt_pid: alt,
        }
    }

    /// `angle_error` is centi-degrees, `gyro_rate` milli-degrees per second, `axis` 0 roll, 1 pitch, 2 yaw, `dt_us` the step. The mixer correction comes back in -500..=500.
    pub fn update_axis(&mut self, angle_error: i32, gyro_rate: i32, axis: usize, dt_us: u32) -> i32 {
        if axis >= 3 { return 0; }

        let target_rate = self.angle_pid[axis].update(angle_error, dt_us);

        // Widen before the subtract. A sentinel gyro (i32::MIN) overflows an i32 difference and aborts the flight loop.
        let rate_error =
            (target_rate as i64 - gyro_rate as i64).clamp(i32::MIN as i64, i32::MAX as i64) as i32;
        self.rate_pid[axis].update(rate_error, dt_us)
    }

    /// `alt_error` is millimetres. The throttle offset comes back in -300..=300.
    pub fn update_alt(&mut self, alt_error: i32, dt_us: u32) -> i32 {
        self.alt_pid.update(alt_error, dt_us)
    }

    pub fn reset(&mut self) {
        for pid in &mut self.angle_pid { pid.reset(); }
        for pid in &mut self.rate_pid { pid.reset(); }
        self.alt_pid.reset();
    }
}

pub mod failsafe;
pub use failsafe::{check_failsafe, flight_failsafe, handoff_action, ticks_to_us, rc_frame_is_fresh_input, FailsafeAction};

/// Stick order on a mode-2 receiver. Roll, pitch, throttle, yaw, then mode and an aux channel.
pub const RC_CH_ROLL:     usize = 0;
pub const RC_CH_PITCH:    usize = 1;
pub const RC_CH_THROTTLE: usize = 2;
pub const RC_CH_YAW:      usize = 3;
pub const RC_CH_MODE:     usize = 4;
pub const RC_CH_AUX1:     usize = 5;

/// A half-stick of 500 µs is ±45° of roll or pitch and ±30°/s of yaw. Throttle passes through. `alt_mm` stays 0: the sticks do not command a height.
pub fn rc_to_target(rc: &RcInput) -> FlightTarget {
    FlightTarget {
        roll_cdeg:     rc.channel_signed(RC_CH_ROLL) * 9,
        pitch_cdeg:    rc.channel_signed(RC_CH_PITCH) * 9,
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
