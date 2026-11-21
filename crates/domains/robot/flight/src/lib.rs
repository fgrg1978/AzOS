// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

//! Multirotor mixer, cascaded PID, and flight modes.
//!
//! Integer only. PID gains are stored × 1000.
//!
//! `CH_FLIGHT_TARGET` is the attitude and throttle to chase, from the
//! receiver or the server. `CH_RC_INPUT` is the raw receiver frame.

pub mod ekf;
pub mod sitl;
pub mod path3d;
pub mod terrain;
pub mod slam;
// Trig and the wind estimator live in `azos_flight_math`, which has no
// kernel dependencies and so builds on the host. Re-exported so
// `azos_flight::{trig,wind}` and `crate::trig` keep resolving.
pub use azos_flight_math::{position, trig, wind};

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use azos_channel::Channel;
use azos_robot_drivers::rc::{RC_PULSE_MAX_US, RC_PULSE_MIN_US};

/// Largest mixer this crate will fill.
pub const MAX_MOTORS: usize = 8;

/// Neutral stick, in microseconds.
///
/// `RcInput::channels` stores the pulse widths `rc_read` returns, spanning
/// `RC_PULSE_MIN_US`..=`RC_PULSE_MAX_US`. Neutral is the midpoint of that
/// span. The two bounds live next to each other in
/// `crates/drivers/rc-esc/src/rc.rs`.
pub const RC_PULSE_CENTER_US: u16 = (RC_PULSE_MIN_US + RC_PULSE_MAX_US) / 2;

// `rc_to_target` scales `channel_signed` by 9 and by 60 to reach ±4500 cdeg
// and ±30000 mdps. Both multipliers are correct only for a half-span of
// exactly 500 µs: a wider driver pulse range would carry a stick command past
// the attitude limits those conversions declare.
const _: () = assert!(
    RC_PULSE_CENTER_US - RC_PULSE_MIN_US == 500,
    "RC half-span moved: the ×9 and ×60 scalings in rc_to_target no longer land on ±4500 cdeg / ±30000 mdps"
);

/// Mixer throttle. 0 is off, 1000 is full.
pub const THROTTLE_MAX: u16 = 1000;

// `rc_to_target` stores `channel_unsigned(RC_CH_THROTTLE)` straight into
// `FlightTarget::throttle`. The unsigned channel tops out at the RC pulse
// span. Throttle tops out at `THROTTLE_MAX`. The two numbers match by
// coincidence. One is a pulse width in microseconds, the other a per-motor
// unit, and nothing converts between them. Pin that coincidence here.
const _: () = assert!(
    RC_PULSE_MAX_US - RC_PULSE_MIN_US == THROTTLE_MAX,
    "RC pulse span no longer equals THROTTLE_MAX: rc_to_target needs a scaling step"
);

/// Lowest armed motor command. Keeps the props turning so the next correction is not a start from stopped.
pub const THROTTLE_IDLE: u16 = 50;

/// Attitude and throttle command. The receiver, the autopilot, or the server publishes it.
pub static CH_FLIGHT_TARGET: Channel<FlightTarget> = Channel::new(FlightTarget::new());

/// Last receiver frame.
pub static CH_RC_INPUT: Channel<RcInput> = Channel::new(RcInput::new());

/// Attitude, yaw rate, and throttle the mixer should chase.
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
    /// Altitude target, mm. Read by AltHold and PosHold once those modes are wired.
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

/// One receiver frame, SBUS or PPM.
#[derive(Clone, Copy)]
pub struct RcInput {
    /// Pulse widths in microseconds, `RC_PULSE_MIN_US`..=`RC_PULSE_MAX_US`.
    /// `RC_PULSE_CENTER_US` is the neutral stick.
    pub channels: [u16; 16],
    /// Link quality, 0..=100.
    pub rssi: u8,
    /// Receiver has lost the transmitter.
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

    /// Signed stick deflection. Zero at `RC_PULSE_CENTER_US`, spanning half the driver's pulse range either way.
    pub fn channel_signed(&self, ch: usize) -> i32 {
        if ch >= 16 { return 0; }
        self.channels[ch] as i32 - RC_PULSE_CENTER_US as i32
    }

    /// Pulse width shifted down so `RC_PULSE_MIN_US` is 0. The top is the driver's pulse span.
    pub fn channel_unsigned(&self, ch: usize) -> u16 {
        if ch >= 16 { return 0; }
        let v = self.channels[ch];
        if v <= RC_PULSE_MIN_US { 0 }
        else if v >= RC_PULSE_MAX_US { RC_PULSE_MAX_US - RC_PULSE_MIN_US }
        else { v - RC_PULSE_MIN_US }
    }
}

/// Per-motor throttle for one frame.
#[derive(Clone, Copy)]
pub struct MixerOutput {
    /// Throttle, 0..=1000. Entries past `count` are unused.
    pub motors: [u16; MAX_MOTORS],
    /// How many leading entries of `motors` this frame filled.
    pub count: u8,
}

impl MixerOutput {
    pub const fn new() -> Self {
        MixerOutput { motors: [0; MAX_MOTORS], count: 0 }
    }
}

/// Multirotor geometry the mixer knows.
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

/// What the flight task is doing with the sticks and the server.
#[derive(Clone, Copy, PartialEq)]
pub enum FlightMode {
    /// Motors off.
    Disarmed,
    /// Sticks go to the mixer. Rate loop only.
    Manual,
    /// Sticks are target angles. Angle loop over the rate loop.
    Stabilize,
    /// Not wired. `FlightPid::update_alt` exists, and the flight task never
    /// calls it, so this mode flies like Stabilize.
    AltHold,
    /// Not wired. `position::PositionController` is host-tested, and the
    /// flight task never calls it. Whatever roll, pitch, and throttle the
    /// server last wrote to `CH_FLIGHT_TARGET` is what flies.
    PosHold,
    /// Fly the server's waypoints.
    Auto,
    /// Return to launch.
    RTL,
    /// Descend.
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
static FLIGHT_MODE: AtomicU8 = AtomicU8::new(0); // 0 = Disarmed

azos_common::ro_hook! {
    /// E-stop query consulted before arming. `None` until `set_arm_gate`,
    /// and a missing gate means arming is allowed. A build with no safety
    /// layer has nothing to consult.
    ///
    /// This crate cannot depend on `crates/domains/robot/behavior` or
    /// `crates/domains/robot/safety-core`. `safety-core` already depends on
    /// this crate through `flight_ctrl.rs`, and the reverse edge would cycle.
    /// The hook lives here, same arrangement as
    /// `crates/domains/robot/robot::motor::MOTOR_GATE`.
    /// `safety-core::actuation::install` already depends on both
    /// `azos_flight` and `azos_behavior`, and that is what fills the hook
    /// in at boot.
    static ARM_GATE: fn() -> bool;
}
/// Install the e-stop query `flight_arm` consults. Once, at boot, from
/// `crates/domains/robot/safety-core::actuation::install`.
pub fn set_arm_gate(f: fn() -> bool) {
    ARM_GATE.set(f);
}

/// True when the installed gate says the e-stop latch holds. No gate means not latched.
fn estop_latched() -> bool {
    let g = ARM_GATE.get();
    match g { Some(f) => f(), None => false }
}

pub fn is_armed() -> bool {
    ARMED.load(Ordering::Acquire)
}

/// Arm. Returns false while the e-stop latch holds, so the flag cannot come up under it.
///
/// `safety-core`'s flight task also forces throttle to zero on every tick
/// while the latch holds, whether or not `ARMED` is set. This is the other
/// half. The arm request fails where the caller can see it.
pub fn flight_arm() -> bool {
    if estop_latched() {
        azos_records::kwarn!("[FLIGHT] ARM refused — e-stop latch holds");
        return false;
    }
    if flight_mode() != FlightMode::Disarmed {
        // Already flying. Raise the flag and leave the mode alone.
        ARMED.store(true, Ordering::Release);
        return true;
    }
    // Coming out of Disarmed, arm into Stabilize.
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

/// Per-motor throttle for `frame`.
///
/// `throttle` is 0..=1000. `roll`, `pitch`, and `yaw` are mixer corrections
/// in -1000..=1000. Each motor comes back in 0..=1000.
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
            // QuadX layout (looking down, front is up):
            //   M1(CW)  M2(CCW)     front-right / front-left
            //   M3(CCW) M4(CW)      rear-left   / rear-right
            //
            // Motor 1 (front-right): +T -R +P -Y
            // Motor 2 (front-left):  +T +R +P +Y
            // Motor 3 (rear-left):   +T +R -P -Y
            // Motor 4 (rear-right):  +T -R -P +Y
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
            // Quad+ layout:
            //       M1(CW)        front
            //   M2(CCW)  M3(CCW)  left / right
            //       M4(CW)        rear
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
            // Eight motors, equally spaced.
            for i in 0..8 {
                out.motors[i] = clamp_throttle(throttle);
            }
            // 45° mix. sin(45°) is 707/1000. The third column is the yaw sign.
            let s45: i32 = 707; // sin(45°) × 1000
            let corrections: [(i32, i32, i32); 8] = [
                ( 0,     1000,  -1), // front       : +P -Y
                ( s45,   s45,    1), // front-left  : +R +P +Y
                ( 1000,  0,     -1), // left        : +R -Y
                ( s45,  -s45,    1), // rear-left   : +R -P +Y
                ( 0,    -1000,  -1), // rear        : -P -Y
                (-s45,  -s45,    1), // rear-right  : -R -P +Y
                (-1000,  0,     -1), // right       : -R -Y
                (-s45,   s45,    1), // front-right : -R +P +Y
            ];
            for (i, &(cr, cp, cy)) in corrections.iter().enumerate() {
                let m = throttle + roll * cr / 1000 + pitch * cp / 1000 + yaw * cy;
                out.motors[i] = clamp_throttle(m);
            }
        }
        // Yaw belongs on a rear tilt servo, which this mix does not model.
        // The front pair takes a half-yaw differential instead.
        FrameType::Tri => {
            out.count = 3;
            // Front-right CW, front-left CCW, rear. The rear command has no yaw term.
            out.motors[0] = clamp_throttle(throttle - roll + pitch - yaw / 2);
            out.motors[1] = clamp_throttle(throttle + roll + pitch + yaw / 2);
            out.motors[2] = clamp_throttle(throttle - pitch);
        }

        // Arms at 0° (front), 120° (rear-left), 240° (rear-right).
        // Odd indices are the CCW bottom motors. sin(120°)=866/1000, cos(120°)=-500/1000.
        FrameType::Y6 => {
            out.count = 6;
            const S120: i32 = 866;
            const C120: i32 = -500;
            // Front arm has no roll moment. Rear arms take ±sin(120) roll and cos(120) pitch.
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

        // Arms at 30, 90, 150, 210, 270, 330 degrees. Columns are
        // sin(angle), cos(angle), and the yaw sign, ×1000. CW starts at 30°.
        FrameType::HexX => {
            out.count = 6;
            const ARMS: [(i32, i32, i32); 6] = [
                ( 500,  866, -1), //  30°: right-front   CW
                ( 1000, 0,    1), //  90°: right          CCW
                ( 500, -866, -1), // 150°: right-rear    CW
                (-500, -866,  1), // 210°: left-rear     CCW
                (-1000, 0,   -1), // 270°: left           CW
                (-500,  866,  1), // 330°: left-front    CCW
            ];
            for (i, &(sr, cp, cy)) in ARMS.iter().enumerate() {
                let m = throttle
                    + roll  * sr / 1000
                    + pitch * cp / 1000
                    + yaw   * cy;
                out.motors[i] = clamp_throttle(m);
            }
        }

        // X layout. Each arm is a coaxial pair, top CW then bottom CCW.
        // Arms sit at 45°, 135°, 225°, and 315°.
        FrameType::Coax => {
            out.count = 8;
            let s45: i32 = 707;
            let arms: [(i32, i32); 4] = [
                (-s45,  s45), // front-right: -R +P
                ( s45,  s45), // front-left:  +R +P
                ( s45, -s45), // rear-left:   +R -P
                (-s45, -s45), // rear-right:  -R -P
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
    // Armed, the floor is THROTTLE_IDLE. A hard mix must not command 0.
    // That is motor-off, and an ESC can desync when a prop stops in the air.
    // Disarmed, the floor is 0.
    let floor = if is_armed() { THROTTLE_IDLE as i32 } else { 0 };
    if v <= floor { floor as u16 }
    else if v >= THROTTLE_MAX as i32 { THROTTLE_MAX }
    else { v as u16 }
}

// Own file so the host tests can `#[path]` the PID without AHRS, GPS, or the drivers.
mod pid;
pub use pid::Pid;

/// Angle loop wrapped around a rate loop, plus a slow altitude loop.
pub struct FlightPid {
    /// Roll, pitch, yaw. Outer loop, around 250 Hz. Its output is a rate setpoint.
    pub angle_pid: [Pid; 3],
    /// Roll, pitch, yaw. Inner loop, around 1 kHz. Its output is a mixer correction.
    pub rate_pid: [Pid; 3],
    /// Altitude hold, around 50 Hz. Its output is a throttle offset.
    pub alt_pid: Pid,
}

impl FlightPid {
    /// Default gains. The clamps are the units each loop speaks.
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

    /// One axis of the cascade.
    ///
    /// `angle_error` is centi-degrees. `gyro_rate` is milli-degrees per
    /// second. `axis` is 0 roll, 1 pitch, 2 yaw. `dt_us` is the step.
    /// The mixer correction comes back in -500..=500.
    pub fn update_axis(&mut self, angle_error: i32, gyro_rate: i32, axis: usize, dt_us: u32) -> i32 {
        if axis >= 3 { return 0; }

        let target_rate = self.angle_pid[axis].update(angle_error, dt_us);

        // Widen before the subtract. A sentinel gyro (i32::MIN) overflows
        // an i32 difference and aborts the flight loop.
        let rate_error =
            (target_rate as i64 - gyro_rate as i64).clamp(i32::MIN as i64, i32::MAX as i64) as i32;
        self.rate_pid[axis].update(rate_error, dt_us)
    }

    /// Altitude loop. `alt_error` is millimetres, `dt_us` is the step.
    /// The throttle offset comes back in -300..=300.
    pub fn update_alt(&mut self, alt_error: i32, dt_us: u32) -> i32 {
        self.alt_pid.update(alt_error, dt_us)
    }

    /// Zero the angle, rate, and altitude integrators.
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

/// Stabilize mapping. A half-stick of 500 µs is ±45° of roll or pitch and ±30°/s of yaw.
/// Throttle passes through. `alt_mm` stays 0. The sticks do not command a height.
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
