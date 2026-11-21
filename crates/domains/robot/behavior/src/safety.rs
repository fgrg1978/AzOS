// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per-robot safety checks. They run on the robot with the companion link
//! down, Wi-Fi dead, or the companion off.
//!
//! The companion's policy (`policy/safety.py`) is the high-level layer.
//! This module is the hard limit under it. L0 in the subsumption arbiter
//! consumes the [`SafetyAction`] computed here. The always-on invariant is
//! stated on the `layer_emergency_stop` call inside `arbitrate()`
//! (`crates/domains/robot/behavior/src/arbiter.rs`).
//!
//! Wheeled checks tilt, battery, obstacle and speed. Drone checks tilt, a
//! two-tier battery, GPS lock, the altitude ceiling and comms timeout.
//! Humanoid checks tilt, battery and a fall from accel magnitude. Ackermann
//! follows wheeled and adds the steering limit.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use crate::types::*;

// Same numbers as `companion_protocol::{ROBOT_WHEELED, ROBOT_DRONE, ROBOT_HUMANOID, ROBOT_ACKERMANN}`.
pub const ROBOT_TYPE_WHEELED: u8 = 0;
pub const ROBOT_TYPE_DRONE: u8 = 1;
pub const ROBOT_TYPE_HUMANOID: u8 = 2;
pub const ROBOT_TYPE_ACKERMANN: u8 = 3;

/// accel_z below this, in mg, means the robot is falling or tipped.
pub const SAFETY_FALL_ACCEL_Z_MG: i32 = 500;
/// Gyro rate above this, in mdps, means the robot is spinning out of control.
pub const SAFETY_MAX_GYRO_MDPS: u32 = 90_000;
/// Comms-loss bound for the wheeled profile, in timer ticks. Five seconds
/// of wall time.
///
/// A raw `50_000_000` is 5 s only on the 10 MHz QEMU timer: 7.5 s on VF2
/// (4 MHz), 1.25 s on K1 (24 MHz). Same class of bug as the tick-unit fix
/// for `REMOTE_ACTION_MAX_AGE_S` in `layers.rs`. Nothing in the wheeled
/// profile reads this. That robot has no comms-loss e-stop of its own, only
/// `sys_wdt`'s liveness timer and the unlatched, unrecorded stop in
/// `rt_motor.rs`.
///
/// The seconds come from Kconfig `SAFETY_COMMS_TIMEOUT_S` (Robot
/// menu, default 5). Multiplied by the board's `TIMER_FREQ`, so every board
/// waits the same time.
pub const SAFETY_COMMS_TIMEOUT_TICKS: u64 =
    azos_time::TIMER_FREQ * azos_limits::SAFETY_COMMS_TIMEOUT_S as u64;

/// Wheeled battery cutoff, millivolts.
pub const SAFETY_WHEELED_MIN_BATTERY_MV: u16 = 6500;
/// Wheeled tilt limit, centidegrees. About 45 degrees.
pub const SAFETY_WHEELED_MAX_TILT_CDEG: u16 = 4500;
/// Front obstacle stop distance, millimetres.
pub const SAFETY_WHEELED_OBSTACLE_MM: u16 = 150;
/// Wheeled motor cap, percent of full scale.
pub const SAFETY_WHEELED_MAX_SPEED_PCT: u8 = 80;

/// Drone battery that starts a return to launch, millivolts.
pub const SAFETY_DRONE_LOW_BATTERY_MV: u16 = 7000;
/// Drone battery that starts an immediate landing, millivolts.
pub const SAFETY_DRONE_CRITICAL_BATTERY_MV: u16 = 6500;
/// Drone tilt limit, centidegrees. About 35 degrees.
pub const SAFETY_DRONE_MAX_TILT_CDEG: u16 = 3500;
/// Drone comms-loss bound, in timer ticks. Three seconds of wall time,
/// shorter than the wheeled bound. A raw `30_000_000` has the same per-board
/// defect class as [`SAFETY_COMMS_TIMEOUT_TICKS`]: 4.5 s on VF2,
/// 0.75 s on K1, both different from the 3 s `check_drone` assumes.
/// `check_drone` does call this, so a wrong unit is live.
///
/// The seconds come from Kconfig `SAFETY_DRONE_COMMS_TIMEOUT_S`
/// (Robot menu, default 3), scaled here by the board's `TIMER_FREQ`.
pub const SAFETY_DRONE_COMMS_TIMEOUT_TICKS: u64 =
    azos_time::TIMER_FREQ * azos_limits::SAFETY_DRONE_COMMS_TIMEOUT_S as u64;
/// Altitude ceiling, millimetres.
pub const SAFETY_DRONE_MAX_ALTITUDE_MM: i32 = 50_000;
/// Fewest GPS satellites for which a drone may keep flying.
pub const SAFETY_DRONE_MIN_SATELLITES: u8 = 6;

/// Humanoid battery cutoff, millivolts.
pub const SAFETY_HUMANOID_MIN_BATTERY_MV: u16 = 6500;
/// Humanoid fall, acceleration magnitude in mg.
pub const SAFETY_HUMANOID_FALL_ACCEL_MG: u32 = 4000;

/// What the safety layer demands the robot do.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum SafetyAction {
    /// No violation.
    None,
    /// Cut every motor.
    EmergencyStop,
    /// Drone: fly back to the launch point.
    ReturnToLaunch,
    /// Drone: land now. Critical battery.
    LandNow,
    /// Clamp speed to this percent of maximum.
    SpeedLimit(i32),
}

/// What the check found, and the action it demands.
#[derive(Clone, Copy)]
pub struct SafetyResult {
    pub action: SafetyAction,
    pub violation: SafetyViolation,
}

/// Which check fired.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum SafetyViolation {
    None,
    Falling,
    Spinning,
    LowBattery,
    CriticalBattery,
    ObstacleTooClose,
    ExcessiveTilt,
    NoGpsFix,
    AltitudeCeiling,
    CommsTimeout,
    FallDetected,
    Overheated,
    RemoteEstop,
    /// Outside the circular geofence.
    GeofenceViolation,
    /// IMU invalid for longer than [`IMU_INCOHERENT_AFTER_TICKS`].
    SensorIncoherent,
}

impl SafetyResult {
    pub const fn safe() -> Self {
        Self { action: SafetyAction::None, violation: SafetyViolation::None }
    }

    pub fn is_violation(&self) -> bool {
        self.violation != SafetyViolation::None
    }
}

/// Hottest the MPU-6050 is rated for, centidegrees Celsius.
pub const SAFETY_MAX_TEMP_CDEG: i32 = 8500;
/// Temperature warning, centidegrees Celsius.
pub const SAFETY_WARN_TEMP_CDEG: i32 = 7000;

// Latch, release and safe mode live in `azos_actuation::estop`. Re-exported
// so existing callers keep their path. `crate::estop` is that module
// (`lib.rs`), which is also what a host suite sees when it pulls this file
// in with `#[path]`.
pub use crate::estop::*;

// Kconfig `ROBOT_TYPE_ID` (Robot menu). 0 is wheeled, and also robot type
// "None". Production never calls `safety_set_robot_type`. Host tests do.
const BUILD_ROBOT_TYPE: u8 = azos_limits::ROBOT_TYPE_ID as u8;
const _: () = assert!(
    BUILD_ROBOT_TYPE <= ROBOT_TYPE_ACKERMANN,
    "ROBOT_TYPE_ID must name a robot type safety.rs knows (0..=3)",
);
static ROBOT_TYPE: AtomicU8 = AtomicU8::new(BUILD_ROBOT_TYPE);

/// Override the build's robot type. Host tests are the callers.
pub fn safety_set_robot_type(robot_type: u8) {
    ROBOT_TYPE.store(robot_type, Ordering::Release);
}

/// Robot type the checks dispatch on.
pub fn safety_robot_type() -> u8 {
    ROBOT_TYPE.load(Ordering::Acquire)
}

/// Speed cap, percent of full scale, for a companion command marked
/// low-confidence. A reactive step rather than a scripted one. The robot
/// still moves.
pub const SAFETY_LOW_CONFIDENCE_CAP_PCT: u8 = 40;

// Applied in `motor_envelope` after the low-confidence cap. The percent for
// each level is `azos_degrade_policy::level_cap_pct`, a pure function in a
// dep-free leaf, so the mapping stays out of the TCB (`crates/core/ipc`)
// and the leaf's host tests cover it.
//
// `DEGRADE_LEVEL_CONTAINED` is also denied in `CapTable::get` for user-task
// actuation. The 0% cap here stops the in-kernel motor loop, which does not
// go through `get()`. Both are required.

/// Speed ceiling at `DEGRADE_LEVEL_FULL`. No extra restriction.
pub const SAFETY_DEGRADE_FULL_CAP_PCT: i32 = azos_degrade_policy::DEGRADE_SPEED_CAP_FULL_PCT;

// Level numbers live in two crates. `azos_caps::cap` holds the level and
// enforces containment. `azos_degrade_policy` maps a level to a speed. Both
// are visible here, so a drift is a compile error instead of a mis-mapped cap.
const _: () = {
    use azos_degrade_policy as p;
    use azos_caps::cap as c;
    assert!(p::DEGRADE_LEVEL_FULL == c::DEGRADE_LEVEL_FULL);
    assert!(p::DEGRADE_LEVEL_CAUTIOUS == c::DEGRADE_LEVEL_CAUTIOUS);
    assert!(p::DEGRADE_LEVEL_SLOW == c::DEGRADE_LEVEL_SLOW);
    assert!(p::DEGRADE_LEVEL_CONTAINED == c::DEGRADE_LEVEL_CONTAINED);
    assert!(p::DEGRADE_LEVEL_MAX == c::DEGRADE_LEVEL_MAX);
};

/// Speed ceiling at `DEGRADE_LEVEL_CAUTIOUS`, 70% of the per-type max.
pub const SAFETY_DEGRADE_CAUTIOUS_CAP_PCT: i32 = azos_degrade_policy::DEGRADE_SPEED_CAP_CAUTIOUS_PCT;

/// Speed ceiling at `DEGRADE_LEVEL_SLOW`, 30% of the per-type max.
pub const SAFETY_DEGRADE_SLOW_CAP_PCT: i32 = azos_degrade_policy::DEGRADE_SPEED_CAP_SLOW_PCT;

/// Speed ceiling at `DEGRADE_LEVEL_CONTAINED`. 0%, a full stop.
pub const SAFETY_DEGRADE_CONTAINED_CAP_PCT: i32 = azos_degrade_policy::DEGRADE_SPEED_CAP_CONTAINED_PCT;

/// Last companion command was flagged low-confidence.
///
/// Set from `FLAG_LOW_CONFIDENCE` at ingest, read by `motor_envelope`. Stays
/// set until a high-confidence command clears it. Comms loss belongs to the
/// motor watchdog, not this flag.
static CMD_LOW_CONF: AtomicBool = AtomicBool::new(false);

/// Remember whether the latest companion command was low-confidence.
pub fn cmd_set_low_confidence(low: bool) {
    CMD_LOW_CONF.store(low, Ordering::Release);
}

/// Whether [`cmd_set_low_confidence`] last stored `true`.
pub fn cmd_low_confidence() -> bool {
    CMD_LOW_CONF.load(Ordering::Acquire)
}

// REQ-008
/// Last check between a motor command and PWM, at the `rt_motor_task`
/// MotorCmd to PID to PWM chokepoint.
///
/// Not unbypassable on its own. `rt_motor_task` is one caller of `motor_set`.
/// `sys_motor_speed` and `sys_motor_enable` reach the motors without this
/// function. The actuation gate inside `motor_set`
/// (`crates/domains/robot/robot/src/motor.rs`) is what calls this, and every
/// command source goes through that gate.
///
/// L0 `safety_check` reacts to the world (obstacle, tilt, battery). This
/// checks the command's own magnitude: a hard e-stop override, the per-type
/// speed cap
/// (`SAFETY_*_MAX_SPEED_PCT`), and a tighter cap when the companion marked
/// the command low-confidence. `(speed_l, speed_r)` are percent, ±100.
/// Returns the clamped pair.
///
/// A couple of branches and two clamps. The cost is the code, not a
/// measurement. Runtime assurance, not a formal proof.
pub fn motor_envelope(speed_l: i32, speed_r: i32) -> (i32, i32) {
    // A latched e-stop returns zero, ahead of every cap.
    if estop_is_active() {
        return (0, 0);
    }
    // Wheeled and Ackermann share the wheeled cap. Drone and humanoid have
    // their own envelope on their own path, so they pass through here. The
    // protocol already clamped them to ±100.
    let mut cap: i32 = match safety_robot_type() {
        ROBOT_TYPE_WHEELED | ROBOT_TYPE_ACKERMANN => SAFETY_WHEELED_MAX_SPEED_PCT as i32,
        _ => 100,
    };
    // An uncertain command takes the tighter cap.
    if cmd_low_confidence() {
        cap = cap.min(SAFETY_LOW_CONFIDENCE_CAP_PCT as i32);
    }
    // Degrade ceiling after the low-confidence cap. The tighter one wins.
    // Unknown levels clamp to 0 inside `level_cap_pct`.
    let level_cap: i32 = azos_degrade_policy::level_cap_pct(
        azos_caps::cap::degrade_level(),
    );
    cap = cap.min(level_cap);
    (speed_l.clamp(-cap, cap), speed_r.clamp(-cap, cap))
}

/// Checks for the current robot type. L0 calls this every tick. The first
/// violation wins.
pub fn safety_check(state: &SensorState) -> SafetyResult {
    // A latched e-stop wins, before any sensor check.
    if estop_is_active() {
        return SafetyResult {
            action: SafetyAction::EmergencyStop,
            violation: SafetyViolation::RemoteEstop,
        };
    }

    // Shared checks outrank the per-type ones.
    let common = check_common(state);
    if common.is_violation() {
        return common;
    }

    match ROBOT_TYPE.load(Ordering::Relaxed) {
        ROBOT_TYPE_DRONE => check_drone(state),
        ROBOT_TYPE_HUMANOID => check_humanoid(state),
        _ => check_wheeled(state), // Ackermann shares the wheeled checks.
    }
}

/// Grace period on top of `SensorBus::imu_max_age_ns` (200 ms at the default
/// rate, which is already what `imu_valid` means: a sample arrived and it
/// is fresh).
///
/// With no further check, a dead IMU looks like a robot lying on its side,
/// or a sensor that died, which is the case the staleness handling in
/// `sensor_bus.rs` exists for. Treating the first invalid tick as a fault
/// would stop the robot on a scheduling hiccup, or on the ticks between
/// boot and the first sample. `check_common` skips the checks that need a
/// reading for up to this long, then raises
/// [`SafetyViolation::SensorIncoherent`].
pub const IMU_INCOHERENT_AFTER_TICKS: u64 = azos_time::TIMER_FREQ; // about 1 s, scaled per board

/// Tick when the current `!imu_valid` stretch started, or 0 while the IMU
/// is valid or has not been invalid this boot.
///
/// An edge, not a level. [`check_common`] clears it on the first valid
/// sample, so one good tick ends the grace period instead of resuming the
/// old count.
static IMU_INVALID_SINCE: AtomicU64 = AtomicU64::new(0);

/// The durable `SensorIncoherent` record was already written for this
/// stretch of invalidity. One record per stretch, same as the other latches
/// here, not one per tick.
static IMU_INCOHERENT_RECORDED: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
pub fn test_reset_imu_incoherence() {
    IMU_INVALID_SINCE.store(0, Ordering::Relaxed);
    IMU_INCOHERENT_RECORDED.store(false, Ordering::Relaxed);
}

fn check_common(state: &SensorState) -> SafetyResult {
    // Temperature is not gated on `imu_valid`. It comes from its own stream.
    if state.temp_cdeg > SAFETY_MAX_TEMP_CDEG {
        return SafetyResult {
            action: SafetyAction::EmergencyStop,
            violation: SafetyViolation::Overheated,
        };
    }

    if !state.imu_valid {
        let now = azos_time::now();
        let since = IMU_INVALID_SINCE.load(Ordering::Relaxed);
        let since = if since == 0 {
            // First invalid tick of a new stretch. `0` is "not tracking", so store at least 1.
            IMU_INVALID_SINCE.store(now.max(1), Ordering::Relaxed);
            now.max(1)
        } else {
            since
        };
        let elapsed = now.saturating_sub(since);
        if elapsed < IMU_INCOHERENT_AFTER_TICKS {
            // Still inside the grace period. Skip the checks that need a
            // reading. Do not stop yet.
            return SafetyResult::safe();
        }
        if !IMU_INCOHERENT_RECORDED.swap(true, Ordering::Relaxed) {
            let _ = crate::logger::log_safety_violation_durable(
                crate::logger::SAFETY_SENSOR_INCOHERENT, 0, elapsed as u32);
        }
        return SafetyResult {
            action: SafetyAction::EmergencyStop,
            violation: SafetyViolation::SensorIncoherent,
        };
    }
    // A valid sample ends the stretch.
    IMU_INVALID_SINCE.store(0, Ordering::Relaxed);
    IMU_INCOHERENT_RECORDED.store(false, Ordering::Relaxed);

    if state.accel_mg[2] < SAFETY_FALL_ACCEL_Z_MG {
        return SafetyResult {
            action: SafetyAction::EmergencyStop,
            violation: SafetyViolation::Falling,
        };
    }

    if state.gyro_mdps[0].unsigned_abs() > SAFETY_MAX_GYRO_MDPS
        || state.gyro_mdps[1].unsigned_abs() > SAFETY_MAX_GYRO_MDPS
        || state.gyro_mdps[2].unsigned_abs() > SAFETY_MAX_GYRO_MDPS
    {
        return SafetyResult {
            action: SafetyAction::EmergencyStop,
            violation: SafetyViolation::Spinning,
        };
    }

    SafetyResult::safe()
}

fn check_wheeled(state: &SensorState) -> SafetyResult {
    if state.battery_mv > 0 && state.battery_mv < SAFETY_WHEELED_MIN_BATTERY_MV {
        return SafetyResult {
            action: SafetyAction::EmergencyStop,
            violation: SafetyViolation::LowBattery,
        };
    }

    if state.cam_dist_front > 0 && state.cam_dist_front < SAFETY_WHEELED_OBSTACLE_MM {
        return SafetyResult {
            action: SafetyAction::EmergencyStop,
            violation: SafetyViolation::ObstacleTooClose,
        };
    }

    if state.imu_valid {
        let tilt = tilt_from_accel(state.accel_mg);
        if tilt > SAFETY_WHEELED_MAX_TILT_CDEG as u32 {
            return SafetyResult {
                action: SafetyAction::EmergencyStop,
                violation: SafetyViolation::ExcessiveTilt,
            };
        }
    }

    // A wheeled robot cannot return to launch, so a breach is an e-stop.
    // `Inside`, `Disabled` and `Unknown` are named so "no position" cannot
    // be read as "checked, and inside."
    #[cfg(feature = "geofence")]
    match geofence_status(state) {
        GeofenceStatus::Outside => {
            return SafetyResult {
                action: SafetyAction::EmergencyStop,
                violation: SafetyViolation::GeofenceViolation,
            };
        }
        GeofenceStatus::Inside | GeofenceStatus::Disabled | GeofenceStatus::Unknown => {}
    }

    SafetyResult::safe()
}

fn check_drone(state: &SensorState) -> SafetyResult {
    // Critical battery outranks a merely low one. Both sit under the common checks.
    if state.battery_mv > 0 && state.battery_mv < SAFETY_DRONE_CRITICAL_BATTERY_MV {
        return SafetyResult {
            action: SafetyAction::LandNow,
            violation: SafetyViolation::CriticalBattery,
        };
    }

    if state.battery_mv > 0 && state.battery_mv < SAFETY_DRONE_LOW_BATTERY_MV {
        return SafetyResult {
            action: SafetyAction::ReturnToLaunch,
            violation: SafetyViolation::LowBattery,
        };
    }

    if state.imu_valid {
        let tilt = tilt_from_accel(state.accel_mg);
        if tilt > SAFETY_DRONE_MAX_TILT_CDEG as u32 {
            return SafetyResult {
                action: SafetyAction::EmergencyStop,
                violation: SafetyViolation::ExcessiveTilt,
            };
        }
    }

    // `Inside`, `Disabled` and `Unknown` are named so "no position" cannot
    // be read as "checked, and inside."
    #[cfg(feature = "geofence")]
    match geofence_status(state) {
        GeofenceStatus::Outside => {
            return SafetyResult {
                action: SafetyAction::ReturnToLaunch,
                violation: SafetyViolation::GeofenceViolation,
            };
        }
        GeofenceStatus::Inside | GeofenceStatus::Disabled | GeofenceStatus::Unknown => {}
    }

    SafetyResult::safe()
}

fn check_humanoid(state: &SensorState) -> SafetyResult {
    if state.battery_mv > 0 && state.battery_mv < SAFETY_HUMANOID_MIN_BATTERY_MV {
        return SafetyResult {
            action: SafetyAction::EmergencyStop,
            violation: SafetyViolation::LowBattery,
        };
    }

    if state.imu_valid {
        let mag = accel_magnitude(state.accel_mg);
        if mag > SAFETY_HUMANOID_FALL_ACCEL_MG {
            return SafetyResult {
                action: SafetyAction::EmergencyStop,
                violation: SafetyViolation::FallDetected,
            };
        }
    }

    SafetyResult::safe()
}

/// Tilt from the accelerometer, centidegrees, integer only.
///
/// Horizontal over vertical. The small-angle approximation overestimates
/// once the robot is well over, which trips the limit early.
fn tilt_from_accel(accel_mg: [i32; 3]) -> u32 {
    let ax = accel_mg[0].unsigned_abs();
    let ay = accel_mg[1].unsigned_abs();
    let az = accel_mg[2].unsigned_abs();

    let horiz_sq = (ax as u64) * (ax as u64) + (ay as u64) * (ay as u64);
    let vert_sq = (az as u64) * (az as u64);

    if vert_sq == 0 {
        return 9000; // 90 degrees, flat on its side
    }

    // atan(horiz/vert) in centidegrees. atan(x) ≈ 57.3 degrees * x for
    // small x. ratio_pct is that ratio times 100. Past the small-angle
    // range this reads high, so the limit trips early.
    let ratio_pct = isqrt(horiz_sq * 10000 / vert_sq);
    let cdeg = (ratio_pct * 573 / 100) as u32;
    cdeg.min(9000) // 90 degrees
}

/// Acceleration magnitude, mg.
fn accel_magnitude(accel_mg: [i32; 3]) -> u32 {
    let ax = accel_mg[0] as i64;
    let ay = accel_mg[1] as i64;
    let az = accel_mg[2] as i64;
    isqrt((ax * ax + ay * ay + az * az) as u64) as u32
}

/// Integer square root, Newton's method.
fn isqrt(n: u64) -> u64 {
    if n <= 1 { return n; }
    let mut x = n;
    let mut y = (x + 1) / 2;
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

// One circular GPS fence. The robot stays within `radius_m` of the centre.
// A breach is `ReturnToLaunch` on a drone and `EmergencyStop` on a wheeled
// robot. `radius_m == 0` disables the fence.
//
// Distance is the equirectangular approximation, without trig. Latitude
// scales at about 111 km per degree. Longitude uses an integer stand-in for
// cos of the centre latitude. Usable within about 50 km of the equator.
//
// `sensor-ahrs` publishes GPS. `SensorBus::snapshot` writes
// `SensorState.gps_*` in micro-degrees and zeroes quality and satellite
// count once a fix is older than `gps_max_age_ns`, so a silent receiver
// reads `Unknown` rather than its last `Inside`. The behavior loop arms
// the fence once per boot, at the first trusted fix ([`geofence_arm_home`],
// radius from Kconfig `GEOFENCE_RADIUS_M`). `geofence_set` has no other
// production caller, so without that arm the fence stays off.
//
// On a breach, L0 turns `EmergencyStop` into `MotorOutput::some(0, 0)`
// (`layers.rs`), [`geofence_breach_latch`] latches the e-stop so the
// actuation gate refuses motor writes until an operator releases it, and
// the caller writes a durable `SAFETY_ESTOP`
// record (`ESTOP_ACTION_GEOFENCE`, detail is metres past the fence). The
// companion's polygon fence (`server.py`) is a separate layer.
//
// Kconfig `GEOFENCE` owns this section. Off, the fence and the checks in
// `safety_check` are not compiled.

#[cfg(feature = "geofence")]
pub use self::geofence::*;

#[cfg(feature = "geofence")]
mod geofence {
use super::*;
use azos_sync::SpinLock;

/// Fence centre and radius. The companion updates it under the lock.
struct GeofenceConfig {
    /// Centre latitude, micro-degrees (degrees × 1_000_000).
    center_lat_udeg: i32,
    /// Centre longitude, micro-degrees.
    center_lon_udeg: i32,
    /// Radius in metres. 0 disables the fence.
    radius_m: u32,
}

impl GeofenceConfig {
    const fn disabled() -> Self {
        GeofenceConfig { center_lat_udeg: 0, center_lon_udeg: 0, radius_m: 0 }
    }
}

static GEOFENCE: SpinLock<GeofenceConfig> = SpinLock::new(GeofenceConfig::disabled());

/// Set the fence. Lat and lon are micro-degrees. A `radius_m` of 0 disables it.
pub fn geofence_set(center_lat_udeg: i32, center_lon_udeg: i32, radius_m: u32) {
    let mut g = GEOFENCE.lock();
    g.center_lat_udeg = center_lat_udeg;
    g.center_lon_udeg = center_lon_udeg;
    g.radius_m        = radius_m;
}

/// Set the radius to zero. The centre is left as it was.
pub fn geofence_disable() {
    GEOFENCE.lock().radius_m = 0;
}

/// What a geofence evaluation established.
///
/// `Inside` and `Outside` are the only variants that mean a real position
/// was checked against a real fence. `Disabled` and `Unknown` are separate
/// so neither can be read as "checked, and inside". A `bool` hides that.
/// `false` would mean both "inside" and "nobody knows".
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GeofenceStatus {
    /// No fence configured (`radius_m == 0`).
    Disabled,
    /// A fence is configured, but there is no position to check it against
    /// (no GPS fix, or too few satellites to trust the fix).
    Unknown,
    /// Position known and within `radius_m` of the centre.
    Inside,
    /// Position known and beyond `radius_m` of the centre.
    Outside,
}

/// Fence against one position, micro-degrees.
///
/// `Disabled` when the fence is off. Otherwise `Inside` or `Outside`. This
/// cannot tell a real fix from an all-zero default, so the caller passes
/// only a position it trusts.
fn geofence_eval(lat_udeg: i32, lon_udeg: i32) -> GeofenceStatus {
    match geofence_offsets(lat_udeg, lon_udeg) {
        None => GeofenceStatus::Disabled,
        Some((dist_sq_m2, radius_m2)) if dist_sq_m2 > radius_m2 => GeofenceStatus::Outside,
        Some(_) => GeofenceStatus::Inside,
    }
}

/// How far the position is from the fence centre and how far the fence
/// reaches, both squared, in m²; `None` when no fence is configured.
///
/// The distance arithmetic lives here alone so that a verdict and the record
/// of the breach that produced it cannot be computed two different ways.
fn geofence_offsets(lat_udeg: i32, lon_udeg: i32) -> Option<(i64, i64)> {
    /// Metres per degree of latitude. Applied as `udeg * this / 1_000_000`.
    const LAT_M_PER_DEG_UDEG: i64 = 111_000;

    let g = GEOFENCE.lock();
    if g.radius_m == 0 { return None; }

    let dlat_udeg = (lat_udeg - g.center_lat_udeg) as i64;
    let dlon_udeg = (lon_udeg - g.center_lon_udeg) as i64;

    // Metres, despite the `_mm` names: udeg * 111_000 / 1_000_000.
    let dlat_mm = dlat_udeg * LAT_M_PER_DEG_UDEG / 1_000_000;

    // cos(centre latitude) in thousandths: `1 - lat_deg²/20000`, clamped to
    // [500, 1000]. Rough, and the floor keeps a high latitude from
    // collapsing the longitude scale to zero.
    let lat_deg_abs = (g.center_lat_udeg.unsigned_abs() / 1_000_000) as i64;
    let cos_factor: i64 = (1000 - (lat_deg_abs * lat_deg_abs / 20000)).clamp(500, 1000);

    let dlon_mm = dlon_udeg * LAT_M_PER_DEG_UDEG * cos_factor / (1_000_000 * 1000);

    // Compare squares, so the check path skips the square root.
    let dist_sq_m2 = dlat_mm * dlat_mm + dlon_mm * dlon_mm;
    let radius_m2  = (g.radius_m as i64) * (g.radius_m as i64);

    Some((dist_sq_m2, radius_m2))
}

/// Metres past the fence, 0 when inside, `None` when no fence is set.
///
/// One integer square root of [`geofence_offsets`]. Saturates at `u32::MAX`,
/// so a nonsense position still records a number. Public so a smoke probe
/// can report the same distance the latch recorded when
/// [`geofence_breach_latch`] returns `None` because the behaviour loop
/// already latched this breach.
pub fn geofence_overshoot_m(lat_udeg: i32, lon_udeg: i32) -> Option<u32> {
    let (dist_sq_m2, radius_m2) = geofence_offsets(lat_udeg, lon_udeg)?;
    let dist = isqrt_u64(dist_sq_m2.max(0) as u64);
    let radius = isqrt_u64(radius_m2.max(0) as u64);
    Some(dist.saturating_sub(radius).min(u32::MAX as u64) as u32)
}

/// Integer square root, rounded down. Bit by bit. This crate runs in the
/// kernel, and the FPU is not ours to use.
const fn isqrt_u64(n: u64) -> u64 {
    let (mut rem, mut root, mut bit) = (n, 0u64, 1u64 << 62);
    while bit > n { bit >>= 2; }
    while bit != 0 {
        if rem >= root + bit {
            rem -= root + bit;
            root = (root >> 1) + bit;
        } else {
            root >>= 1;
        }
        bit >>= 2;
    }
    root
}

/// GGA qualities the fence treats as a measured position: 1 GPS, 2 DGPS,
/// 3 PPS, 4 RTK fixed, 5 RTK float.
///
/// 6 (dead reckoning), 7 (manual) and 8 (simulator) also sit at `>= 1`, and
/// the receiver did not measure them. A manual or simulated fix would stop
/// the machine on a typed number. A drifting dead-reckoned fix would read
/// as inside the fence.
pub const GEOFENCE_FIX_QUALITIES: [u8; 5] = [1, 2, 3, 4, 5];

/// Whether `quality` is a measured GGA fix (`1..=5`), the same set as
/// [`GEOFENCE_FIX_QUALITIES`].
pub const fn geofence_fix_trusted(quality: u8) -> bool {
    matches!(quality, 1..=5)
}
/// Fewest satellites the fence will act on. Four is a 3-D fix plus the
/// receiver clock. The value is Kconfig `GEOFENCE_MIN_SATELLITES`, and the
/// assert below requires at least 4.
pub const GEOFENCE_MIN_SATELLITES: u8 = azos_limits::GEOFENCE_MIN_SATELLITES as u8;
const _: () = assert!(azos_limits::GEOFENCE_MIN_SATELLITES >= 4
    && azos_limits::GEOFENCE_MIN_SATELLITES <= u8::MAX as usize);

/// Where a position comes from. Bit `i` of Kconfig `GEOFENCE_POSITION_SOURCES`
/// and of the topology's `[geofence] position_sources` is source `i`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PositionSource {
    Gnss = 0,
    Uwb = 1,
    Localizer = 2,
    External = 3,
}

impl PositionSource {
    pub const ALL: [PositionSource; 4] =
        [PositionSource::Gnss, PositionSource::Uwb, PositionSource::Localizer, PositionSource::External];

    pub const fn bit(self) -> u32 {
        1 << self as u32
    }
}

/// How the source rates its fix. Only `Good` is evidence for the fence.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FixQuality {
    None,
    Poor,
    Good,
}

/// One position, as one source reported it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PositionFix {
    pub source: PositionSource,
    pub quality: FixQuality,
    /// How old the fix was when it was read.
    pub age_ms: u32,
    pub lat_udeg: i32,
    pub lon_udeg: i32,
}

impl PositionFix {
    /// GNSS fix from a sensor snapshot. `Good` needs a measured quality
    /// ([`GEOFENCE_FIX_QUALITIES`]) and [`GEOFENCE_MIN_SATELLITES`]. The
    /// sensor bus zeroes both on a stale fix, so the age here is 0.
    pub fn of_gnss(state: &SensorState) -> Self {
        let good = geofence_fix_trusted(state.gps_fix) && state.gps_satellites >= GEOFENCE_MIN_SATELLITES;
        PositionFix {
            source: PositionSource::Gnss,
            quality: if good { FixQuality::Good } else if state.gps_fix != 0 { FixQuality::Poor } else { FixQuality::None },
            age_ms: 0,
            lat_udeg: state.gps_lat_udeg,
            lon_udeg: state.gps_lon_udeg,
        }
    }

    /// Trusted source, good fix, and still fresh.
    fn usable(&self, trusted: u32) -> bool {
        trusted & self.source.bit() != 0
            && self.quality == FixQuality::Good
            && self.age_ms as u64 <= azos_limits::GEOFENCE_FIX_MAX_AGE_MS as u64
    }
}

/// Mask from the signed topology's `[geofence] position_sources`, installed
/// at boot. `u32::MAX` when that row is absent, so every build source stays
/// eligible.
static DEPLOYED: AtomicU32 = AtomicU32::new(u32::MAX);

/// Boot installs the topology's `[geofence] position_sources` mask.
pub fn geofence_set_deployed_sources(mask: u32) {
    DEPLOYED.store(mask, Ordering::Release);
}

/// Sources the fence trusts. The build's `GEOFENCE_POSITION_SOURCES`,
/// masked by the topology's `[geofence]` row. With no row, `DEPLOYED` is
/// all-ones and the build's set stands.
pub fn geofence_trusted_sources() -> u32 {
    #[cfg(test)]
    if let Some(m) = *TRUST_FOR_TEST.lock() {
        return m;
    }
    let built = azos_limits::GEOFENCE_POSITION_SOURCES as u32;
    built & DEPLOYED.load(Ordering::Acquire)
}

/// Last fix of each source other than GNSS, which comes from the sensor
/// snapshot, plus the vDSO nanoseconds it was reported at.
static REPORTED: SpinLock<[Option<(PositionFix, u64)>; PositionSource::ALL.len()]> =
    SpinLock::new([None; PositionSource::ALL.len()]);

/// A UWB, localizer or external driver reports a fix. GNSS comes through
/// the sensor bus instead.
pub fn geofence_report_position(fix: PositionFix) {
    let now = azos_time::vdso_ns(azos_time::now());
    REPORTED.lock()[fix.source as usize] = Some((fix, now));
}

/// Drop reported fixes and any test override of the trusted sources.
#[cfg(test)]
pub fn geofence_test_forget_positions() {
    *REPORTED.lock() = [None; PositionSource::ALL.len()];
    *TRUST_FOR_TEST.lock() = None;
}

#[cfg(test)]
static TRUST_FOR_TEST: SpinLock<Option<u32>> = SpinLock::new(None);

/// Pretend the build and the topology agreed on `mask`. Host tests.
#[cfg(test)]
pub fn geofence_test_trust(mask: u32) {
    *TRUST_FOR_TEST.lock() = Some(mask);
}

/// Fixes the fence weighs: the snapshot's GNSS fix, and each other source's
/// last report with age brought up to now.
fn current_fixes(state: &SensorState) -> [Option<PositionFix>; PositionSource::ALL.len()] {
    let now = azos_time::vdso_ns(azos_time::now());
    let mut out = [None; PositionSource::ALL.len()];
    out[0] = Some(PositionFix::of_gnss(state));
    let reported = *REPORTED.lock();
    for (slot, r) in out.iter_mut().zip(reported.iter()).skip(1) {
        *slot = r.map(|(f, at)| {
            let since_ms = now.saturating_sub(at) / 1_000_000;
            PositionFix { age_ms: (f.age_ms as u64).saturating_add(since_ms).min(u32::MAX as u64) as u32, ..f }
        });
    }
    out
}

/// Judge `fixes` against the fence. Any usable fix outside returns
/// `Outside` and that fix. Otherwise one usable fix inside returns `Inside`.
/// A stale fix, a poor fix, or a source the fence does not trust is not
/// evidence, and with nothing else the result is `Unknown`.
pub fn geofence_judge(fixes: &[Option<PositionFix>], trusted: u32) -> (GeofenceStatus, Option<PositionFix>) {
    let mut verdict = GeofenceStatus::Unknown;
    let mut at = None;
    for f in fixes.iter().flatten() {
        let usable = if cfg!(feature = "geofence-any-fix-canary") { trusted & f.source.bit() != 0 } else { f.usable(trusted) };
        if !usable {
            continue;
        }
        match geofence_eval(f.lat_udeg, f.lon_udeg) {
            GeofenceStatus::Disabled => return (GeofenceStatus::Disabled, None),
            GeofenceStatus::Outside => return (GeofenceStatus::Outside, Some(*f)),
            GeofenceStatus::Inside if verdict == GeofenceStatus::Unknown => {
                verdict = GeofenceStatus::Inside;
                at = Some(*f);
            }
            _ => {}
        }
    }
    (verdict, at)
}

/// [`geofence_judge`] over the snapshot's GNSS fix and the last fix each
/// other source reported. GNSS alone is `Unknown` when the quality is
/// outside [`GEOFENCE_FIX_QUALITIES`], fewer than
/// [`GEOFENCE_MIN_SATELLITES`] are in use, or the fix is stale.
/// `SensorBus::snapshot` zeroes quality and satellite count on a stale fix.
pub fn geofence_status(state: &SensorState) -> GeofenceStatus {
    geofence_judge(&current_fixes(state), geofence_trusted_sources()).0
}

/// Latch the e-stop on a fence breach, once per breach.
///
/// A breach that only commands (0, 0) for one tick lets L1-L3 drive again
/// the moment the reading is no longer `Outside`. A stale fix reads as
/// `Unknown` and would do that, with nothing recorded and nobody asked.
/// The machine holds until an operator clears the latch, like every other
/// stop source.
///
/// The edge goes through [`Held::Geofence`]. Going outside latches, or arms
/// a latch another source already holds, once, however many ticks it stays
/// out. Only a position inside the fence, or no fence, ends the breach.
/// `Unknown` is not evidence the machine came back, so it neither ends a
/// breach nor starts one. A good fresh fix inside the fence, from any
/// trusted source, ends it.
///
/// `Some(overshoot_m)` on the tick the breach latches, for the caller's
/// `SAFETY_ESTOP` detail. `None` on later ticks, so a long breach writes
/// one record.
pub fn geofence_breach_latch(state: &SensorState) -> Option<u32> {
    let (status, fix) = geofence_judge(&current_fixes(state), geofence_trusted_sources());
    let outside = match status {
        GeofenceStatus::Outside => true,
        GeofenceStatus::Inside | GeofenceStatus::Disabled => false,
        GeofenceStatus::Unknown => return None,
    };
    let overshoot_m = match fix {
        Some(f) if outside => geofence_overshoot_m(f.lat_udeg, f.lon_udeg).unwrap_or(0),
        _ => 0,
    };
    // Latching without stopping leaves a running pump and an armed ESC.
    #[cfg(feature = "geofence-latch-only-canary")]
    return Held::Geofence.fires(outside).then(|| { estop_activate(); overshoot_m });
    #[cfg(not(feature = "geofence-latch-only-canary"))]
    Held::Geofence.stop(outside, overshoot_m)?.then_some(overshoot_m)
}

/// A fence is configured. Radius is not zero.
pub fn geofence_armed() -> bool {
    GEOFENCE.lock().radius_m != 0
}

/// The boot's home arm has been decided, whether or not it armed. An
/// operator [`geofence_disable`] after that stays disabled.
static HOME_ARM_DONE: AtomicBool = AtomicBool::new(false);

/// Arm the fence on the boot's first trusted fix, radius Kconfig
/// `GEOFENCE_RADIUS_M`. This is the production caller of [`geofence_set`].
/// The behavior loop calls it every tick and it acts once.
///
/// `Some((lat_udeg, lon_udeg, radius_m))` on the tick it arms, so the caller
/// can report it. `None` before a trusted fix (a measured quality and
/// [`GEOFENCE_MIN_SATELLITES`], same rule as [`geofence_status`]), after the
/// arm, and when something configured the fence first. That configuration
/// stands, and the home arm is then spent.
pub fn geofence_arm_home(state: &SensorState) -> Option<(i32, i32, u32)> {
    if HOME_ARM_DONE.load(Ordering::Acquire) { return None; }
    if geofence_trusted_sources() & PositionSource::Gnss.bit() == 0 { return None; }
    if !(geofence_fix_trusted(state.gps_fix)
         && state.gps_satellites >= GEOFENCE_MIN_SATELLITES) {
        return None;
    }
    if HOME_ARM_DONE.swap(true, Ordering::AcqRel) { return None; }
    if geofence_armed() { return None; }
    let radius = azos_limits::GEOFENCE_RADIUS_M as u32;
    geofence_set(state.gps_lat_udeg, state.gps_lon_udeg, radius);
    Some((state.gps_lat_udeg, state.gps_lon_udeg, radius))
}

/// Forget the boot's home arm, clear the fence, and drop reported fixes.
#[cfg(test)]
pub fn geofence_test_reset() {
    HOME_ARM_DONE.store(false, Ordering::Release);
    geofence_disable();
    geofence_test_forget_positions();
}
} // mod geofence
