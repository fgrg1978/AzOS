// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Quadrotor plant for closed-loop tests with no airframe attached.
//!
//! Motor commands lag, thrust is the sum of squared outputs, and drag
//! opposes horizontal speed. The accelerometer reads specific force.
//! Tilt is ignored, so thrust stays on the NED Z axis. Units are mm,
//! mm/s, and centi-degrees.

/// Vehicle mass in grams. Half a kilogram, a typical 5" quad.
pub const SITL_MASS_G: i32 = 500;
/// Peak thrust of one motor, in milli-newtons.
pub const SITL_MAX_THRUST_MN: i32 = 300;
/// Drag coefficient × 1000, picked by hand for this plant.
pub const SITL_DRAG_COEFF: i32 = 50;
/// Motor lag time constant, in milliseconds.
pub const SITL_MOTOR_TC_MS: i32 = 30;
/// Gravity, mm/s².
const SITL_G: i32 = 9_810;

/// Simulated vehicle state.
#[derive(Clone, Copy, Default)]
pub struct SitlState {
    /// NED position, mm.
    pub pos: [i32; 3],
    /// NED velocity, mm/s.
    pub vel: [i32; 3],
    /// Roll, pitch, yaw, centi-degrees.
    pub att: [i32; 3],
    /// Roll, pitch, yaw rates, milli-degrees per second.
    pub rates: [i32; 3],
    /// Motor outputs after the lag, 0..=1000.
    pub motor_actual: [i16; 4],
}

/// IMU sample as the flight controller would read it.
#[derive(Clone, Copy, Default)]
pub struct SitlImu {
    /// Specific force, milli-g, body frame.
    pub accel_mg:  [i32; 3],
    /// Angular rate, milli-degrees per second, body frame.
    pub gyro_mdps: [i32; 3],
}

use azos_sync::SpinLock;

static SITL: SpinLock<SitlState> = SpinLock::new(SitlState {
    pos:          [0; 3],
    vel:          [0; 3],
    att:          [0; 3],
    rates:        [0; 3],
    motor_actual: [0; 4],
});

/// Park the plant at `start_pos_mm` (NED, mm) with zero speed and attitude.
pub fn sitl_reset(start_pos_mm: [i32; 3]) {
    let mut s = SITL.lock();
    *s = SitlState {
        pos:          start_pos_mm,
        vel:          [0; 3],
        att:          [0; 3],
        rates:        [0; 3],
        motor_actual: [0; 4],
    };
}

/// Step the plant `dt_ms` milliseconds.
///
/// `motors` is the commanded output, 0..=1000. Returns the IMU sample for the step.
pub fn sitl_step(dt_ms: u32, motors: &[u16; 4]) -> SitlImu {
    let mut s = SITL.lock();
    let dt = dt_ms as i32;

    for i in 0..4 {
        let cmd = motors[i] as i32;
        let actual = s.motor_actual[i] as i32;
        // First-order lag toward the command.
        let delta = (cmd - actual) * dt / SITL_MOTOR_TC_MS;
        s.motor_actual[i] = (actual + delta).clamp(0, 1000) as i16;
    }

    // Thrust goes as motor². Command 0..=1000 is normalized by 1_000_000.
    let mut total_thrust_mn: i64 = 0;
    for &m in &s.motor_actual {
        let m = m as i64;
        total_thrust_mn += m * m * SITL_MAX_THRUST_MN as i64 / 1_000_000;
    }

    // NED Z is down, so gravity adds and thrust subtracts. Roll and pitch
    // are left out. A tilted quad still thrusts straight up.
    let gravity_force = SITL_MASS_G as i64 * SITL_G as i64 / 1_000; // mN
    let net_z_mn = gravity_force - total_thrust_mn;

    // Milli-newtons on a mass in grams. ×1000 lands on mm/s².
    let acc_z = net_z_mn * 1_000 / SITL_MASS_G as i64;

    let drag_n = -s.vel[0] as i64 * SITL_DRAG_COEFF as i64 / 1_000;
    let drag_e = -s.vel[1] as i64 * SITL_DRAG_COEFF as i64 / 1_000;

    let acc_n = drag_n * 1_000 / SITL_MASS_G as i64;
    let acc_e = drag_e * 1_000 / SITL_MASS_G as i64;
    s.vel[0] += (acc_n * dt as i64 / 1_000) as i32;
    s.vel[1] += (acc_e * dt as i64 / 1_000) as i32;
    s.vel[2] += (acc_z * dt as i64 / 1_000) as i32;

    s.pos[0] += s.vel[0] * dt / 1_000;
    s.pos[1] += s.vel[1] * dt / 1_000;
    s.pos[2] += s.vel[2] * dt / 1_000;

    // Positive Z is down. Don't sink through the ground, and drop downward speed on contact.
    if s.pos[2] > 0 {
        s.pos[2] = 0;
        if s.vel[2] > 0 { s.vel[2] = 0; }
    }

    // Specific force in the body frame. Level hover reads about -1 g on Z.
    let body_acc_z = acc_z - SITL_G as i64;
    let imu = SitlImu {
        accel_mg:  [
            (acc_n * 1_000 / SITL_G as i64) as i32,
            (acc_e * 1_000 / SITL_G as i64) as i32,
            (body_acc_z * 1_000 / SITL_G as i64) as i32,
        ],
        gyro_mdps: s.rates,
    };
    imu
}

/// NED position, mm.
pub fn sitl_position() -> [i32; 3] { SITL.lock().pos }

/// NED velocity, mm/s.
pub fn sitl_velocity() -> [i32; 3] { SITL.lock().vel }

/// Height above the ground, mm. NED Z points down, so this negates it.
pub fn sitl_altitude_mm() -> i32 { -SITL.lock().pos[2] }

/// Copy of the plant state.
pub fn sitl_state() -> SitlState { *SITL.lock() }
