// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Integer only, values × 1000. NED position (mm), velocity (mm/s), attitude (centi-degrees). Down is positive, so height above the origin is negative Z.
//! `P` is diagonal. Cross terms are dropped to save RAM, so each state is its own scalar filter.

use azos_rings::{Log, Writer};
use azos_sync::SpinLock;

pub const EKF_SCALE: i64 = 1_000;

/// Position process noise, mm² per step, × [`EKF_SCALE`].
const Q_POS: i64 = 100 * EKF_SCALE;
/// Velocity process noise, (mm/s)² per step, × [`EKF_SCALE`].
const Q_VEL: i64 = 500 * EKF_SCALE;
/// Attitude process noise, centi-degree² per step, × [`EKF_SCALE`].
const Q_ATT: i64 = 10 * EKF_SCALE;

/// GPS position variance. 1 m standard deviation, × [`EKF_SCALE`].
const R_GPS_POS: i64 = 1_000_000 * EKF_SCALE;
/// GPS velocity variance. 200 mm/s standard deviation, × [`EKF_SCALE`].
const R_GPS_VEL: i64 = 40_000 * EKF_SCALE;
/// Barometer variance. 100 mm standard deviation, × [`EKF_SCALE`].
const R_BARO:    i64 = 10_000 * EKF_SCALE;
/// Optical-flow velocity variance. About 70 mm/s standard deviation, × [`EKF_SCALE`].
const R_FLOW:    i64 = 5_000 * EKF_SCALE;

const GRAVITY_MMSQ: i64 = 9_810;

#[derive(Clone, Copy, Default)]
pub struct EkfState {
    pub pos: [i64; 3],
    pub vel: [i64; 3],
    pub att: [i64; 3],
    pub cov: [i64; 9],
    pub valid: bool,
}

/// Latest estimate, one-slot log. Readers copy it with no lock. Every write goes through [`ekf_apply`].
static EKF: Log<EkfState, 1> = Log::new(EkfState {
    pos: [0;3], vel: [0;3], att: [0;3], cov: [EKF_SCALE; 9], valid: false,
});

/// Only writer, created on the first update. The hold serializes the publish and masks preemption until it drops.
static EKF_TX: SpinLock<Option<Writer<'static, EkfState, 1>>> = SpinLock::new(None);

fn ekf_apply(f: impl FnOnce(&mut EkfState)) {
    let mut tx = EKF_TX.lock();
    let w = tx.get_or_insert_with(|| EKF.writer().expect("EKF: second writer"));
    let mut s = EKF.latest().1;
    f(&mut s);
    w.publish(s);
}

/// `init_alt_mm` is MSL altitude at takeoff.
pub fn ekf_init(init_alt_mm: i64) {
    ekf_apply(|s| {
        *s = EkfState {
            pos: [0, 0, -init_alt_mm],  // NED down is the negation of altitude
            vel: [0, 0, 0],
            att: [0, 0, 0],
            cov: [EKF_SCALE * 1000; 9], // wide on purpose, so the first fixes can move the state
            valid: true,
        };
    });
}

pub fn ekf_predict(dt_ms: u32, accel_mg: [i32; 3], gyro_mdps: [i32; 3]) {
    if !ekf_valid() { return; }
    ekf_apply(|s| {
        let dt = dt_ms as i64;

        // mdps * ms / 1e5 = centi-degrees. Straight Euler on the gyro.
        s.att[0] += gyro_mdps[0] as i64 * dt / 100_000;
        s.att[1] += gyro_mdps[1] as i64 * dt / 100_000;
        s.att[2] += gyro_mdps[2] as i64 * dt / 100_000;
        // Yaw lives in [0, 36000) centi-degrees.
        while s.att[2] >= 36_000 { s.att[2] -= 36_000; }
        while s.att[2] < 0       { s.att[2] += 36_000; }

        // Body to NED for small roll and pitch (under about 30°). Tilt coupling is ignored.
        let ax_mmsq = accel_mg[0] as i64 * GRAVITY_MMSQ / 1000; // milli-g to mm/s²
        let ay_mmsq = accel_mg[1] as i64 * GRAVITY_MMSQ / 1000;
        let az_mmsq = accel_mg[2] as i64 * GRAVITY_MMSQ / 1000 - GRAVITY_MMSQ;

        s.vel[0] += ax_mmsq * dt / 1000;
        s.vel[1] += ay_mmsq * dt / 1000;
        s.vel[2] += az_mmsq * dt / 1000;

        s.pos[0] += s.vel[0] * dt / 1000;
        s.pos[1] += s.vel[1] * dt / 1000;
        s.pos[2] += s.vel[2] * dt / 1000;

        s.cov[0] += Q_POS; s.cov[1] += Q_POS; s.cov[2] += Q_POS;
        s.cov[3] += Q_VEL; s.cov[4] += Q_VEL; s.cov[5] += Q_VEL;
        s.cov[6] += Q_ATT; s.cov[7] += Q_ATT; s.cov[8] += Q_ATT;
    });
}

/// H = 1. Covariance stays at least [`EKF_SCALE`], so a perfect fix cannot freeze the state.
fn scalar_update(x: i64, p: i64, z: i64, r: i64) -> (i64, i64) {
    let y = z - x;
    let s = p + r;
    if s == 0 { return (x, p); }
    // Gain in thousandths. An integer p/s truncates to zero, and p*y can overflow.
    let k_scaled = p * 1000 / s;
    let x_new = x + k_scaled * y / 1000;
    let p_new = p - k_scaled * p / 1000;
    (x_new, p_new.max(EKF_SCALE))
}

/// GPS fix relative to the origin. Position in mm, horizontal velocity in mm/s.
pub fn ekf_update_gps(
    north_mm: i64, east_mm: i64, down_mm: i64,
    vel_n_mms: i64, vel_e_mms: i64,
) {
    if !ekf_valid() { return; }
    ekf_apply(|s| {        (s.pos[0], s.cov[0]) = scalar_update(s.pos[0], s.cov[0], north_mm, R_GPS_POS);
        (s.pos[1], s.cov[1]) = scalar_update(s.pos[1], s.cov[1], east_mm,  R_GPS_POS);
        (s.pos[2], s.cov[2]) = scalar_update(s.pos[2], s.cov[2], down_mm,  R_GPS_POS);
        (s.vel[0], s.cov[3]) = scalar_update(s.vel[0], s.cov[3], vel_n_mms, R_GPS_VEL);
        (s.vel[1], s.cov[4]) = scalar_update(s.vel[1], s.cov[4], vel_e_mms, R_GPS_VEL);
    });
}

/// Barometer altitude, mm, positive up. The filter stores down, so the sign flips.
pub fn ekf_update_baro(alt_mm: i64) {
    if !ekf_valid() { return; }
    let down_mm = -alt_mm;
    ekf_apply(|s| {        (s.pos[2], s.cov[2]) = scalar_update(s.pos[2], s.cov[2], down_mm, R_BARO);
    });
}

pub fn ekf_update_flow(vel_n_mms: i64, vel_e_mms: i64) {
    if !ekf_valid() { return; }
    ekf_apply(|s| {        (s.vel[0], s.cov[3]) = scalar_update(s.vel[0], s.cov[3], vel_n_mms, R_FLOW);
        (s.vel[1], s.cov[4]) = scalar_update(s.vel[1], s.cov[4], vel_e_mms, R_FLOW);
    });
}

pub fn ekf_state() -> EkfState { EKF.latest().1 }

pub fn ekf_altitude_mm() -> i64 { -EKF.latest().1.pos[2] }

pub fn ekf_position_ne() -> (i64, i64) {
    let s = EKF.latest().1;
    (s.pos[0], s.pos[1])
}

pub fn ekf_velocity_ned() -> [i64; 3] { EKF.latest().1.vel }

/// True once [`ekf_init`] has published. Slot 0 is the uninitialized entry, so this checks the head, not `EkfState::valid`.
pub fn ekf_valid() -> bool { EKF.head() > 0 }
