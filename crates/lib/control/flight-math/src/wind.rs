// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Wind and other slow horizontal disturbances on a multirotor.
//!
//! Estimates the steady horizontal acceleration the commanded tilt does not
//! explain, and turns that into a feed-forward tilt bias.
//!
//! A settled position loop drives ground velocity and position error to zero
//! even in a constant wind, so those errors stop carrying the wind. The
//! acceleration residual still does: measured minus commanded. In steady
//! flight that residual is the drag (same approach as PX4 and ArduPilot).
//! A first-order low-pass runs over it.
//!
//! Frames match `ekf.rs`. NED is north/east/down; the horizontal pair is
//! `(north, east)`. Body X is forward, Y is right, Z is down. Acceleration
//! is mm/s², angles are centi-degrees. Positive `pitch_cdeg` accelerates
//! forward, positive `roll_cdeg` accelerates right, as in `rc_to_target`.
//!
//! [`WindEstimator`] stores only the filtered estimate. Every input is an
//! argument of [`WindEstimator::update`]. It does not read the EKF or the
//! attitude channel.

use crate::trig::{cos1000, sin1000, TRIG_SCALE};


/// Gravity, mm/s² (9.81 m/s²). Same value as `ekf::GRAVITY_MMSQ`.
pub const GRAVITY_MMSS: i32 = 9_810;

/// Time constant of the residual low-pass, ms.
///
/// Wind moves slowly next to the attitude loop. Two seconds drops a gust
/// and IMU noise, and still follows a wind that holds.
pub const WIND_FILTER_TAU_MS: i32 = 2_000;

/// Per-axis cap on estimated wind acceleration, mm/s².
///
/// Half a g. Above that the residual is a manoeuvre or a bad sensor, not wind.
pub const WIND_ACC_MAX_MMSS: i32 = GRAVITY_MMSS / 2;

/// Centi-degrees per radian (≈ 18000/π), for the small-angle accel-to-tilt map.
pub const RAD_TO_CDEG: i32 = 5_730;

/// Per-axis cap on the feed-forward tilt bias, cdeg.
///
/// 15°. Strong wind rarely needs more, and the bias should not
/// have more authority than that.
pub const TILT_BIAS_MAX_CDEG: i32 = 1_500;


/// Horizontal acceleration (mm/s², NED) from a commanded tilt.
///
/// Small-angle: tilt θ accelerates the craft by `g·sin(θ)` along the lean.
/// Body forward/right is then yawed into NED.
pub fn commanded_accel_ned(roll_cdeg: i32, pitch_cdeg: i32, yaw_cdeg: i32) -> (i32, i32) {
    let a_fwd = GRAVITY_MMSS * sin1000(pitch_cdeg) / TRIG_SCALE;
    let a_right = GRAVITY_MMSS * sin1000(roll_cdeg) / TRIG_SCALE;
    body_horizontal_to_ned(a_fwd, a_right, yaw_cdeg)
}

/// Yaw a body `(forward, right)` vector into NED. Pitch and roll are not in this rotation.
pub fn body_horizontal_to_ned(fwd: i32, right: i32, yaw_cdeg: i32) -> (i32, i32) {
    let c = cos1000(yaw_cdeg);
    let s = sin1000(yaw_cdeg);
    let n = (fwd * c - right * s) / TRIG_SCALE;
    let e = (fwd * s + right * c) / TRIG_SCALE;
    (n, e)
}

/// Inverse of [`body_horizontal_to_ned`]: NED `(north, east)` back into body `(forward, right)`.
pub fn ned_horizontal_to_body(n: i32, e: i32, yaw_cdeg: i32) -> (i32, i32) {
    let c = cos1000(yaw_cdeg);
    let s = sin1000(yaw_cdeg);
    let fwd = (n * c + e * s) / TRIG_SCALE;
    let right = (-n * s + e * c) / TRIG_SCALE;
    (fwd, right)
}

/// Tilt (cdeg) for this horizontal acceleration (mm/s²).
///
/// Small-angle inverse of `a = g·sin(θ)`, so `θ ≈ a/g` radians. Clamped to
/// [`TILT_BIAS_MAX_CDEG`].
pub fn accel_to_tilt_cdeg(accel_mmss: i32) -> i32 {
    let cdeg = accel_mmss * RAD_TO_CDEG / GRAVITY_MMSS;
    cdeg.clamp(-TILT_BIAS_MAX_CDEG, TILT_BIAS_MAX_CDEG)
}


/// First-order low-pass of horizontal wind acceleration, NED.
#[derive(Clone, Copy, Default)]
pub struct WindEstimator {
    /// North, mm/s², after the low-pass.
    wind_acc_n: i32,
    /// East, mm/s², after the low-pass.
    wind_acc_e: i32,
    /// True once the first sample has been stored.
    initialized: bool,
}

impl WindEstimator {
    pub const fn new() -> Self {
        WindEstimator { wind_acc_n: 0, wind_acc_e: 0, initialized: false }
    }

    /// Low-pass one wind residual into the estimate.
    ///
    /// `meas_acc_n/e` is measured horizontal acceleration in NED, mm/s²:
    /// differentiated EKF velocity, or IMU specific force rotated into NED.
    /// `cmd_acc_n/e` is the acceleration the commanded tilt should produce
    /// ([`commanded_accel_ned`]). `dt_ms` is the time since the previous call.
    pub fn update(
        &mut self,
        meas_acc_n: i32,
        meas_acc_e: i32,
        cmd_acc_n: i32,
        cmd_acc_e: i32,
        dt_ms: u32,
    ) {
        if dt_ms == 0 {
            return;
        }
        let residual_n = meas_acc_n - cmd_acc_n;
        let residual_e = meas_acc_e - cmd_acc_e;

        if !self.initialized {
            // First sample is stored raw. Filtering up from zero would burn several τ.
            self.wind_acc_n = residual_n;
            self.wind_acc_e = residual_e;
            self.initialized = true;
        } else {
            // α = dt/τ, capped at 1. Multiply by dt before dividing by τ.
            // The other order rounds a short step to zero in integer math.
            let alpha_num = (dt_ms as i32).min(WIND_FILTER_TAU_MS);
            self.wind_acc_n += (residual_n - self.wind_acc_n) * alpha_num / WIND_FILTER_TAU_MS;
            self.wind_acc_e += (residual_e - self.wind_acc_e) * alpha_num / WIND_FILTER_TAU_MS;
        }

        self.wind_acc_n = self.wind_acc_n.clamp(-WIND_ACC_MAX_MMSS, WIND_ACC_MAX_MMSS);
        self.wind_acc_e = self.wind_acc_e.clamp(-WIND_ACC_MAX_MMSS, WIND_ACC_MAX_MMSS);
    }

    /// Filtered wind acceleration `(north, east)`, mm/s².
    pub fn wind_accel_ne(&self) -> (i32, i32) {
        (self.wind_acc_n, self.wind_acc_e)
    }

    /// Feed-forward `(roll_cdeg, pitch_cdeg)` opposing the estimated wind.
    ///
    /// The estimate is negated so the craft tilts into the wind. Forward
    /// maps to pitch and right maps to roll after the NED-to-body rotation.
    pub fn tilt_bias_cdeg(&self, yaw_cdeg: i32) -> (i32, i32) {
        let (fwd, right) = ned_horizontal_to_body(-self.wind_acc_n, -self.wind_acc_e, yaw_cdeg);
        let pitch = accel_to_tilt_cdeg(fwd);
        let roll = accel_to_tilt_cdeg(right);
        (roll, pitch)
    }

    /// Drop the estimate on disarm or a mode change. The next sample starts the filter again.
    pub fn reset(&mut self) {
        *self = WindEstimator::new();
    }
}

// Host tests live in `tests/host/flight-math-tests`.
