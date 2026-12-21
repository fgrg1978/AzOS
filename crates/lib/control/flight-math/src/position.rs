// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Outer position loop for multirotors.
//!
//! `FlightMode::PosHold` and `Auto` turn a position setpoint into the
//! roll/pitch the attitude controller already tracks. The kernel `flight`
//! crate still forwards server-supplied attitude targets, so the loop lives
//! here: pure, and host-testable.
//!
//! NED, integer fixed-point. Position error (P) sets a velocity, clamped so
//! a far target cannot demand an unflyable speed. Velocity error (PI) sets
//! acceleration. The integral cancels a steady disturbance such as wind
//! without its own estimator. [`crate::wind`] feed-forward only brings that
//! correction in sooner. Tilt is `a = g·sin(θ)` after NED acceleration
//! rotates into body forward/right.
//!
//! Signs match [`crate::wind`]: positive `pitch_cdeg` accelerates forward,
//! positive `roll_cdeg` accelerates right.
//!
//! Only the two velocity-loop integrators are stored. Every input is an
//! argument of [`PositionController::update`]. No global reads.

use crate::wind::{accel_to_tilt_cdeg, ned_horizontal_to_body, GRAVITY_MMSS};

// NUM/DEN gain pairs keep the arithmetic in integers.

/// Position-to-velocity P, mm to mm/s.
/// About a 2 s approach, low enough that a step does not overshoot.
pub const POS_VEL_P_NUM: i32 = 1;
pub const POS_VEL_P_DEN: i32 = 2;

/// Velocity-to-acceleration P, mm/s to mm/s².
pub const VEL_ACC_P_NUM: i32 = 2;
pub const VEL_ACC_P_DEN: i32 = 1;

/// Velocity-to-acceleration I. The integral is `vel_err · dt` in mm.
/// Kept small so a steady disturbance dies away without oscillating.
pub const VEL_ACC_I_NUM: i32 = 1;
pub const VEL_ACC_I_DEN: i32 = 4;


/// Commanded horizontal speed cap, mm/s (5 m/s cruise).
pub const MAX_VEL_MMS: i32 = 5_000;

/// Commanded horizontal acceleration cap, mm/s² (half a g).
pub const MAX_ACC_MMSS: i32 = GRAVITY_MMSS / 2;

/// Per-axis tilt cap for this loop, cdeg (25°).
pub const POS_TILT_MAX_CDEG: i32 = 2_500;

/// Integrator clamp, mm. Caps how hard the velocity-loop I term can push.
pub const VEL_I_MAX: i32 = MAX_ACC_MMSS * VEL_ACC_I_DEN / VEL_ACC_I_NUM;


/// Cascaded horizontal position controller. Returns tilt in cdeg.
#[derive(Clone, Copy, Default)]
pub struct PositionController {
    /// North integrator, mm (velocity error summed over seconds).
    vel_i_n: i32,
    /// East integrator, mm.
    vel_i_e: i32,
}

/// Const-friendly clamp. Keeps `std::cmp` out of this `no_std` crate.
fn clamp_i32(v: i32, lo: i32, hi: i32) -> i32 {
    if v < lo {
        lo
    } else if v > hi {
        hi
    } else {
        v
    }
}

impl PositionController {
    pub const fn new() -> Self {
        PositionController { vel_i_n: 0, vel_i_e: 0 }
    }

    /// Roll/pitch target (cdeg) toward `target_pos_ne`.
    ///
    /// Positions are NED, mm. `current_vel_ne` is mm/s. `yaw_cdeg` is the
    /// heading for the NED-to-body rotation. `wind_ff_cdeg` is an optional
    /// `(roll, pitch)` bias in cdeg, for example from
    /// [`crate::wind::WindEstimator::tilt_bias_cdeg`]; `(0, 0)` leaves the
    /// bias off. Added to the feedback tilt, then clamped.
    ///
    /// Returns `(roll_cdeg, pitch_cdeg)`.
    pub fn update(
        &mut self,
        target_pos_ne: (i32, i32),
        current_pos_ne: (i32, i32),
        current_vel_ne: (i32, i32),
        yaw_cdeg: i32,
        wind_ff_cdeg: (i32, i32),
        dt_ms: u32,
    ) -> (i32, i32) {
        if dt_ms == 0 {
            return (0, 0);
        }
        let accel_n = self.axis_accel(
            target_pos_ne.0 - current_pos_ne.0,
            current_vel_ne.0,
            dt_ms,
            Axis::North,
        );
        let accel_e = self.axis_accel(
            target_pos_ne.1 - current_pos_ne.1,
            current_vel_ne.1,
            dt_ms,
            Axis::East,
        );

        let (fwd, right) = ned_horizontal_to_body(accel_n, accel_e, yaw_cdeg);
        let pitch = clamp_i32(
            accel_to_tilt_cdeg(fwd) + wind_ff_cdeg.1,
            -POS_TILT_MAX_CDEG,
            POS_TILT_MAX_CDEG,
        );
        let roll = clamp_i32(
            accel_to_tilt_cdeg(right) + wind_ff_cdeg.0,
            -POS_TILT_MAX_CDEG,
            POS_TILT_MAX_CDEG,
        );
        (roll, pitch)
    }

    fn axis_accel(&mut self, pos_err: i32, vel: i32, dt_ms: u32, axis: Axis) -> i32 {
        let vel_sp = clamp_i32(
            (pos_err as i64 * POS_VEL_P_NUM as i64 / POS_VEL_P_DEN as i64) as i32,
            -MAX_VEL_MMS,
            MAX_VEL_MMS,
        );
        let vel_err = vel_sp - vel;

        // `vel_err * dt` in mm; dt arrives in ms. The clamp stops integrator windup.
        let integ = match axis {
            Axis::North => &mut self.vel_i_n,
            Axis::East => &mut self.vel_i_e,
        };
        *integ = clamp_i32(
            *integ + (vel_err as i64 * dt_ms as i64 / 1_000) as i32,
            -VEL_I_MAX,
            VEL_I_MAX,
        );

        let acc_p = (vel_err as i64 * VEL_ACC_P_NUM as i64 / VEL_ACC_P_DEN as i64) as i32;
        let acc_i = (*integ as i64 * VEL_ACC_I_NUM as i64 / VEL_ACC_I_DEN as i64) as i32;
        clamp_i32(acc_p + acc_i, -MAX_ACC_MMSS, MAX_ACC_MMSS)
    }

    /// Zero the integrators on disarm or a mode change so old windup does not carry over.
    pub fn reset(&mut self) {
        *self = PositionController::new();
    }
}

#[derive(Clone, Copy)]
enum Axis {
    North,
    East,
}
