// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One pass of the attitude loops and the mixer. Names no external crate, so a host test can `#[path]` it.

use super::mixer::{mix, mix_within, FrameType, MixerOutput};
use super::pid::FlightPid;

/// The airframe flown.
pub const FRAME: FrameType = FrameType::QuadX;

/// What is asked of the airframe.
#[derive(Clone, Copy)]
pub struct Ask {
    /// Roll to the right and pitch forward, centi-degrees.
    pub lean_cdeg: [i32; 2],
    /// To the right.
    pub yaw_rate_mdps: i32,
    /// 0..=1000.
    pub throttle: u16,
    /// The corrections never add lift to `throttle` ([`mix_within`]). Without it a large one does, and at a low throttle the vehicle may climb.
    pub keep_thrust: bool,
}

/// What the airframe does, as the IMU says: x to the nose, y to the left, z up, each rate by the right-hand rule. `None` is too old to steer by.
#[derive(Clone, Copy)]
pub struct Held {
    /// Roll to the right and pitch forward.
    pub lean_cdeg: Option<[i32; 2]>,
    /// Roll to the right, pitch forward, yaw to the left.
    pub gyro_mdps: Option<[i32; 3]>,
}

/// `floor` is the least command a motor gets, `dt_us` the time since the last pass.
/// Without the lean the rates are held at zero, which keeps the lean where it was. Without the rates every motor turns alike: a correction from an old sample turns the vehicle over.
pub fn steer(pid: &mut FlightPid, frame: FrameType, floor: u16, ask: Ask, held: Held, dt_us: u32) -> MixerOutput {
    let throttle = ask.throttle as i32;
    let Some(gyro) = held.gyro_mdps else {
        pid.reset();
        return mix(frame, floor, throttle, 0, 0, 0);
    };
    let mut level = |axis: usize| match held.lean_cdeg {
        Some(lean) => pid.update_axis(ask.lean_cdeg[axis] - lean[axis], gyro[axis], axis, dt_us),
        None => {
            pid.angle_pid[axis].reset();
            pid.rate_pid[axis].update(gyro[axis].saturating_neg(), dt_us)
        }
    };
    let (roll, forward) = (level(0), level(1));
    // The IMU counts a turn to the left as positive, and the mixer one to the right.
    let yaw_error = (ask.yaw_rate_mdps as i64 + gyro[2] as i64).clamp(i32::MIN as i64, i32::MAX as i64) as i32;
    let yaw = pid.rate_pid[2].update(yaw_error, dt_us);
    let mix = if ask.keep_thrust { mix_within } else { mix };
    mix(frame, floor, throttle, roll, -forward, yaw)
}
