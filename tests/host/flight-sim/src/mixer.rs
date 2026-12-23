// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Integer mirror of `mix` in `flight/src/mixer.rs`, with a floor of 0. Throttle range is 0-1000.

pub const MAX_MOTORS: usize = 8;
/// Full throttle (100.0 %).
pub const THROTTLE_MAX: u16 = 1000;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum FrameType {
    QuadX,
    QuadPlus,
    Hex,
    Octo,
    Tri,
    Y6,
    HexX,
    Coax,
}

#[derive(Clone, Copy, Debug)]
pub struct MixerOutput {
    pub motors: [u16; MAX_MOTORS],
    pub count:  u8,
}

impl MixerOutput {
    pub const fn new() -> Self {
        MixerOutput { motors: [0; MAX_MOTORS], count: 0 }
    }
}

fn clamp_throttle(v: i32) -> u16 {
    if v <= 0 { 0 }
    else if v >= THROTTLE_MAX as i32 { THROTTLE_MAX }
    else { v as u16 }
}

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
            out.motors[0] = clamp_throttle(throttle - roll + pitch - yaw);
            out.motors[1] = clamp_throttle(throttle + roll + pitch + yaw);
            out.motors[2] = clamp_throttle(throttle + roll - pitch - yaw);
            out.motors[3] = clamp_throttle(throttle - roll - pitch + yaw);
        }
        FrameType::QuadPlus => {
            out.count = 4;
            out.motors[0] = clamp_throttle(throttle + pitch - yaw);
            out.motors[1] = clamp_throttle(throttle + roll  + yaw);
            out.motors[2] = clamp_throttle(throttle - roll  + yaw);
            out.motors[3] = clamp_throttle(throttle - pitch - yaw);
        }
        FrameType::Hex => {
            out.count = 6;
            out.motors[0] = clamp_throttle(throttle + pitch - yaw);
            out.motors[1] = clamp_throttle(throttle + roll / 2 + pitch / 2 + yaw);
            out.motors[2] = clamp_throttle(throttle + roll / 2 - pitch / 2 - yaw);
            out.motors[3] = clamp_throttle(throttle - pitch + yaw);
            out.motors[4] = clamp_throttle(throttle - roll / 2 - pitch / 2 - yaw);
            out.motors[5] = clamp_throttle(throttle - roll / 2 + pitch / 2 + yaw);
        }
        FrameType::Octo => {
            out.count = 8;
            const S45: i32 = 707;
            const CORRECTIONS: [(i32, i32, i32); 8] = [
                ( 0,     1000,  -1),
                ( S45,   S45,    1),
                ( 1000,  0,     -1),
                ( S45,  -S45,    1),
                ( 0,    -1000,  -1),
                (-S45,  -S45,    1),
                (-1000,  0,     -1),
                (-S45,   S45,    1),
            ];
            for (i, &(cr, cp, cy)) in CORRECTIONS.iter().enumerate() {
                out.motors[i] = clamp_throttle(throttle + roll * cr / 1000
                    + pitch * cp / 1000 + yaw * cy);
            }
        }
        FrameType::Tri => {
            out.count = 3;
            out.motors[0] = clamp_throttle(throttle - roll + pitch - yaw / 2);
            out.motors[1] = clamp_throttle(throttle + roll + pitch + yaw / 2);
            out.motors[2] = clamp_throttle(throttle - pitch);
        }
        FrameType::Y6 => {
            out.count = 6;
            const S120: i32 = 866;
            const C120: i32 = -500;
            let t = throttle / 2;
            out.motors[0] = clamp_throttle(t + pitch - yaw);
            out.motors[1] = clamp_throttle(t + pitch + yaw);
            out.motors[2] = clamp_throttle(t + roll * S120 / 1000 + pitch * C120 / 1000 - yaw);
            out.motors[3] = clamp_throttle(t + roll * S120 / 1000 + pitch * C120 / 1000 + yaw);
            out.motors[4] = clamp_throttle(t - roll * S120 / 1000 + pitch * C120 / 1000 - yaw);
            out.motors[5] = clamp_throttle(t - roll * S120 / 1000 + pitch * C120 / 1000 + yaw);
        }
        FrameType::HexX => {
            out.count = 6;
            const ARMS: [(i32, i32, i32); 6] = [
                (-500,  866, -1),
                (-1000, 0,    1),
                (-500, -866, -1),
                ( 500, -866,  1),
                ( 1000, 0,   -1),
                ( 500,  866,  1),
            ];
            for (i, &(sr, cp, cy)) in ARMS.iter().enumerate() {
                out.motors[i] = clamp_throttle(throttle + roll * sr / 1000
                    + pitch * cp / 1000 + yaw * cy);
            }
        }
        FrameType::Coax => {
            out.count = 8;
            const S45: i32 = 707;
            let arms: [(i32, i32); 4] = [
                (-S45,  S45),
                ( S45,  S45),
                ( S45, -S45),
                (-S45, -S45),
            ];
            for (i, &(ar, ap)) in arms.iter().enumerate() {
                let t = throttle / 2;
                out.motors[i * 2]     = clamp_throttle(t + roll * ar / 1000 + pitch * ap / 1000 - yaw);
                out.motors[i * 2 + 1] = clamp_throttle(t + roll * ar / 1000 + pitch * ap / 1000 + yaw);
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quad_x_hover_equal_motors() {
        let out = mixer_compute(FrameType::QuadX, 500, 0, 0, 0);
        assert_eq!(out.count, 4);
        assert!(out.motors[..4].iter().all(|&m| m == 500),
            "QuadX hover: motors {:?}", &out.motors[..4]);
    }

    #[test]
    fn quad_x_roll_symmetry() {
        let out = mixer_compute(FrameType::QuadX, 500, 100, 0, 0);
        assert_eq!(out.count, 4);
        assert_eq!(out.motors[0] + out.motors[1], 1000);
        assert_eq!(out.motors[2] + out.motors[3], 1000);
    }

    #[test]
    fn quad_x_pitch_symmetry() {
        let out = mixer_compute(FrameType::QuadX, 500, 0, 100, 0);
        assert_eq!(out.count, 4);
        assert_eq!(out.motors[0], out.motors[1], "Front motors should match at zero roll");
        assert_eq!(out.motors[2], out.motors[3], "Rear motors should match at zero roll");
        assert!(out.motors[0] > out.motors[2], "Positive pitch: front > rear");
    }

    #[test]
    fn quad_x_yaw_sum_constant() {
        let out = mixer_compute(FrameType::QuadX, 500, 0, 0, 100);
        assert_eq!(out.count, 4);
        let sum: u32 = out.motors[..4].iter().map(|&m| m as u32).sum();
        assert_eq!(sum, 2000);
    }

    #[test]
    fn quad_x_clamp_floor() {
        let out = mixer_compute(FrameType::QuadX, 100, 200, 0, 0);
        assert_eq!(out.motors[0], 0);
        assert_eq!(out.motors[1], 300);
    }

    #[test]
    fn quad_x_clamp_ceil() {
        let out = mixer_compute(FrameType::QuadX, 900, 200, 0, 0);
        assert_eq!(out.motors[1], THROTTLE_MAX);
        assert_eq!(out.motors[0], 700);
    }

    #[test]
    fn tri_motor_count() {
        let out = mixer_compute(FrameType::Tri, 500, 0, 0, 0);
        assert_eq!(out.count, 3);
    }

    #[test]
    fn tri_hover_front_rear() {
        let out = mixer_compute(FrameType::Tri, 500, 0, 0, 0);
        assert_eq!(out.motors[0], 500);
        assert_eq!(out.motors[1], 500);
        assert_eq!(out.motors[2], 500);
    }

    #[test]
    fn y6_hover_coaxial_pairs() {
        let out = mixer_compute(FrameType::Y6, 500, 0, 0, 0);
        assert_eq!(out.count, 6);
        assert_eq!(out.motors[0], out.motors[1]);
    }

    #[test]
    fn y6_yaw_top_bottom_split() {
        let out = mixer_compute(FrameType::Y6, 500, 0, 0, 50);
        assert!(out.motors[0] < out.motors[1],
            "Y6 yaw: top({}) should be < bottom({})", out.motors[0], out.motors[1]);
    }

    #[test]
    fn hexx_hover_equal() {
        let out = mixer_compute(FrameType::HexX, 500, 0, 0, 0);
        assert_eq!(out.count, 6);
        assert!(out.motors[..6].iter().all(|&m| m == 500),
            "HexX hover motors: {:?}", &out.motors[..6]);
    }

    #[test]
    fn hexx_roll_direction() {
        let out = mixer_compute(FrameType::HexX, 500, 200, 0, 0);
        assert!(out.motors[1] < 500, "HexX roll to the right: the right motor gives way");
        assert!(out.motors[4] > 500, "HexX roll to the right: the left motor lifts");
    }

    #[test]
    fn coax_motor_count() {
        let out = mixer_compute(FrameType::Coax, 500, 0, 0, 0);
        assert_eq!(out.count, 8);
    }

    /// Hover is T/2 on every motor.
    #[test]
    fn coax_hover_equal() {
        let out = mixer_compute(FrameType::Coax, 500, 0, 0, 0);
        assert!(out.motors.iter().all(|&m| m == 250),
            "Coax hover motors: {:?}", &out.motors);
    }

    #[test]
    fn coax_yaw_direction() {
        let out = mixer_compute(FrameType::Coax, 500, 0, 0, 50);
        assert!(out.motors[0] < out.motors[1],
            "Coax yaw: top({}) < bottom({})", out.motors[0], out.motors[1]);
    }

    #[test]
    fn quad_plus_hover() {
        let out = mixer_compute(FrameType::QuadPlus, 500, 0, 0, 0);
        assert_eq!(out.count, 4);
        assert!(out.motors[..4].iter().all(|&m| m == 500));
    }

    #[test]
    fn octo_hover() {
        let out = mixer_compute(FrameType::Octo, 500, 0, 0, 0);
        assert_eq!(out.count, 8);
        assert!(out.motors.iter().all(|&m| m == 500),
            "Octo hover motors: {:?}", &out.motors);
    }

    #[test]
    fn all_frames_no_overflow() {
        let frames = [
            FrameType::QuadX, FrameType::QuadPlus, FrameType::Hex,
            FrameType::Octo,  FrameType::Tri,      FrameType::Y6,
            FrameType::HexX,  FrameType::Coax,
        ];
        for frame in frames {
            let out = mixer_compute(frame, 1000, 200, 200, 200);
            for m in out.motors.iter() {
                assert!(*m <= THROTTLE_MAX,
                    "{:?}: motor {} > THROTTLE_MAX", frame, m);
            }
        }
    }
}
