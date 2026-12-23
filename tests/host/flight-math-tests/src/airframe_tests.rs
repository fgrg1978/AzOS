// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Every airframe on a test stand that holds it by its centre: the IMU's own axes, the real attitude filter, the real loops and mixer.
//! Where each motor sits and turns is written here from the frame's description, not taken from the mixer.

use super::mixer::{FrameType, MixerOutput};
use super::pid::FlightPid;
use super::steer::{steer, Ask, Held};
use super::tilt;

/// A motor's bearing in degrees to the right of the nose, and its propeller's turn seen from above: 1 clockwise, -1 the other way.
type Motor = (f64, f64);

const FRAMES: [(&str, FrameType, &[Motor]); 8] = [
    ("QuadX", FrameType::QuadX, &[(45.0, 1.0), (315.0, -1.0), (225.0, 1.0), (135.0, -1.0)]),
    ("QuadPlus", FrameType::QuadPlus, &[(0.0, 1.0), (270.0, -1.0), (90.0, -1.0), (180.0, 1.0)]),
    ("Hex", FrameType::Hex, &[(0.0, 1.0), (300.0, -1.0), (240.0, 1.0), (180.0, -1.0), (120.0, 1.0), (60.0, -1.0)]),
    ("Octo", FrameType::Octo, &[(0.0, 1.0), (315.0, -1.0), (270.0, 1.0), (225.0, -1.0), (180.0, 1.0), (135.0, -1.0), (90.0, 1.0), (45.0, -1.0)]),
    // The tail servo that turns it, and trims the rear propeller, is not modelled.
    ("Tri", FrameType::Tri, &[(60.0, 1.0), (300.0, -1.0), (180.0, 0.0)]),
    ("Y6", FrameType::Y6, &[(0.0, 1.0), (0.0, -1.0), (240.0, 1.0), (240.0, -1.0), (120.0, 1.0), (120.0, -1.0)]),
    ("HexX", FrameType::HexX, &[(30.0, 1.0), (90.0, -1.0), (150.0, 1.0), (210.0, -1.0), (270.0, 1.0), (330.0, -1.0)]),
    ("Coax", FrameType::Coax, &[(45.0, 1.0), (45.0, -1.0), (315.0, 1.0), (315.0, -1.0), (225.0, 1.0), (225.0, -1.0), (135.0, 1.0), (135.0, -1.0)]),
];

/// Degrees and degrees per second about the IMU's axes, x to the nose, y to the left, z up, by the right-hand rule: right side down, nose down, nose to the left.
#[derive(Clone, Copy)]
struct Stand {
    lean: [f64; 2],
    rate: [f64; 3],
}

impl Stand {
    /// The force along each axis that keeps it from falling, as an accelerometer at rest reads it: up.
    fn accel_mg(&self) -> [i32; 3] {
        let [right, forward] = self.lean.map(f64::to_radians);
        [-forward.sin(), right.sin() * forward.cos(), right.cos() * forward.cos()].map(|g| (g * 1_000.0) as i32)
    }

    fn ms(&mut self, geometry: &[Motor], thrust: &[f64; 8]) {
        let mut turn = [0.0; 3];
        for (&(bearing, spin), &lift) in geometry.iter().zip(thrust) {
            let (left, ahead) = (-bearing.to_radians().sin(), bearing.to_radians().cos());
            // Lift on an arm raises that side. A propeller pushes the frame the other way round.
            turn[0] += left * lift;
            turn[1] -= ahead * lift;
            turn[2] += spin * lift / 8.0;
        }
        for (rate, turn) in self.rate.iter_mut().zip(turn) {
            *rate += turn * 4.0 / geometry.len() as f64 * 0.000_4;
        }
        for (lean, rate) in self.lean.iter_mut().zip(self.rate) {
            *lean += rate / 1_000.0;
        }
    }
}

/// Four seconds at half throttle. The stand at the end, and the most it leaned.
fn hold(frame: FrameType, geometry: &[Motor], from: Stand, lean_cdeg: [i32; 2], yaw_rate_mdps: i32, keep_thrust: bool) -> (Stand, f64) {
    let ask = Ask { lean_cdeg, yaw_rate_mdps, throttle: 500, keep_thrust };
    let mut stand = from;
    let mut pid = FlightPid::new();
    let mut tilt_cdeg = from.lean.map(|l| (l * 100.0) as i32);
    let mut thrust: Option<[f64; 8]> = None;
    let mut most = 0.0f64;
    for _ in 0..4_000 {
        let gyro = stand.rate.map(|r| (r * 1_000.0) as i32);
        tilt_cdeg = tilt::step(tilt_cdeg, stand.accel_mg(), gyro, 1_000, 980);
        let held = Held { lean_cdeg: Some(tilt_cdeg), gyro_mdps: Some(gyro) };
        let out: MixerOutput = steer(&mut pid, frame, 50, ask, held, 1_000);
        let asked = out.motors.map(f64::from);
        // A motor takes 30 ms to follow its command.
        let now = thrust.get_or_insert(asked);
        for (now, asked) in now.iter_mut().zip(asked) {
            *now += (asked - *now) / 30.0;
        }
        stand.ms(geometry, now);
        most = most.max(stand.lean[0].abs()).max(stand.lean[1].abs());
        if most > 90.0 {
            break;
        }
    }
    (stand, most)
}

const LEVEL: Stand = Stand { lean: [0.0; 2], rate: [0.0; 3] };

/// A roll, a pitch and a turn, either way: each frame takes the error away, and does not trade it for another.
///
/// Mutants `frame-y6-roll-swapped`, `frame-hexx-roll-swapped`, `steer-pitch-turns-over`, `steer-yaw-runs-away`.
#[test]
fn every_frame_rights_itself() {
    for (name, frame, geometry) in FRAMES {
        for keep_thrust in [true, false] {
            for way in [1.0, -1.0] {
                for axis in 0..2 {
                    let mut from = LEVEL;
                    from.lean[axis] = 15.0 * way;
                    let (stand, most) = hold(frame, geometry, from, [0; 2], 0, keep_thrust);
                    let case = format!("{name}, axis {axis}, {way}, keep {keep_thrust}: {:?}", stand.lean);
                    assert!(most < 16.0, "it turned over or swung past where it began: {most}. {case}");
                    assert!(stand.lean[axis].abs() < 4.0 && stand.lean[1 - axis].abs() < 1.0, "the error stands. {case}");
                }
                let from = Stand { rate: [0.0, 0.0, 40.0 * way], ..LEVEL };
                let (stand, most) = hold(frame, geometry, from, [0; 2], 0, keep_thrust);
                assert!(most < 3.0, "{name} leans to {most} from a turn");
                // A tricopter turns with its tail servo alone.
                if name != "Tri" {
                    assert!(stand.rate[2].abs() < 2.0, "{name} goes on turning: {}, keep {keep_thrust}", stand.rate[2]);
                }
            }
        }
    }
}

/// What a target means on every frame: right, forward, and a turn to the right.
#[test]
fn every_frame_goes_where_asked() {
    for (name, frame, geometry) in FRAMES {
        let (right, _) = hold(frame, geometry, LEVEL, [1_000, 0], 0, true);
        let (forward, _) = hold(frame, geometry, LEVEL, [0, 1_000], 0, true);
        assert!((7.0..11.0).contains(&right.lean[0]) && right.lean[1].abs() < 1.0, "{name} asked to the right: {:?}", right.lean);
        assert!((7.0..11.0).contains(&forward.lean[1]) && forward.lean[0].abs() < 1.0, "{name} asked forward: {:?}", forward.lean);
        if name != "Tri" {
            let (turn, _) = hold(frame, geometry, LEVEL, [0; 2], 20_000, true);
            assert!((-22.0..-18.0).contains(&turn.rate[2]), "{name} asked to turn right: {}", turn.rate[2]);
        }
    }
}
