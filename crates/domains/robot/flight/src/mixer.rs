// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Motor commands from a throttle and three corrections. Names no external crate, so a host test can `#[path]` it alone.

pub const MAX_MOTORS: usize = 8;

pub const THROTTLE_MAX: u16 = 1000;

/// Lowest armed motor command. Keeps the props turning so the next correction is not a start from stopped.
pub const THROTTLE_IDLE: u16 = 50;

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

/// Every motor within `floor`..=1000 on its own. `throttle` is 0..=1000. `roll`, `pitch`, and `yaw` are corrections in -1000..=1000: right side down, nose up, nose to the right.
/// A large correction at a low throttle clips at the floor alone, so the vehicle gets more lift than `throttle`.
pub fn mix(
    frame: FrameType,
    floor: u16,
    throttle: i32,
    roll: i32,
    pitch: i32,
    yaw: i32,
) -> MixerOutput {
    let (asked, count) = asked(frame, throttle, roll, pitch, yaw);
    output(&asked[..count], |v| v.clamp(floor as i32, THROTTLE_MAX as i32))
}

/// The part of a correction [`mix_within`] flies, out of this many.
const WHOLE: i32 = 1024;

/// [`mix`] for a flight that no person's stick holds: a correction never adds lift, and takes none under three quarters of full. The mean of the motors is `throttle`, or `floor` if that is more, and each stays within `floor`..=1000.
/// Past three quarters a correction may lower the mean as far as there: at full throttle it would have no room above.
/// Roll and pitch come first, and yaw gets what they leave, but never less than a quarter of the room: roll and pitch saturate on gyro noise alone, and with nothing against it a small imbalance spins the vehicle up.
pub fn mix_within(
    frame: FrameType,
    floor: u16,
    throttle: i32,
    roll: i32,
    pitch: i32,
    yaw: i32,
) -> MixerOutput {
    let (level, count) = asked(frame, throttle, 0, 0, 0);
    let (floor, top, motors) = (floor as i32, THROTTLE_MAX as i32, count as i32);
    let level = level[0].max(floor);
    // The most a motor may be over the mean and under it.
    let keep = (top - floor) / 4;
    let up = (top - level).max(keep);
    let down = level.min(top - keep) - floor;
    let push = |roll: i32, pitch: i32, yaw: i32| asked(frame, 0, roll, pitch, yaw).0;
    let ends = |push: &[i32]| push.iter().fold((i32::MAX, i32::MIN, 0), |(low, high, sum), &v| (low.min(v), high.max(v), sum + v));
    let fits = |push: [i32; MAX_MOTORS]| {
        let (low, high, sum) = ends(&push[..count]);
        motors * high - sum <= motors * up && sum - motors * low <= motors * down
    };

    let mut flown = push(roll, pitch, yaw);
    if !fits(flown) {
        let part = |v: i32, k: i32| v * k / WHOLE;
        let share = up.min(down) / 4;
        let kept = yaw.clamp(-share, share);
        let k = largest(|k| fits(push(part(roll, k), part(pitch, k), kept)));
        let (roll, pitch) = (part(roll, k), part(pitch, k));
        let k = largest(|k| fits(push(roll, pitch, kept + part(yaw - kept, k))));
        flown = push(roll, pitch, kept + part(yaw - kept, k));
    }

    let (_, high, sum) = ends(&flown[..count]);
    let lift = (motors * level - sum).div_euclid(motors).min(top - high);
    output(&flown[..count], |v| v + lift)
}

/// The largest part of [`WHOLE`] that fits. None of it always does.
fn largest(fits: impl Fn(i32) -> bool) -> i32 {
    let (mut fit, mut over) = (0, WHOLE + 1);
    while over - fit > 1 {
        let k = (fit + over) / 2;
        if fits(k) { fit = k } else { over = k }
    }
    fit
}

fn output(asked: &[i32], limit: impl Fn(i32) -> i32) -> MixerOutput {
    let mut out = MixerOutput::new();
    out.count = asked.len() as u8;
    for (motor, &v) in out.motors.iter_mut().zip(asked) {
        *motor = limit(v) as u16;
    }
    out
}

/// What each motor is asked for before any limit, and how many there are.
fn asked(frame: FrameType, throttle: i32, roll: i32, pitch: i32, yaw: i32) -> ([i32; MAX_MOTORS], usize) {
    let mut m = [0; MAX_MOTORS];
    let count;

    match frame {
        FrameType::QuadX => {
            count = 4;
            // QuadX, looking down, front up: front-right CW, front-left CCW, rear-left CW, rear-right CCW.
            m[0] = throttle - roll + pitch - yaw;
            m[1] = throttle + roll + pitch + yaw;
            m[2] = throttle + roll - pitch - yaw;
            m[3] = throttle - roll - pitch + yaw;
        }
        FrameType::QuadPlus => {
            count = 4;
            // Quad+, front up: front CW, left CCW, right CCW, rear CW.
            m[0] = throttle + pitch - yaw;
            m[1] = throttle + roll  + yaw;
            m[2] = throttle - roll  + yaw;
            m[3] = throttle - pitch - yaw;
        }
        FrameType::Hex => {
            count = 6;
            // Equal 60° spacing. Off-axis arms take half the roll and half the pitch.
            m[0] = throttle + pitch - yaw;
            m[1] = throttle + roll / 2 + pitch / 2 + yaw;
            m[2] = throttle + roll / 2 - pitch / 2 - yaw;
            m[3] = throttle - pitch + yaw;
            m[4] = throttle - roll / 2 - pitch / 2 - yaw;
            m[5] = throttle - roll / 2 + pitch / 2 + yaw;
        }
        FrameType::Octo => {
            count = 8;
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
                m[i] = throttle + roll * cr / 1000 + pitch * cp / 1000 + yaw * cy;
            }
        }
        // Yaw belongs on a rear tilt servo, which this mix does not model. The front pair takes a half-yaw differential instead.
        FrameType::Tri => {
            count = 3;
            // Front-right CW, front-left CCW, rear.
            m[0] = throttle - roll + pitch - yaw / 2;
            m[1] = throttle + roll + pitch + yaw / 2;
            m[2] = throttle - pitch;
        }

        // Arms at the front, rear-left and rear-right. Odd indices are the CCW bottom motors. sin(120°)=866/1000, cos(120°)=-500/1000.
        FrameType::Y6 => {
            count = 6;
            const S120: i32 = 866;
            const C120: i32 = -500;
            let t = throttle / 2; // shared across the coaxial pair
            m[0] = t + pitch - yaw; // front top, CW
            m[1] = t + pitch + yaw; // front bottom, CCW
            // Rear-left, top then bottom.
            m[2] = t + roll * S120/1000 + pitch * C120/1000 - yaw;
            m[3] = t + roll * S120/1000 + pitch * C120/1000 + yaw;
            // Rear-right, top then bottom.
            m[4] = t - roll * S120/1000 + pitch * C120/1000 - yaw;
            m[5] = t - roll * S120/1000 + pitch * C120/1000 + yaw;
        }

        // Arms at 30, 90, 150, 210, 270, 330 degrees to the right of the nose, the first CW. Columns are roll, pitch, and the yaw sign, ×1000.
        FrameType::HexX => {
            count = 6;
            const ARMS: [(i32, i32, i32); 6] = [
                (-500,  866, -1),
                (-1000, 0,    1),
                (-500, -866, -1),
                ( 500, -866,  1),
                ( 1000, 0,   -1),
                ( 500,  866,  1),
            ];
            for (i, &(sr, cp, cy)) in ARMS.iter().enumerate() {
                m[i] = throttle
                    + roll  * sr / 1000
                    + pitch * cp / 1000
                    + yaw   * cy;
            }
        }

        // Each arm is a coaxial pair, top CW then bottom CCW, where the QuadX has its motors.
        FrameType::Coax => {
            count = 8;
            let s45: i32 = 707;
            let arms: [(i32, i32); 4] = [
                (-s45,  s45), // front-right
                ( s45,  s45), // front-left
                ( s45, -s45), // rear-left
                (-s45, -s45), // rear-right
            ];
            for (i, &(ar, ap)) in arms.iter().enumerate() {
                let t = throttle / 2;
                m[i * 2]     = t + roll * ar / 1000 + pitch * ap / 1000 - yaw;
                m[i * 2 + 1] = t + roll * ar / 1000 + pitch * ap / 1000 + yaw;
            }
        }
    }

    (m, count)
}
