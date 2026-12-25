// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the reflex takes from its sensors and what it tells the wheels, apart from the system calls.

pub const OBSTACLE_CRITICAL_MM: u16 = 150;
pub const OBSTACLE_WARNING_MM: u16 = 400;
pub const OBSTACLE_CLEAR_MM: u16 = 600;

/// Refused replies in a row of one stream before a watching reflex counts itself blind. The age limit already allows a late producer.
pub const REFUSED_MAX: u8 = 5;

/// Bytes of a rangefinder record: front and right distance, mm, little-endian.
pub const RANGE_LEN: usize = 4;
/// Bytes of the IMU record the reflex reads: acceleration x, y, z, milli-g, little-endian.
pub const IMU_LEN: usize = 12;

pub struct Sensors {
    pub range_front: u16,
    pub range_right: u16,
    pub accel_mg: [i32; 3],
    /// Replies refused in a row, range and IMU.
    refused: [u8; 2],
}

impl Sensors {
    /// Clear road and upright until the first reply.
    pub const fn new() -> Self {
        Sensors { range_front: u16::MAX, range_right: u16::MAX, accel_mg: [0, 0, 1000], refused: [0; 2] }
    }

    /// A rangefinder reply of `len` bytes in `buf`, `fresh` by its stream's age limit. A short or stale reply is not taken, and counts as refused; so does no reply (`len` 0).
    pub fn take_range(&mut self, buf: &[u8], len: u32, fresh: bool) -> bool {
        if (len as usize) < RANGE_LEN || buf.len() < RANGE_LEN || !fresh {
            self.refused[0] = self.refused[0].saturating_add(1);
            return false;
        }
        self.refused[0] = 0;
        self.range_front = u16::from_le_bytes([buf[0], buf[1]]);
        self.range_right = u16::from_le_bytes([buf[2], buf[3]]);
        true
    }

    /// An IMU reply, taken on the same terms as [`Sensors::take_range`].
    pub fn take_imu(&mut self, buf: &[u8], len: u32, fresh: bool) -> bool {
        if (len as usize) < IMU_LEN || buf.len() < IMU_LEN || !fresh {
            self.refused[1] = self.refused[1].saturating_add(1);
            return false;
        }
        self.refused[1] = 0;
        for (i, a) in self.accel_mg.iter_mut().enumerate() {
            *a = i32::from_le_bytes([buf[4 * i], buf[4 * i + 1], buf[4 * i + 2], buf[4 * i + 3]]);
        }
        true
    }

    /// Leaning more than 45 degrees from the vertical towards any heading: the rule of the safety layer (`tilted_past` in the robot behaviour crate).
    /// A ratio, not a lateral limit, so braking on a ramp is not a fall.
    pub fn is_tilted(&self) -> bool {
        let [x2, y2, z2] = self.accel_mg.map(|a| u64::from(a.unsigned_abs()).pow(2));
        self.accel_mg[2] <= 0 || x2 + y2 > z2
    }

    /// The last replies are too old to act on. A manoeuvre lasts longer than the whole allowance, so an `overriding` reflex has none.
    fn is_blind(&self, overriding: bool) -> bool {
        self.refused.iter().any(|n| *n > if overriding { 0 } else { REFUSED_MAX })
    }

    /// 0 is no echo: nothing in range.
    pub fn obstacle_front(&self) -> bool {
        self.range_front > 0 && self.range_front < OBSTACLE_WARNING_MM
    }

    pub fn obstacle_critical(&self) -> bool {
        self.range_front > 0 && self.range_front < OBSTACLE_CRITICAL_MM
    }

    pub fn front_clear(&self) -> bool {
        self.range_front == 0 || self.range_front >= OBSTACLE_CLEAR_MM
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    /// Nothing to do: the companion drives, or an override waits for the road to clear.
    Watch,
    /// Tilted: stop both wheels and hold.
    Stop,
    /// A stream went silent: both wheels stay stopped until it answers.
    Blind,
    Backup,
    Turn,
    /// The override ends; the wheels are left to the companion.
    Release,
}

pub struct Reflex {
    overriding: bool,
    blind: bool,
}

impl Reflex {
    pub const fn new() -> Self {
        Reflex { overriding: false, blind: false }
    }

    /// This pass's act, and whether it starts an override or a blind spell (announced once).
    /// A blind spell starts and ends no override: the first fresh reply decides it.
    pub fn step(&mut self, s: &Sensors) -> (Act, bool) {
        let act = if s.is_tilted() {
            Act::Stop
        } else if s.is_blind(self.overriding) {
            Act::Blind
        } else if s.obstacle_critical() {
            Act::Backup
        } else if s.obstacle_front() {
            Act::Turn
        } else if self.overriding && s.front_clear() {
            Act::Release
        } else {
            Act::Watch
        };
        let takes = matches!(act, Act::Stop | Act::Backup | Act::Turn);
        let first = takes && !self.overriding || act == Act::Blind && !self.blind;
        self.blind = act == Act::Blind;
        if takes {
            self.overriding = true;
        } else if act == Act::Release {
            self.overriding = false;
        }
        (act, first)
    }
}
