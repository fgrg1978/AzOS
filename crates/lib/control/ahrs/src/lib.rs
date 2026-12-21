// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

//! Integer complementary filter (no `f32`): roll, pitch, yaw and barometric altitude, in centi-degrees.
//! GPS course corrects yaw once speed and fix pass the gate in `update_gps`.

use azos_channel::Channel;
use azos_imu::ImuData;
use azos_baro::BaroData;

pub mod baro_alt;

pub static CH_IMU: Channel<ImuData> = Channel::new(ImuData {
    accel_mg:  [0; 3],
    gyro_mdps: [0; 3],
    temp_cdeg: 0,
});

pub static CH_BARO: Channel<BaroData> = Channel::new(BaroData {
    pressure_pa: 101325,
    temp_cdeg:   2500,
});

pub static CH_ATTITUDE: Channel<Attitude> = Channel::new(Attitude::new());

/// Fused attitude. Angles in centi-degrees. Altitude in centimetres above the reference pressure.
#[derive(Clone, Copy)]
pub struct Attitude {
    pub roll_cdeg:  i32,
    pub pitch_cdeg: i32,
    pub yaw_cdeg:   i32,
    /// Held at the last real estimate while the barometer fails (`CH_BARO`'s age is that reading's).
    pub alt_cm:     i32,
}

impl Attitude {
    pub const fn new() -> Self {
        Attitude { roll_cdeg: 0, pitch_cdeg: 0, yaw_cdeg: 0, alt_cm: 0 }
    }
}

pub struct AhrsState {
    roll_cdeg:  i32,
    pitch_cdeg: i32,
    yaw_cdeg:   i32,
    baro: baro_alt::BaroAltitude,
    /// Gyro weight in thousandths. 980 is 98% gyro and 2% accelerometer.
    alpha: u32,
    gps_yaw_cdeg: i32,
    /// Set once a usable GPS course has been seen. Not cleared.
    gps_yaw_valid: bool,
    /// Gyro weight in thousandths for the GPS yaw blend. 950 is 95% gyro.
    yaw_alpha: u32,
}

impl AhrsState {
    pub const fn new() -> Self {
        AhrsState {
            roll_cdeg:  0,
            pitch_cdeg: 0,
            yaw_cdeg:   0,
            baro: baro_alt::BaroAltitude::new(),
            alpha: 980,
            gps_yaw_cdeg: 0,
            gps_yaw_valid: false,
            yaw_alpha: 950,
        }
    }

    /// Reference pressure, once the barometer has settled.
    pub fn set_ref_pressure(&mut self, pa: u32) {
        self.baro.set_reference(pa);
    }

    /// Course-over-ground when the fix is at least 2D (`fix >= 1`) and speed is above 100 cm/s.
    pub fn update_gps(&mut self, gps: &azos_gps::GpsPosition) {
        if gps.fix >= 1 && gps.speed_cms > 100 {
            self.gps_yaw_cdeg = gps.course_cdeg as i32;
            self.gps_yaw_valid = true;
        }
    }

    /// One step. Accel is milli-g, gyro is milli-degrees per second, `dt_us` is microseconds, pressure is Pascals.
    /// `baro_pa == None` leaves the altitude where it was.
    pub fn update(&mut self, imu: &ImuData, baro_pa: Option<u32>, dt_us: u32) -> Attitude {
        let ax = imu.accel_mg[0];
        let ay = imu.accel_mg[1];
        let az = imu.accel_mg[2];
        let gx = imu.gyro_mdps[0];
        let gy = imu.gyro_mdps[1];
        let gz = imu.gyro_mdps[2];

        let accel_roll  = atan2_cdeg(ay, az);
        let mag_yz      = isqrt((ay as i64 * ay as i64 + az as i64 * az as i64) as u64) as i32;
        let accel_pitch = atan2_cdeg(-ax, mag_yz);

        // mdps * us / 10_000_000 = centi-degrees.
        let dt = dt_us as i64;
        let d_roll  = (gx as i64 * dt / 10_000_000) as i32;
        let d_pitch = (gy as i64 * dt / 10_000_000) as i32;
        let d_yaw   = (gz as i64 * dt / 10_000_000) as i32;

        let a = self.alpha as i32;
        let b = 1000 - a;

        self.roll_cdeg  = (a * (self.roll_cdeg  + d_roll)  + b * accel_roll)  / 1000;
        self.pitch_cdeg = (a * (self.pitch_cdeg + d_pitch) + b * accel_pitch) / 1000;

        let gyro_yaw = (self.yaw_cdeg + d_yaw) % 36000;
        let gyro_yaw = if gyro_yaw < 0 { gyro_yaw + 36000 } else { gyro_yaw };

        if self.gps_yaw_valid {
            // Shortest angular error across the ±180° wrap.
            let ya = self.yaw_alpha as i32;
            let yb = 1000 - ya;
            let mut err = self.gps_yaw_cdeg - gyro_yaw;
            if err > 18000 { err -= 36000; }
            if err < -18000 { err += 36000; }
            self.yaw_cdeg = (gyro_yaw + yb * err / 1000) % 36000;
            if self.yaw_cdeg < 0 { self.yaw_cdeg += 36000; }
            let _ = ya;
        } else {
            self.yaw_cdeg = gyro_yaw;
        }

        let alt_cm = self.baro.update(baro_pa);

        Attitude {
            roll_cdeg:  self.roll_cdeg,
            pitch_cdeg: self.pitch_cdeg,
            yaw_cdeg:   self.yaw_cdeg,
            alt_cm,
        }
    }
}

/// `atan2` in centi-degrees. Polynomial, about 30 cdeg of error.
fn atan2_cdeg(y: i32, x: i32) -> i32 {
    if x == 0 && y == 0 { return 0; }

    let abs_y = (y as i64).unsigned_abs().max(1) as i64;
    let abs_x = (x as i64).unsigned_abs() as i64;

    // atan(r) ≈ r * 4500 / (1 + 0.28 r²) in centi-degrees, for the ratio ≤ 1. Then 90° minus that past 45°.
    let (ratio_num, ratio_den, _base_cdeg) = if abs_x >= abs_y {
        (abs_y, abs_x, 0i32)
    } else {
        (abs_x, abs_y, 9000i32)
    };

    let r_1000 = (ratio_num * 1000 / ratio_den) as i32;
    let r2 = r_1000 as i64 * r_1000 as i64 / 1000;
    let numer = r_1000 as i64 * 4500;
    let denom = 1000 + 280 * r2 / 1000;
    let atan_cdeg = if denom == 0 { 4500 } else { (numer / denom) as i32 };

    let angle = if abs_x >= abs_y {
        atan_cdeg
    } else {
        9000 - atan_cdeg
    };

    if x >= 0 && y >= 0 {
        angle
    } else if x < 0 && y >= 0 {
        18000 - angle
    } else if x < 0 && y < 0 {
        -(18000 - angle)
    } else {
        -angle
    }
}

/// Integer square root (Babylonian method).
fn isqrt(n: u64) -> u64 {
    if n == 0 { return 0; }
    let mut x = n;
    let mut y = (x + 1) / 2;
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

pub fn attitude_info() {
    let snap = CH_ATTITUDE.read();
    if snap.seq == 0 {
        azos_records::kconsoleln!("[AHRS] No attitude data (sensor task not running)");
        return;
    }
    let att = snap.val;
    let r_sign = if att.roll_cdeg  < 0 { "-" } else { "" };
    let p_sign = if att.pitch_cdeg < 0 { "-" } else { "" };
    let a_sign = if att.alt_cm     < 0 { "-" } else { "" };
    let r_abs = att.roll_cdeg.unsigned_abs();
    let p_abs = att.pitch_cdeg.unsigned_abs();
    let a_abs = att.alt_cm.unsigned_abs();

    azos_records::kconsoleln!("[AHRS] roll={}{}.{:02} pitch={}{}.{:02} yaw={}.{:02} alt={}{}.{:02}m",
        r_sign, r_abs / 100, r_abs % 100,
        p_sign, p_abs / 100, p_abs % 100,
        att.yaw_cdeg / 100, (att.yaw_cdeg % 100) as u32,
        a_sign, a_abs / 100, a_abs % 100,
    );
    azos_records::kconsoleln!("[AHRS] seq={} age={} ticks",
        snap.seq,
        CH_ATTITUDE.age(azos_time::now()));
}
