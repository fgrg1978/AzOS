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
pub mod heading;
pub mod tilt;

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
    /// Nose down is positive: the IMU's axes, x to the nose and z up.
    pub pitch_cdeg: i32,
    /// Clockwise from north.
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
    /// Gyro weight in thousandths. 980 is 98% gyro and 2% accelerometer, while the accelerometer reads gravity.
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
        [self.roll_cdeg, self.pitch_cdeg] =
            tilt::step([self.roll_cdeg, self.pitch_cdeg], imu.accel_mg, imu.gyro_mdps, dt_us, self.alpha);
        let course = self.gps_yaw_valid.then_some(self.gps_yaw_cdeg);
        self.yaw_cdeg = heading::step(self.yaw_cdeg, imu.gyro_mdps[2], dt_us, course, self.yaw_alpha);

        let alt_cm = self.baro.update(baro_pa);

        Attitude {
            roll_cdeg:  self.roll_cdeg,
            pitch_cdeg: self.pitch_cdeg,
            yaw_cdeg:   self.yaw_cdeg,
            alt_cm,
        }
    }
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
