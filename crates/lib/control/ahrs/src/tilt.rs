// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Roll and pitch step of the complementary filter. Free of drivers, so the host tests include it by path.

use azos_flight_math::trig::{atan2_cdeg, isqrt};

/// The accelerometer stands for gravity only while its size is within this many milli-g of 1 g.
/// At low throttle or in free fall it reads near zero, and its angle is noise that can say upside down.
pub const ACCEL_TRUST_MG: u64 = 100;

const ONE_G_MG: u64 = 1_000;

/// True while the accelerometer's size is near 1 g. Squares, unsigned: three extreme axes overflow an i64.
pub fn reads_gravity(accel_mg: [i32; 3]) -> bool {
    let sq = |v: i32| (v.unsigned_abs() as u64) * (v.unsigned_abs() as u64);
    let size = sq(accel_mg[0]) + sq(accel_mg[1]) + sq(accel_mg[2]);
    let (low, high) = (ONE_G_MG - ACCEL_TRUST_MG, ONE_G_MG + ACCEL_TRUST_MG);
    size >= low * low && size <= high * high
}

/// One step: the gyro moves `[roll, pitch]`; while the accelerometer reads gravity, `1000 - gyro_weight` thousandths of its angle are mixed in.
/// Accel in milli-g, gyro in milli-degrees per second, `dt_us` in microseconds, angles in centi-degrees.
pub fn step(tilt: [i32; 2], accel_mg: [i32; 3], gyro_mdps: [i32; 3], dt_us: u32, gyro_weight: u32) -> [i32; 2] {
    let [ax, ay, az] = accel_mg;
    // mdps * us / 10_000_000 = centi-degrees.
    let turned = |rate: i32| (rate as i64 * dt_us as i64 / 10_000_000) as i32;
    let gyro = [tilt[0] + turned(gyro_mdps[0]), tilt[1] + turned(gyro_mdps[1])];
    if !reads_gravity(accel_mg) {
        return gyro;
    }
    let mag_yz = isqrt((ay as i64 * ay as i64 + az as i64 * az as i64) as u64) as i32;
    let accel = [atan2_cdeg(ay, az), atan2_cdeg(-ax, mag_yz)];
    let a = gyro_weight as i32;
    let b = 1000 - a;
    [(a * gyro[0] + b * accel[0]) / 1000, (a * gyro[1] + b * accel[1]) / 1000]
}
