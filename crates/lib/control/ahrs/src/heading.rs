// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Heading step of the filter. Free of drivers, so the host tests include it by path.

use azos_flight_math::trig::FULL_CIRCLE_CDEG;

/// One step of the heading, centi-degrees clockwise from north, in 0..36000. The IMU counts a turn to the left as positive, `rate_left_mdps` in milli-degrees per second.
/// `course_cdeg` is the GPS course: `1000 - gyro_weight` thousandths of the way to it, by the shorter side, are mixed in.
pub fn step(heading_cdeg: i32, rate_left_mdps: i32, dt_us: u32, course_cdeg: Option<i32>, gyro_weight: u32) -> i32 {
    // mdps * us / 10_000_000 = centi-degrees.
    let turned = (-(rate_left_mdps as i64) * dt_us as i64 / 10_000_000) as i32;
    let by_gyro = (heading_cdeg + turned).rem_euclid(FULL_CIRCLE_CDEG);
    let Some(course) = course_cdeg else { return by_gyro };
    let half = FULL_CIRCLE_CDEG / 2;
    let off = (course - by_gyro + half).rem_euclid(FULL_CIRCLE_CDEG) - half;
    (by_gyro + (1000 - gyro_weight as i32) * off / 1000).rem_euclid(FULL_CIRCLE_CDEG)
}
