// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `acq_ns` is vDSO monotonic nanoseconds. 0 means unknown and is never fresh. A record of several reads stamps the first.

pub const SENSOR_SAMPLE_FLAG_SYNTHETIC: u16 = 1 << 0;

pub const fn sample_is_fresh_ns(acq_ns: u64, now_ns: u64, max_age_ns: u64) -> bool {
    acq_ns != 0 && acq_ns <= now_ns && now_ns - acq_ns < max_age_ns
}

pub mod instance {
    pub const IMU: u32 = 0;
    pub const ODOM: u32 = 1;
    pub const ENCODER: u32 = 2;
    pub const RANGE: u32 = 3;
    pub const BATTERY: u32 = 4;
    pub const GPS: u32 = 5;
    pub const LIDAR: u32 = 6;
    pub const FLAGS: u32 = 7;
    pub const CAMERA: u32 = 8;
    pub const POWER: u32 = 9;
    pub const IMU_TEMP: u32 = 10;
    /// Thermal-zone sensors follow these numbers.
    pub const COUNT: usize = 11;
}

pub const STALE_PERIODS: u64 = 5;

pub const fn max_age_ns(rate_hz: u32, floor_ns: u64) -> u64 {
    let periods = if rate_hz == 0 { 0 } else { STALE_PERIODS * 1_000_000_000 / rate_hz as u64 };
    if periods > floor_ns { periods } else { floor_ns }
}
