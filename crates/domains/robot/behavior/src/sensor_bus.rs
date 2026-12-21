// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One whole acquisition per stream, so a snapshot never mixes two samples. Freshness is the acquisition stamp.

use azos_drv_base::sensors::{value, Sample, Sensor};
use azos_robot_sensors as board;

/// Degrees × 10⁷ (`lat_deg7` / `lon_deg7`) to micro-degrees (`gps_lat_udeg`). Truncates toward zero. One micro-degree is at most 0.11 m.
/// Off by that one decimal digit, a fix lands ten times too far from the equator and the meridian.
pub const fn deg7_to_udeg(deg7: i32) -> i32 {
    deg7 / 10
}

/// A stamp of zero has never been written and is never fresh. A sample exactly `max_age` old has expired.
pub const fn sample_is_fresh(updated_at: u64, now: u64, max_age: u64) -> bool {
    updated_at != 0 && now.saturating_sub(updated_at) < max_age
}

pub struct Sources {
    pub imu: &'static Sensor,
    pub imu_temp: &'static Sensor,
    pub odom: &'static Sensor,
    pub encoder: &'static Sensor,
    pub range: &'static Sensor,
    pub battery: &'static Sensor,
    pub flags: &'static Sensor,
    pub gps: &'static Sensor,
}

pub struct SensorBus(Sources);

struct Latest {
    sensor: &'static Sensor,
    sample: Option<Sample>,
    /// Still usable at the snapshot's time. Always set for [`Latest::of`].
    fresh: bool,
}

impl Latest {
    fn of(sensor: &'static Sensor) -> Self {
        Self { sensor, sample: sensor.latest(), fresh: true }
    }

    fn within(sensor: &'static Sensor, now_ns: u64, floor_ns: u64) -> Self {
        let sample = sensor.latest();
        let max = SensorBus::max_age_ns(sensor, floor_ns);
        let fresh = sample.is_some_and(|s| sample_is_fresh(s.acq_ns, now_ns, max));
        Self { sensor, sample, fresh }
    }

    fn channel<T: TryFrom<i64>>(&self, idx: usize) -> Option<T> {
        T::try_from(value(self.sensor.channels(), self.sample.as_ref()?, idx)?).ok()
    }

    fn live<T: TryFrom<i64>>(&self, idx: usize) -> Option<T> {
        self.fresh.then(|| self.channel(idx)).flatten()
    }
}

impl SensorBus {
    pub const fn new(sources: Sources) -> Self {
        Self(sources)
    }

    pub const fn board() -> Self {
        Self::new(Sources {
            imu: &board::IMU_SENSOR,
            imu_temp: &board::IMU_TEMP_SENSOR,
            odom: &board::ODOM_SENSOR,
            encoder: &board::ENCODER_SENSOR,
            range: &board::RANGE_SENSOR,
            battery: &board::BATTERY_SENSOR,
            flags: &board::FLAGS_SENSOR,
            gps: &board::GPS_SENSOR,
        })
    }

    /// About a hundred periods at the default rate, so one missed sample does not blind the safety layer, and still short of the time a fall takes to matter.
    pub const IMU_FLOOR_NS: u64 = 200_000_000;

    /// Receivers produce 1 to 10 fixes a second, so 200 ms would flap the fence to `Unknown` on a TCG hiccup. At 1 m/s a robot covers 2 m here, small next to any fence radius worth setting.
    pub const GPS_FLOOR_NS: u64 = 2_000_000_000;

    pub const SLOW_FLOOR_NS: u64 = 500_000_000;

    /// Nanoseconds on the vDSO clock: `STALE_PERIODS` of the period its first channel declares, never under `floor_ns`.
    /// The rate comes from Kconfig, so a slow IMU is not held in e-stop just for being slow.
    pub fn max_age_ns(sensor: &Sensor, floor_ns: u64) -> u64 {
        azos_abi::sensor_sample::max_age_ns(sensor.channels().first().map_or(0, |c| c.rate_hz), floor_ns)
    }

    pub fn imu_max_age_ns(&self) -> u64 {
        Self::max_age_ns(self.0.imu, Self::IMU_FLOOR_NS)
    }

    pub fn gps_max_age_ns(&self) -> u64 {
        Self::max_age_ns(self.0.gps, Self::GPS_FLOOR_NS)
    }

    pub fn snapshot(&self, state: &mut crate::types::SensorState) {
        self.snapshot_at(state, azos_time::vdso_ns(azos_time::now()));
    }

    /// Freshness judged at `now_ns` on the vDSO clock, not at the clock's current reading.
    pub fn snapshot_at(&self, state: &mut crate::types::SensorState, now_ns: u64) {
        let s = &self.0;
        // Freshness follows the acquisition stamp. A silent IMU leaves its last sample in the stream. Judging delivery would leave tilt, fall and spin checks on a frozen reading.
        let imu = Latest::within(s.imu, now_ns, Self::IMU_FLOOR_NS);
        state.imu_valid = imu.fresh;
        for i in 0..3 {
            // 1 g upright until the first sample.
            state.accel_mg[i] = imu.channel(i).unwrap_or(if i == 2 { 1000 } else { 0 });
            state.gyro_mdps[i] = imu.channel(3 + i).unwrap_or(0);
        }
        let odom = Latest::of(s.odom);
        state.odom_dist_mm = odom.channel(0).unwrap_or(0);
        state.odom_heading_cdeg = odom.channel(1).unwrap_or(0);
        let enc = Latest::of(s.encoder);
        state.enc_left = enc.channel(0).unwrap_or(0);
        state.enc_right = enc.channel(1).unwrap_or(0);
        // 0 means no reading. Battery checks skip `battery_mv == 0`, so a machine with no fuel gauge is not called empty.
        // A stream that stopped (a converter timeout) also reads 0. Holding the last sag, 6400 mV, would keep the low-battery stop on for good.
        let range = Latest::within(s.range, now_ns, Self::SLOW_FLOOR_NS);
        state.cam_dist_front = range.live(0).unwrap_or(0);
        state.cam_dist_right = range.live(1).unwrap_or(0);
        state.battery_mv = Latest::within(s.battery, now_ns, Self::SLOW_FLOOR_NS).live(0).unwrap_or(0);
        state.temp_cdeg = Latest::within(s.imu_temp, now_ns, Self::IMU_FLOOR_NS).live(0).unwrap_or(0);
        state.sensor_flags = Latest::within(s.flags, now_ns, Self::SLOW_FLOOR_NS).live(0).unwrap_or(0);

        // A stale fix is no fix. Quality and satellite count both go to zero, so `safety::geofence_status` returns `Unknown`. The position is still copied.
        // Age is the receiver's sentence stamp, so a silent receiver that republishes its last fix every period still goes stale.
        let gps = Latest::within(s.gps, now_ns, Self::GPS_FLOOR_NS);
        let gps_fresh = gps.fresh;
        state.gps_lat_udeg = deg7_to_udeg(gps.channel(0).unwrap_or(0));
        state.gps_lon_udeg = deg7_to_udeg(gps.channel(1).unwrap_or(0));
        state.gps_fix = if gps_fresh { gps.channel(3).unwrap_or(0) } else { 0 };
        state.gps_satellites = if gps_fresh { gps.channel(4).unwrap_or(0) } else { 0 };
    }
}

pub static SENSOR_BUS: SensorBus = SensorBus::board();
