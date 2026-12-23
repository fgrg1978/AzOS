// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Split out so a host test can `#[path]` it alone. `lib.rs` does not build on the host, and nothing here names an external crate.

/// Gains are stored × 1000.
#[derive(Clone, Copy)]
pub struct Pid {
    pub kp: i32,
    pub ki: i32,
    pub kd: i32,
    integral: i32,
    /// `None` until the first sample: a slope from nothing is no slope.
    prev_error: Option<i32>,
    pub out_min: i32,
    pub out_max: i32,
    pub i_max: i32,
}

impl Pid {
    pub const fn new(kp: i32, ki: i32, kd: i32, out_min: i32, out_max: i32) -> Self {
        Pid {
            kp, ki, kd,
            integral: 0,
            prev_error: None,
            out_min, out_max,
            // Clamp the raw integral so ki*integral/1000 stays within ±out_max. Without the /ki the ceiling is ki times too high and anti-windup never engages.
            i_max: out_max.saturating_mul(1000) / if ki > 0 { ki } else { 1 },
        }
    }

    /// `error` is setpoint minus measurement. `dt_us` is the step in microseconds.
    pub fn update(&mut self, error: i32, dt_us: u32) -> i32 {
        if dt_us == 0 { return 0; }

        let p = (self.kp as i64 * error as i64 / 1000) as i32;

        self.integral += (error as i64 * dt_us as i64 / 1_000_000) as i32;
        if self.integral > self.i_max { self.integral = self.i_max; }
        if self.integral < -self.i_max { self.integral = -self.i_max; }
        let i = (self.ki as i64 * self.integral as i64 / 1000) as i32;

        // Widen before the subtract. An overflowing i32 difference aborts (`overflow-checks`, `panic = "abort"`). MPU-6050 samples fit in i16; SITL can pass a larger one.
        let d_error = ((error as i64 - self.prev_error.unwrap_or(error) as i64) * 1_000_000 / dt_us as i64) as i32;
        let d = (self.kd as i64 * d_error as i64 / 1000) as i32;
        self.prev_error = Some(error);

        let out = p + i + d;
        if out > self.out_max { self.out_max }
        else if out < self.out_min { self.out_min }
        else { out }
    }

    pub fn reset(&mut self) {
        self.integral = 0;
        self.prev_error = None;
    }
}

pub struct FlightPid {
    /// Roll, pitch, yaw. Outer loop, around 250 Hz. Its output is a rate setpoint.
    pub angle_pid: [Pid; 3],
    /// Roll, pitch, yaw. Inner loop, around 1 kHz. Its output is a mixer correction.
    pub rate_pid: [Pid; 3],
    /// Altitude hold, around 50 Hz. Its output is a throttle offset.
    pub alt_pid: Pid,
}

impl FlightPid {
    /// The clamps are the units each loop speaks.
    pub const fn new() -> Self {
        // Output is a rate setpoint, milli-degrees per second.
        let angle = Pid::new(4500, 500, 0, -30000, 30000);
        // Output is a mixer correction.
        let rate = Pid::new(1200, 300, 100, -500, 500);
        // Output is a throttle offset.
        let alt = Pid::new(2000, 200, 500, -300, 300);

        FlightPid {
            angle_pid: [angle, angle, angle],
            rate_pid: [rate, rate, rate],
            alt_pid: alt,
        }
    }

    /// `angle_error` is centi-degrees, `gyro_rate` milli-degrees per second, `axis` 0 roll, 1 pitch, 2 yaw, `dt_us` the step. The mixer correction comes back in -500..=500.
    pub fn update_axis(&mut self, angle_error: i32, gyro_rate: i32, axis: usize, dt_us: u32) -> i32 {
        if axis >= 3 { return 0; }

        let target_rate = self.angle_pid[axis].update(angle_error, dt_us);

        // Widen before the subtract. A sentinel gyro (i32::MIN) overflows an i32 difference and aborts the flight loop.
        let rate_error =
            (target_rate as i64 - gyro_rate as i64).clamp(i32::MIN as i64, i32::MAX as i64) as i32;
        self.rate_pid[axis].update(rate_error, dt_us)
    }

    /// `alt_error` is millimetres. The throttle offset comes back in -300..=300.
    pub fn update_alt(&mut self, alt_error: i32, dt_us: u32) -> i32 {
        self.alt_pid.update(alt_error, dt_us)
    }

    pub fn reset(&mut self) {
        for pid in &mut self.angle_pid { pid.reset(); }
        for pid in &mut self.rate_pid { pid.reset(); }
        self.alt_pid.reset();
    }
}
