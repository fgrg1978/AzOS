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
    prev_error: i32,
    pub out_min: i32,
    pub out_max: i32,
    pub i_max: i32,
}

impl Pid {
    pub const fn new(kp: i32, ki: i32, kd: i32, out_min: i32, out_max: i32) -> Self {
        Pid {
            kp, ki, kd,
            integral: 0,
            prev_error: 0,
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
        let d_error = ((error as i64 - self.prev_error as i64) * 1_000_000 / dt_us as i64) as i32;
        let d = (self.kd as i64 * d_error as i64 / 1000) as i32;
        self.prev_error = error;

        let out = p + i + d;
        if out > self.out_max { self.out_max }
        else if out < self.out_min { self.out_min }
        else { out }
    }

    pub fn reset(&mut self) {
        self.integral = 0;
        self.prev_error = 0;
    }
}
