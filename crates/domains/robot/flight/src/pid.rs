// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Integer PID, in its own file so a host test can `#[path]` it alone.
//! `lib.rs` pulls in AHRS, GPS, and drivers, which do not build on the
//! host. Nothing here names an external crate.

/// Integer PID. Gains are stored × 1000.
#[derive(Clone, Copy)]
pub struct Pid {
    /// Proportional gain × 1000.
    pub kp: i32,
    /// Integral gain × 1000.
    pub ki: i32,
    /// Derivative gain × 1000.
    pub kd: i32,
    integral: i32,
    prev_error: i32,
    /// Lower bound on the output.
    pub out_min: i32,
    /// Upper bound on the output.
    pub out_max: i32,
    /// Clamp on the raw integral, sized so the I term stays inside the output bounds.
    pub i_max: i32,
}

impl Pid {
    pub const fn new(kp: i32, ki: i32, kd: i32, out_min: i32, out_max: i32) -> Self {
        Pid {
            kp, ki, kd,
            integral: 0,
            prev_error: 0,
            out_min, out_max,
            // Clamp the raw integral so ki*integral/1000 stays within ±out_max.
            // Drop the /ki and the ceiling sits ki times too high, so the
            // anti-windup never engages.
            i_max: out_max.saturating_mul(1000) / if ki > 0 { ki } else { 1 },
        }
    }

    /// One step. `error` is setpoint minus measurement. `dt_us` is the step in microseconds.
    pub fn update(&mut self, error: i32, dt_us: u32) -> i32 {
        if dt_us == 0 { return 0; }

        let p = (self.kp as i64 * error as i64 / 1000) as i32;

        // error·seconds × 1000.
        self.integral += (error as i64 * dt_us as i64 / 1_000_000) as i32;
        if self.integral > self.i_max { self.integral = self.i_max; }
        if self.integral < -self.i_max { self.integral = -self.i_max; }
        let i = (self.ki as i64 * self.integral as i64 / 1000) as i32;

        // Widen before the subtract. An overflowing i32 difference aborts
        // the loop (`overflow-checks`, `panic = "abort"`). The MPU-6050
        // path only yields i16-sized samples. SITL can pass a larger one.
        let d_error = ((error as i64 - self.prev_error as i64) * 1_000_000 / dt_us as i64) as i32;
        let d = (self.kd as i64 * d_error as i64 / 1000) as i32;
        self.prev_error = error;

        let out = p + i + d;
        if out > self.out_max { self.out_max }
        else if out < self.out_min { self.out_min }
        else { out }
    }

    /// Zero the integrator and the saved error.
    pub fn reset(&mut self) {
        self.integral = 0;
        self.prev_error = 0;
    }
}
