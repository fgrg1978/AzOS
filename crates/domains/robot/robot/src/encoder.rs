// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Simulated wheel encoders. Signed ticks accumulate as motor speed added on each call.
//! Gated on `target_pointer_width = "64"` because `AtomicI64` is not lock-free on RV32.

use core::sync::atomic::{AtomicU32, Ordering};

/// Encoder ticks per simulated metre of travel (compile-time default).
pub const TICKS_PER_M: i64 = 1_000;

/// Distance between wheels in millimetres (compile-time default).
pub const WHEEL_BASE_MM: i64 = 200;

static RT_TICKS_PER_M:  AtomicU32 = AtomicU32::new(1000);
static RT_WHEEL_BASE_MM: AtomicU32 = AtomicU32::new(200);

pub fn ticks_per_m() -> i64 {
    RT_TICKS_PER_M.load(Ordering::Relaxed) as i64
}

pub fn set_ticks_per_m(v: u32) {
    if v > 0 { RT_TICKS_PER_M.store(v, Ordering::Relaxed); }
}

pub fn wheel_base_mm() -> i64 {
    RT_WHEEL_BASE_MM.load(Ordering::Relaxed) as i64
}

pub fn set_wheel_base_mm(v: u32) {
    if v > 0 { RT_WHEEL_BASE_MM.store(v, Ordering::Relaxed); }
}

#[cfg(target_pointer_width = "64")]
mod inner {
    use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};

    static TICKS_L: AtomicI64 = AtomicI64::new(0);
    static TICKS_R: AtomicI64 = AtomicI64::new(0);
    static LAST_TICK: AtomicU64 = AtomicU64::new(0);

    /// Integrate one command at timebase counter `at`; the counts are as old as the last call.
    pub fn encoder_tick(speed_l: i32, speed_r: i32, at: u64) {
        TICKS_L.fetch_add(speed_l as i64, Ordering::Relaxed);
        TICKS_R.fetch_add(speed_r as i64, Ordering::Relaxed);
        LAST_TICK.store(at, Ordering::Release);
    }

    pub fn encoder_read() -> (i64, i64) {
        (TICKS_L.load(Ordering::Relaxed), TICKS_R.load(Ordering::Relaxed))
    }

    /// The stamp is the last `encoder_tick` (0 = never): the counts are the integral of the command, so a reader sees their real age when the integrator stops.
    pub fn encoder_read_stamped() -> ((i64, i64), u64) {
        let at = LAST_TICK.load(Ordering::Acquire);
        (encoder_read(), at)
    }

    pub fn encoder_reset() {
        TICKS_L.store(0, Ordering::Relaxed);
        TICKS_R.store(0, Ordering::Relaxed);
        LAST_TICK.store(0, Ordering::Release);
    }
}

#[cfg(target_pointer_width = "64")]
pub use inner::{encoder_tick, encoder_read, encoder_read_stamped, encoder_reset};

// RV32 stubs. The encoder is not available (`AtomicI64` is not lock-free).
#[cfg(target_pointer_width = "32")]
pub fn encoder_tick(_speed_l: i32, _speed_r: i32, _at: u64) {}
#[cfg(target_pointer_width = "32")]
pub fn encoder_read() -> (i64, i64) { (0, 0) }
#[cfg(target_pointer_width = "32")]
pub fn encoder_read_stamped() -> ((i64, i64), u64) { ((0, 0), 0) }
#[cfg(target_pointer_width = "32")]
pub fn encoder_reset() {}
