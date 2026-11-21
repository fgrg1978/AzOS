// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Height hold from a downward rangefinder.
//!
//! The trim is added to the pilot or autopilot throttle and clamped to
//! ±`TERRAIN_MAX_TRIM`. AGL is the rangefinder reading.

use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

/// Hover height used until a caller sets one, in mm.
pub const TERRAIN_DEFAULT_AGL_MM: i32 = 3_000;
/// Throttle units per metre of height error. At 100, one metre of error commands 100 units.
pub const TERRAIN_KP: i32 = 100;
/// Throttle units per metre per second of error rate.
pub const TERRAIN_KD: i32 = 50;
/// Largest trim the loop may add, so a wild range cannot take the throttle.
pub const TERRAIN_MAX_TRIM: i32 = 200;
/// Shortest range trusted, in mm. Closer than this counts as no surface.
pub const TERRAIN_RANGE_MIN_MM: i32 = 100;
/// Longest range trusted, in mm. Beyond this the loop lets go.
pub const TERRAIN_RANGE_MAX_MM: i32 = 10_000;

static TERRAIN_ENABLED:    AtomicBool = AtomicBool::new(false);
static TERRAIN_TARGET_AGL: AtomicI32  = AtomicI32::new(TERRAIN_DEFAULT_AGL_MM);
static TERRAIN_PREV_ERROR: AtomicI32  = AtomicI32::new(0);
static TERRAIN_TRIM:       AtomicI32  = AtomicI32::new(0);

pub fn terrain_set_enabled(en: bool) {
    TERRAIN_ENABLED.store(en, Ordering::Relaxed);
    if !en {
        TERRAIN_TRIM.store(0, Ordering::Relaxed);
        TERRAIN_PREV_ERROR.store(0, Ordering::Relaxed);
    }
}

pub fn terrain_is_enabled() -> bool { TERRAIN_ENABLED.load(Ordering::Relaxed) }

/// Desired height above ground, in mm. Raised to `TERRAIN_RANGE_MIN_MM` if the caller asks for less.
pub fn terrain_set_target_agl(agl_mm: i32) {
    TERRAIN_TARGET_AGL.store(agl_mm.max(TERRAIN_RANGE_MIN_MM), Ordering::Relaxed);
}

/// Desired height above ground, in mm.
pub fn terrain_target_agl() -> i32 { TERRAIN_TARGET_AGL.load(Ordering::Relaxed) }

/// Throttle trim to add to the base throttle. Negative asks for less throttle.
///
/// Returns 0 while the loop is off. A range outside
/// `TERRAIN_RANGE_MIN_MM`..=`TERRAIN_RANGE_MAX_MM` keeps the last trim and
/// leaves the derivative state where it was. `dt_ms` is the step in milliseconds.
pub fn terrain_update(range_mm: i32, dt_ms: u32) -> i32 {
    if !TERRAIN_ENABLED.load(Ordering::Relaxed) { return 0; }
    if range_mm < TERRAIN_RANGE_MIN_MM || range_mm > TERRAIN_RANGE_MAX_MM {
        // Unusable range. Hold the trim already stored.
        return TERRAIN_TRIM.load(Ordering::Relaxed);
    }

    let target   = TERRAIN_TARGET_AGL.load(Ordering::Relaxed);
    let error    = target - range_mm;
    let prev_err = TERRAIN_PREV_ERROR.load(Ordering::Relaxed);
    let dt       = dt_ms as i32;

    let p_term = TERRAIN_KP * error / 1_000;
    let d_term = if dt > 0 {
        TERRAIN_KD * (error - prev_err) * 1_000 / dt / 1_000
    } else {
        0
    };

    let trim = (p_term + d_term).clamp(-TERRAIN_MAX_TRIM, TERRAIN_MAX_TRIM);

    TERRAIN_PREV_ERROR.store(error, Ordering::Relaxed);
    TERRAIN_TRIM.store(trim, Ordering::Relaxed);
    trim
}

/// Last trim stored by [`terrain_update`].
pub fn terrain_trim() -> i32 { TERRAIN_TRIM.load(Ordering::Relaxed) }

/// `(target_agl_mm, trim, enabled)`.
pub fn terrain_status() -> (i32, i32, bool) {
    (
        TERRAIN_TARGET_AGL.load(Ordering::Relaxed),
        TERRAIN_TRIM.load(Ordering::Relaxed),
        TERRAIN_ENABLED.load(Ordering::Relaxed),
    )
}
