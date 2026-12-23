// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_flight_math::trig::{atan2_cdeg, FULL_CIRCLE_CDEG};

/// Centidegrees clockwise from north, in 0..36000.
pub(crate) fn bearing_cdeg(east_mm: i32, north_mm: i32) -> i32 {
    atan2_cdeg(east_mm, north_mm).rem_euclid(FULL_CIRCLE_CDEG)
}
