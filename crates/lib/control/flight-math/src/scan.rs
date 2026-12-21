// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

/// Beam cap for one `slam_update_scan`. Matches `azos_nav::SCAN_MAX_POINTS`:
/// a full turn at 1°, not a measured worst case. While `SLAM`'s lock is held
/// that is at most 360 * (8000/100) = 28,800 cell visits.
pub const SLAM_MAX_BEAMS: usize = 360;

/// Prefix shared by both slices, capped at [`SLAM_MAX_BEAMS`].
/// Returns the slices, so the caller has no uncapped length left to use.
pub fn cap_scan<'a>(ranges: &'a [u16], angles_cdeg: &'a [i32]) -> (&'a [u16], &'a [i32]) {
    let n = ranges.len().min(angles_cdeg.len()).min(SLAM_MAX_BEAMS);
    (&ranges[..n], &angles_cdeg[..n])
}
