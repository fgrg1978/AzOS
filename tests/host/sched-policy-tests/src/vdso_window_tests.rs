// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::vdso_window::fits;

const PAGE: usize = 4096;
const FLOOR: usize = 0x40_0000;
const CEILING: usize = 0x6000_0000;

/// An object that fits the window is mapped, at the floor and up to the ceiling exactly.
///
/// **Canary.** `fits` false for a window that touches the ceiling: the largest object is refused.
#[test]
fn vdso_inside_window_fits() {
    assert!(fits(FLOOR, 2, 2 * PAGE - 1, PAGE, FLOOR, CEILING));
    assert!(fits(FLOOR, 2, 2 * PAGE, PAGE, FLOOR, CEILING));
    assert!(fits(CEILING - 16 * PAGE, 16, 0, PAGE, FLOOR, CEILING), "ends exactly at the ceiling");
}

/// A base below the floor, off a page boundary, or a run past the ceiling, an
/// overflowing run or pages too few for the image leave every process without the tag.
///
/// **Canary.** Any one condition of `fits` dropped: its case below fits.
#[test]
fn vdso_outside_window_is_refused() {
    assert!(!fits(FLOOR - PAGE, 1, PAGE, PAGE, FLOOR, CEILING), "below the floor");
    assert!(!fits(FLOOR + 1, 1, PAGE, PAGE, FLOOR, CEILING), "off a page");
    assert!(!fits(CEILING - 15 * PAGE, 16, PAGE, PAGE, FLOOR, CEILING), "ends past the ceiling");
    assert!(!fits(CEILING, 1, PAGE, PAGE, FLOOR, CEILING), "starts at the ceiling");
    assert!(!fits(usize::MAX - PAGE + 1, 2, PAGE, PAGE, FLOOR, usize::MAX), "the run wraps");
    assert!(!fits(FLOOR, usize::MAX / PAGE + 1, PAGE, PAGE, FLOOR, CEILING), "the page count overflows");
    assert!(!fits(FLOOR, 1, PAGE + 1, PAGE, FLOOR, CEILING), "the image is larger than its pages");
}
