// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::ring3_priority;
const FLOOR: u32 = 12;
const CEIL: u32 = 30;

#[test]
fn below_the_floor_is_raised_and_flagged() {
    // The earlier `autorun` row: hard_rt priority 0 → 8 after its class
    // range; either way it must land on 12, flagged.
    assert_eq!(ring3_priority(0, FLOOR, CEIL), (12, true));
    assert_eq!(ring3_priority(8, FLOOR, CEIL), (12, true));
    assert_eq!(ring3_priority(11, FLOOR, CEIL), (12, true));
}

#[test]
fn inside_the_band_is_untouched() {
    for p in FLOOR..=CEIL {
        assert_eq!(ring3_priority(p, FLOOR, CEIL), (p, false), "priority {p}");
    }
}

#[test]
fn above_the_ceiling_is_capped_not_flagged() {
    assert_eq!(ring3_priority(31, FLOOR, CEIL), (30, false));
    assert_eq!(ring3_priority(u32::MAX, FLOOR, CEIL), (30, false));
}
