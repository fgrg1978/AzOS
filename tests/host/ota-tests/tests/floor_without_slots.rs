// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `BOOT_SLOTS` off: no floor is raised, so `trusted` is `None` (never 0). Own binary; floor state is process-wide.

use azos_ota_tests::floor;

fn raise(to: u32) -> Option<u32> {
    Some(to)
}

static BACKEND: floor::Backend = floor::Backend { raise };

#[test]
fn without_slots_there_is_no_floor_backend_or_not() {
    assert!(!floor::active());
    for stored in [0, 5] {
        assert_eq!(floor::trusted(stored, false), None, "stored {stored}");
    }
    // Slots on: BOOTMETA is the floor, a fresh volume's 0 included.
    assert_eq!(floor::trusted(5, true), Some(5));
    assert_eq!(floor::trusted(0, true), Some(0));
    // Backend at 7: slots take max(7, BOOTMETA), never a missing 0; no slots, no raise.
    floor::install(&BACKEND, 7);
    assert_eq!(floor::trusted(0, true), Some(7));
    assert_eq!(floor::trusted(9, true), Some(9));
    for stored in [0, 9] {
        assert_eq!(floor::trusted(stored, false), None, "stored {stored}");
    }
}
