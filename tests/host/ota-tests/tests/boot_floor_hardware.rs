// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The boot asks the epoch floor the hardware backend holds, not only BOOTMETA's:
//! a volume whose record was rolled back to 0 still refuses an older signed set.
//! Its own test binary: the backend is installed once per process.

use azos_ota_tests::{floor, pure};

fn raise(to: u32) -> Option<u32> {
    Some(to)
}

static BACKEND: floor::Backend = floor::Backend { raise };

#[test]
fn a_rolled_back_record_does_not_lower_the_floor_the_boot_asks() {
    floor::install(&BACKEND, 7);
    let volume_floor = 0; // BOOTMETA replaced by an older copy
    let lifted = floor::lift(volume_floor);
    assert_eq!(lifted, 7);
    assert_eq!(
        pure::ota_boot_floor_pure(pure::SLOT_B, 1, 5, 0, lifted),
        Err(pure::BootFloorRefusal::EpochBelowFloor { epoch: 5, floor: 7 })
    );
    assert_eq!(pure::ota_boot_floor_pure(pure::SLOT_B, 1, 7, 0, lifted), Ok(()));
}
