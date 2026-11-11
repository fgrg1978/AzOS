// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The device generation (`azos_common::devgen`) and its place in a capability's
// extension word (`CapExt::gen`). The refusal itself is tested where the call
// is admitted (syscall-tests `motor_guards`).
//
// The table is process-wide, so each test uses a key of its own.

use azos_common::devgen;
use crate::cap::CapExt;

/// A device never bumped reads 0, a bump moves its generation by one and no
/// other device's, a controller is one unit for every pin of a GPIO badge, and
/// the generation skips 0 when it wraps (0 is what a capability granted before
/// any bump carries, and an entry's absence).
#[test]
fn a_bump_moves_one_device_and_the_generation_skips_zero() {
    assert_eq!(devgen::current(200, 5), 0);
    assert_eq!(devgen::bump(200, 5), Some(1));
    assert_eq!(devgen::bump(200, 5), Some(2));
    assert_eq!((devgen::current(200, 5), devgen::current(200, 6), devgen::current(201, 5)), (2, 0, 0));
    // GPIO: `controller << 8 | pin`; the unit is the controller.
    assert_eq!(devgen::bump(devgen::KEY_GPIO, 3 << 8 | 7), Some(1));
    assert_eq!(devgen::current(devgen::KEY_GPIO, 3 << 8 | 0), 1);
    assert_eq!(devgen::current(devgen::KEY_GPIO, 4 << 8 | 7), 0);
    let mut g = 0;
    for _ in 0..65_535 {
        g = devgen::bump(202, 1).unwrap();
    }
    assert_eq!(g, 0xffff);
    assert_eq!(devgen::bump(202, 1), Some(1), "past 0xffff the generation is 1, never 0");
}

/// The generation rides the extension word between the badge and the rights
/// width, and a word that carries none decodes as it did.
#[test]
fn the_generation_sits_between_the_badge_and_the_rights() {
    let e = CapExt { badge: 0xdead_beef, gen: 0x1234, rights_hi: 0x56 };
    assert_eq!(e.encode(), 0x0056_1234_dead_beef);
    assert_eq!(CapExt::decode(e.encode()), e);
    assert_eq!(CapExt::decode(7), CapExt { badge: 7, gen: 0, rights_hi: 0 });
    assert_eq!(CapExt::NONE.encode(), 0);
}
