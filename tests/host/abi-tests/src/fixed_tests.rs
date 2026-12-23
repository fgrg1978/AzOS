// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A versioned struct whose tails follow its fixed fields (`SpawnReq`, `StartupBlock`), read by a later reader and by an
//! earlier one: minor 0 has 64 bytes, minor 1 has 72.

use crate::fixed::{fields, len};

const FIXED: [usize; 2] = [64, 72];

fn written(minor: u16) -> [u8; 80] {
    let mut b: [u8; 80] = core::array::from_fn(|i| 0x80 | i as u8);
    b[2..4].copy_from_slice(&minor.to_le_bytes());
    b
}

/// **Mutant** `fixed-fields-take-the-tail`: the reader copies its own size, and the first tail reads as the new field.
#[test]
fn earlier_minor_keeps_its_tail() {
    let b = written(0);
    let got: [u8; 72] = fields(&b, &FIXED).unwrap();
    assert_eq!(got[..64], b[..64]);
    assert_eq!(got[64..], [0; 8], "what follows is the writer's tail");
    assert_eq!(len(&FIXED, 0), 64, "where that tail starts");
}

#[test]
fn own_and_later_minors_fill() {
    for minor in [1, 2, u16::MAX] {
        let b = written(minor);
        assert_eq!(fields::<72>(&b, &FIXED).unwrap(), b[..72]);
        assert_eq!(len(&FIXED, minor), 72);
    }
}

#[test]
fn short_fixed_fields_are_refused() {
    assert!(fields::<72>(&written(0)[..64], &FIXED).is_some());
    assert!(fields::<72>(&written(0)[..63], &FIXED).is_none());
    assert!(fields::<72>(&written(1)[..64], &FIXED).is_none());
    assert!(fields::<72>(&[], &FIXED).is_none());
}
