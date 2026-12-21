// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The loader's seed is handed to the pool once and does not stay behind.

use super::bootseed::{self, MAX};

fn the_seed_is_taken_once_and_cleared() {
    let seed: Vec<u8> = (1..=37).collect();
    bootseed::store(&seed);
    let mut out = [0xffu8; MAX];
    assert_eq!(bootseed::take(&mut out), 37);
    assert_eq!(&out[..37], &seed[..]);
    assert_eq!(&out[37..], &[0xff; MAX - 37], "bytes past the length are untouched");
    assert_eq!(bootseed::residue(), [0; MAX.div_ceil(8)], "the first take clears the stored words");
    assert_eq!(bootseed::take(&mut out), 0, "a second take finds nothing");
    bootseed::store(&[]);
    assert_eq!(bootseed::take(&mut out), 0);
}

fn a_short_buffer_gets_a_prefix_and_the_rest_is_still_cleared() {
    bootseed::store(&[7u8; MAX + 20]);
    let mut out = [0u8; 10];
    assert_eq!(bootseed::take(&mut out), 10);
    assert_eq!(out, [7; 10]);
    assert_eq!(bootseed::residue(), [0; MAX.div_ceil(8)], "the unread suffix is cleared too");
    let mut again = [0xffu8; MAX];
    assert_eq!(bootseed::take(&mut again), 0);
    bootseed::store(&[1; 8]);
    let mut full = [0xffu8; MAX];
    assert_eq!(bootseed::take(&mut full), 8);
    assert_eq!(&full[..8], &[1; 8], "no byte of the earlier seed survives");
    bootseed::store(&[9; MAX]);
    assert_eq!(bootseed::take(&mut []), 0);
    assert_eq!(bootseed::residue(), [0; MAX.div_ceil(8)]);
}

/// One test: both cases share the one static seed.
#[test]
fn loader_seed_handed_over_once() {
    the_seed_is_taken_once_and_cleared();
    a_short_buffer_gets_a_prefix_and_the_rest_is_still_cleared();
}
