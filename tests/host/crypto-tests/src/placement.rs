// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The placement words of the boot seed (`azos_crypto::placement`).

use azos_crypto::hkdf::hkdf;
use azos_crypto::placement::{word, Use};

const SEEDS: [u64; 4] = [0x0123_4567_89ab_cdef, 0x0123_4567_89ab_cdee, 1, u64::MAX];

/// Canary: one label for both uses, or the seed itself as a word.
#[test]
fn uses_and_seeds_share_no_word() {
    let mut all: Vec<u64> = SEEDS.iter().flat_map(|&s| Use::ALL.map(|u| word(s, u))).collect();
    all.extend(SEEDS);
    let n = all.len();
    all.sort_unstable();
    all.dedup();
    assert_eq!(all.len(), n);
}

#[test]
fn placement_word_is_hkdf_of_seed_and_label() {
    for u in Use::ALL {
        let mut out = [0u8; 8];
        assert!(hkdf(b"azos kaslr placement v1", &SEEDS[0].to_le_bytes(), u.label(), &mut out));
        assert_eq!(word(SEEDS[0], u), u64::from_le_bytes(out), "{u:?}");
    }
}
