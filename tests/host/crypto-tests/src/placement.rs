// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The placement words of the boot seed (`azos_crypto::placement`).

use azos_crypto::hkdf::hkdf;
use azos_crypto::placement::{boot_words, word, Use};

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

/// What the build does not move gets no word, and each word is its own use's.
/// **Mutants** `kstack-word-unasked`, `module-word-unasked`: red.
// covers: CONFIG_KASLR_KSTACK test
// covers: CONFIG_KASLR_MODULE test
#[test]
fn only_asked_places_move() {
    let (stacks, module) = (Some(word(SEEDS[0], Use::TaskStacks)), Some(word(SEEDS[0], Use::ModulePool)));
    for (ask, want) in [((true, true), (stacks, module)), ((true, false), (stacks, None)), ((false, true), (None, module)), ((false, false), (None, None))] {
        assert_eq!(boot_words(SEEDS[0], ask.0, ask.1), want, "{ask:?}");
    }
    let kernel = include_str!("../../../../kernel/src/boot/placement.rs");
    assert!(kernel.contains("boot_words(seed, azos_limits::KASLR_KSTACK, azos_limits::KASLR_MODULE)"));
}
