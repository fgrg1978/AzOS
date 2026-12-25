// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What an application draws for one boot.

use azos_crypto::ct::secure_zero;
use azos_crypto::placement::{word_of, Use};

use crate::{fdt, tables::BootServices};

/// Bytes of the firmware's `kaslr-seed` and of its random numbers that the words are made from. The `rng-seed` gets others.
const MIXED: usize = fdt::KASLR_SEED + 32;

/// Fills `seed` for the kernel from the firmware's random numbers and the `kaslr-seed` already in its `tree`. The word returned, under a
/// label of its own, says where the image goes, for an application that may choose. `None`, and `seed` zero, when there is neither.
pub fn draw(bs: &BootServices, tree: &[u8], seed: &mut fdt::Seed) -> Option<u64> {
    seed.fill(0);
    let mut drawn = [0u8; MIXED + fdt::RNG_SEED];
    let random = bs.random(&mut drawn[fdt::KASLR_SEED..]);
    let given = fdt::kaslr_seed(tree);
    drawn[..fdt::KASLR_SEED].copy_from_slice(&given.unwrap_or(0).to_le_bytes());
    let place = (random || given.is_some()).then(|| {
        seed[..fdt::KASLR_SEED].copy_from_slice(&word_of(&drawn[..MIXED], Use::KernelSeed).to_be_bytes());
        seed[fdt::KASLR_SEED..].copy_from_slice(&drawn[MIXED..]);
        word_of(&drawn[..MIXED], Use::ImageFrames)
    });
    secure_zero(&mut drawn);
    place
}
