// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where the boot puts what moves besides the kernel image's addresses: one word per use, from the seed of the boot stage that places it.
//! A leaked placement gives neither the seed nor another placement.

use crate::ct::secure_zero;
use crate::hkdf;

const SALT: &[u8] = b"azos kaslr placement v1";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Use {
    TaskStacks,
    ModulePool,
    /// The frames the UEFI application loads the kernel image into.
    ImageFrames,
    /// The `kaslr-seed` that application hands the kernel, whose own words come from it.
    KernelSeed,
}

impl Use {
    pub const ALL: [Use; 4] = [Use::TaskStacks, Use::ModulePool, Use::ImageFrames, Use::KernelSeed];

    pub const fn label(self) -> &'static [u8] {
        match self {
            Use::TaskStacks => b"task stacks",
            Use::ModulePool => b"module pool",
            Use::ImageFrames => b"image frames",
            Use::KernelSeed => b"kernel seed",
        }
    }
}

/// The words of the kernel stacks and of the module pool, each only if the build moves it (Kconfig `KASLR_KSTACK`, `KASLR_MODULE`).
pub fn boot_words(seed: u64, stacks: bool, module: bool) -> (Option<u64>, Option<u64>) {
    (stacks.then(|| word(seed, Use::TaskStacks)), module.then(|| word(seed, Use::ModulePool)))
}

/// [`word_of`] the kernel's 64-bit boot seed.
pub fn word(seed: u64, u: Use) -> u64 {
    let mut ikm = seed.to_le_bytes();
    let w = word_of(&ikm, u);
    secure_zero(&mut ikm);
    w
}

/// The first eight bytes of HKDF-SHA256(salt = `SALT`, ikm = `seed`, info = the use's label).
pub fn word_of(seed: &[u8], u: Use) -> u64 {
    let mut out = [0u8; 8];
    // Eight bytes are always within HKDF's limit.
    let _ = hkdf::hkdf(SALT, seed, u.label(), &mut out);
    let w = u64::from_le_bytes(out);
    secure_zero(&mut out);
    w
}
