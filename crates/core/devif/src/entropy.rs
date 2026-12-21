// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 readers need `READ` on the kernel entropy endpoint and entropy sources need `WRITE`.
//! An unseeded pool returns `NOT_READY` on every build, with no counter-derived fallback.

use crate::outcome::Out;
use azos_idl::azos_interface;

pub const ENTROPY_ID: u32 = 0x454E_5452;

/// The status and outcome take two of the reply's eight words.
pub const DRAW_WORDS: usize = 6;

pub const FEED_WORDS: usize = 6;

#[azos_interface(id = 0x454E_5452, level = 2)]
pub trait Entropy {
    /// Draw 1..=[`DRAW_WORDS`] 64-bit words; the rest are zero. Needs `READ`.
    /// `NOT_READY` while unseeded; `BAD_ARGUMENT` outside the range.
    fn draw(&mut self, words: u32) -> Out<[u64; DRAW_WORDS]>;
    /// Mix the first `n` words from the entropy device. Only `ENTROPY_RING3_FEED=credit` counts them toward seeding.
    /// Needs `WRITE`. An `n` outside 1..=[`FEED_WORDS`] returns `BAD_ARGUMENT`.
    fn feed(&mut self, words: [u64; FEED_WORDS], n: u32) -> Out<()>;
}
