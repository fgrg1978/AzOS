// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The pure side of the update key set (Kconfig `KEY_ROTATION`, cargo feature
//! `key-rotation`): what a chain of records leads to, and how one more is
//! applied, with rotation built in or not. The device's set, its file and its
//! decision records are `keyset_dev.rs`; the design is
//! `Documentation/design/key-rotation.md`.
//!
//! Off, the embedded key is the whole trust: a chain is never read and a
//! record is refused (`Refusal::Disabled`), whatever the volume holds.

use azos_crypto::keyset::{KeySet, Outcome, Refusal, Replay};
use azos_crypto::sig::KEY_LEN;

/// Is key rotation built in? **Canary:** `trust-canary-off-applies` reads it as
/// built in everywhere, and the tests of the off build go red.
pub const ROTATION: bool = cfg!(feature = "key-rotation") || cfg!(feature = "trust-canary-off-applies");

/// Bytes the record chain file may hold: some twenty-five records. A rotation
/// adds one; a chain that is full needs a reflash.
pub const CHAIN_MAX: usize = 4096;

/// The set `chain` leads to from the embedded `anchor`, with the volume's raise-only
/// `min_key_epoch` applied. Off: the anchor alone, and a chain that is there is reported as ignored.
pub fn replay<const N: usize>(anchor: &[u8; KEY_LEN], root: &[u8; KEY_LEN], chain: &[u8], stored_floor: u32, each: impl FnMut(&Outcome)) -> Replay<N> {
    if !ROTATION {
        return Replay {
            set: KeySet::anchor(anchor, root),
            applied: 0,
            stopped: (!chain.is_empty()).then_some((0, Refusal::Disabled)),
        };
    }
    KeySet::replay(anchor, root, chain, stored_floor, each)
}

/// Apply one record to `set`. Off: refused.
pub fn apply<const N: usize>(set: &mut KeySet<N>, rec: &[u8]) -> Outcome {
    if !ROTATION {
        return Outcome { op: 0, seq: 0, key8: 0, floor: set.floor(), result: Err(Refusal::Disabled) };
    }
    set.apply(rec)
}

/// Would `rec` fit after the `chain_len` bytes the chain file holds?
pub const fn chain_has_room(chain_len: usize, rec_len: usize) -> bool {
    chain_len + rec_len <= CHAIN_MAX
}
