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

/// Bytes a mirror of the record chain may hold: 24 records of the longest the algorithm writes (a
/// post-quantum record is thousands of bytes, so this follows the algorithm). A rotation
/// adds one; a chain that is full needs a reflash.
pub const CHAIN_MAX: usize = azos_crypto::keyset::RECORD_MAX_LEN * 24;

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

/// What the two mirrors of the chain (`KEYSET.A`, `KEYSET.B`) lead to.
#[derive(Clone, Copy)]
pub struct Mirrors<const N: usize> {
    /// The replay of the better mirror, the volume's floor applied.
    pub replay: Replay<N>,
    /// Which mirror it is (0 or 1).
    pub source: usize,
    /// Bytes of it that replayed good: where the next record goes (a partial tail is dropped, not built on).
    pub good_len: usize,
    /// The chain is shorter than BOOTMETA's `min_key_seq` remembers: it was cut.
    pub cut: bool,
}

/// Replay both mirrors and keep the one that reaches the higher sequence number (the first on a tie). A
/// write that was cut leaves the other mirror whole, so a cut loses at most the record being written.
/// `each` sees the outcomes of the mirror kept. `stored_seq` is BOOTMETA's raise-only `min_key_seq`.
pub fn replay_mirrors<const N: usize>(
    anchor: &[u8; KEY_LEN],
    root: &[u8; KEY_LEN],
    files: [&[u8]; 2],
    stored_floor: u32,
    stored_seq: u32,
    each: impl FnMut(&Outcome),
) -> Mirrors<N> {
    let a = replay::<N>(anchor, root, files[0], stored_floor, |_| {});
    let b = replay::<N>(anchor, root, files[1], stored_floor, |_| {});
    let source = usize::from(b.set.seq() > a.set.seq());
    let r = replay::<N>(anchor, root, files[source], stored_floor, each);
    let good_len = if cfg!(feature = "trust-canary-tail-append") { files[source].len() } else { r.stopped.map_or(files[source].len(), |s| s.0) };
    let cut = ROTATION && !cfg!(feature = "trust-canary-cut-chain") && r.set.seq() < stored_seq;
    Mirrors { replay: r, source, good_len, cut }
}

/// Where the next record is written: the mirror that was NOT kept, whole, as the kept one's good bytes and the
/// record. The kept mirror is never opened for writing, so no cut can touch it. `None`: no room.
/// **Canary:** `trust-canary-truncating-persist` rewrites the kept mirror in place.
pub fn persist_plan<const N: usize>(m: &Mirrors<N>, rec_len: usize) -> Option<usize> {
    chain_has_room(m.good_len, rec_len).then(|| if cfg!(feature = "trust-canary-truncating-persist") { m.source } else { 1 - m.source })
}

/// The BOOTMETA floors the set in force asks to be held: `(min_key_epoch, min_key_seq)`, raise-only. Held at
/// every boot's replay too, so a chain provisioned by copying the file is protected from the first boot.
/// **Canary:** `trust-canary-load-floors` holds nothing.
pub fn floors_to_hold<const N: usize>(set: &KeySet<N>) -> (u32, u32) {
    if cfg!(feature = "trust-canary-load-floors") { (0, 0) } else { (set.floor(), set.seq()) }
}

/// Does the recovery slot's signature file (`KERN_R.SIG`, empty when there is none) still name a key
/// that verifies in `set`? A record that would retire it is refused: recovery is signed at the factory,
/// and a set with nothing that verifies it leaves no way back. **Canary:** `trust-canary-recovery-key`.
pub fn recovery_survives<const N: usize>(set: &KeySet<N>, r_sig: &[u8]) -> bool {
    use azos_crypto::sig::{Rsig, TrustedKeys};
    if cfg!(feature = "trust-canary-recovery-key") {
        return true;
    }
    Rsig::parse(r_sig).is_none_or(|s| set.key_by_id(s.key_id).is_some())
}
