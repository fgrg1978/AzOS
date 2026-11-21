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

/// Is key rotation built in? **Canary:** `trust-canary-off-applies` reads it as
/// built in everywhere, and the tests of the off build go red.
pub const ROTATION: bool = cfg!(feature = "key-rotation") || cfg!(feature = "trust-canary-off-applies");

/// Bytes a mirror of the record chain may hold: 24 records of the longest the algorithm writes (a
/// post-quantum record is thousands of bytes, so this follows the algorithm). A rotation
/// adds one; a chain that is full needs a reflash.
pub const CHAIN_MAX: usize = azos_crypto::keyset::RECORD_MAX_LEN * 24;

/// The set `chain` leads to from `start`, the embedded keys ([`KeySet::anchors`]), with the
/// volume's raise-only `min_key_epoch` applied and every record judged by `rule`. Off: the embedded
/// keys alone, and a chain that is there is reported as ignored.
pub fn replay<const N: usize>(
    start: &KeySet<N>,
    chain: &[u8],
    stored_floor: u32,
    rule: &RecoveryRule<'_>,
    each: impl FnMut(&Outcome),
) -> Replay<N> {
    if !ROTATION {
        return Replay {
            set: *start,
            applied: 0,
            stopped: (!chain.is_empty()).then_some((0, Refusal::Disabled)),
        };
    }
    let admit = |before: &KeySet<N>, after: &KeySet<N>| {
        if cfg!(feature = "trust-canary-replay-skips-recovery") {
            return Ok(());
        }
        rule.admit(before, after)
    };
    KeySet::replay_from(*start, chain, stored_floor, admit, each)
}

/// Apply one record to `set`, judged by `rule`. Off: refused.
pub fn apply<const N: usize>(set: &mut KeySet<N>, rec: &[u8], rule: &RecoveryRule<'_>) -> Outcome {
    if !ROTATION {
        return Outcome { op: 0, seq: 0, key8: 0, floor: set.floor(), result: Err(Refusal::Disabled) };
    }
    set.apply_admitting(rec, |before, after| rule.admit(before, after))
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
/// `each` sees the outcomes of the mirror kept, as their decision records hold them. `stored_seq` is BOOTMETA's
/// raise-only `min_key_seq`.
pub fn replay_mirrors<const N: usize>(
    start: &KeySet<N>,
    files: [&[u8]; 2],
    stored_floor: u32,
    stored_seq: u32,
    rule: &RecoveryRule<'_>,
    mut each: impl FnMut(&Judged),
) -> Mirrors<N> {
    let a = replay::<N>(start, files[0], stored_floor, rule, |_| {});
    let b = replay::<N>(start, files[1], stored_floor, rule, |_| {});
    let source = usize::from(b.set.seq() > a.set.seq());
    rule.pending.set(false);
    let r = replay::<N>(start, files[source], stored_floor, rule, |o| each(&rule.judged(*o)));
    let good_len = if cfg!(feature = "trust-canary-tail-append") { files[source].len() } else { r.stopped.map_or(files[source].len(), |s| s.0) };
    let cut = ROTATION && !cfg!(feature = "trust-canary-cut-chain") && r.set.seq() < stored_seq;
    Mirrors { replay: r, source, good_len, cut }
}

/// The set in force, as the boot's replay left it.
#[derive(Clone, Copy)]
pub enum InForce<const N: usize> {
    /// Not replayed yet: the embedded key alone.
    Unloaded,
    /// The boot found the chain claimed: nothing verifies until a boot replays it.
    Busy,
    /// What the chain led to, or the last record applied since.
    Set(KeySet<N>),
    /// An enforced boot found the chain cut: nothing verifies, since the shorter chain's set may hold a
    /// key a lost record revoked or retired.
    Cut,
}

/// The set in force after the boot's replay. A cut chain under enforcement leaves none: the embedded
/// keys or a prefix of the chain would bring back what the cut-off records retired. Unenforced, the
/// replay's set stands, the volume's floor applied. **Canary:** `trust-canary-cut-keeps-set` keeps
/// the replay's set when enforced.
pub fn in_force_after_load<const N: usize>(m: &Mirrors<N>, enforced: bool) -> InForce<N> {
    if m.cut && enforced && !cfg!(feature = "trust-canary-cut-keeps-set") {
        InForce::Cut
    } else {
        InForce::Set(m.replay.set)
    }
}

impl<const N: usize> InForce<N> {
    /// The keys that verify; `anchor` is the embedded key's set.
    pub fn keys(&self, anchor: impl FnOnce() -> KeySet<N>) -> KeySet<N> {
        match self {
            InForce::Unloaded => anchor(),
            InForce::Busy | InForce::Cut => KeySet::empty(),
            InForce::Set(s) => *s,
        }
    }
}

/// Why a record is refused before it is read: the boot could not load the set (`Busy`), the chain was cut
/// (`Cut`), or the set in force is not what the mirrors lead to (`Storage`). **Canary:**
/// `trust-canary-busy-storage` holds a busy boot's set as an empty one, which the mirrors call `Storage`.
pub fn refused_before_apply<const N: usize>(held: &InForce<N>, m: &Mirrors<N>) -> Option<Refusal> {
    let held = match held {
        InForce::Busy if cfg!(feature = "trust-canary-busy-storage") => InForce::Set(KeySet::empty()),
        h => *h,
    };
    match held {
        InForce::Busy => Some(Refusal::Busy),
        InForce::Cut => Some(Refusal::Cut),
        _ if m.cut => Some(Refusal::Cut),
        InForce::Set(h) if h.seq() != m.replay.set.seq() => Some(Refusal::Storage),
        _ => None,
    }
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

/// The recovery slot's rule: a record that would retire the key `KERN_R.SIG` is signed with is refused
/// (`Refusal::RecoverySlot`), at the boot's replay as at the console. Recovery is signed at the factory, and
/// a set with nothing that verifies it leaves no way back; a chain provisioned by copying the file is
/// judged at its first boot. A record after which the file's signer verifies passes. When the file is
/// missing, does not parse or names a key the set trusts neither before nor after the record, a record that
/// retires no key still passes; one that retires any is refused in a build that enforces secure boot and
/// passes, said, in one that does not.
pub struct RecoveryRule<'a> {
    r_sig: &'a [u8],
    admitted_seq: u32,
    enforced: bool,
    unprotected: core::cell::Cell<bool>,
    /// The record just judged passed without a recovery signature: its outcome's decision record says so.
    pending: core::cell::Cell<bool>,
}

/// The bit of a `key-rotation` decision record's `op` that says the record retires a key and was admitted
/// without a recovery signature to check it against (a build that does not enforce secure boot).
pub const RECOVERY_UNCHECKED: u64 = 0x100;

/// One outcome of the key set as its decision record holds it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Judged {
    /// What the record did, or why it did not.
    pub outcome: Outcome,
    /// It retires a key and was admitted with no recovery signature to protect.
    pub recovery_unchecked: bool,
}

impl Judged {
    /// An outcome the recovery slot's rule had no say in (a refusal before the record was read).
    pub const fn plain(outcome: Outcome) -> Self {
        Judged { outcome, recovery_unchecked: false }
    }

    /// The three numbers of the decision record: [`Outcome::numbers`], `op` carrying [`RECOVERY_UNCHECKED`].
    pub fn numbers(&self) -> [u64; 3] {
        let mut n = self.outcome.numbers();
        if self.recovery_unchecked {
            n[0] |= RECOVERY_UNCHECKED;
        }
        n
    }
}

impl<'a> RecoveryRule<'a> {
    /// `r_sig`: `KERN_R.SIG`'s bytes, empty when there is none. `admitted_seq`: BOOTMETA's `min_key_seq`;
    /// records up to it were admitted on an earlier boot and are not judged again, so a recovery signature
    /// damaged since cannot undo a rotation the device already runs on (**canary:**
    /// `trust-canary-recovery-rejudged` judges them again). `enforced`: secure boot is enforced in this build.
    pub const fn new(r_sig: &'a [u8], admitted_seq: u32, enforced: bool) -> Self {
        RecoveryRule { r_sig, admitted_seq, enforced, unprotected: core::cell::Cell::new(false), pending: core::cell::Cell::new(false) }
    }

    /// `o`, the outcome of the record this rule judged last, as its decision record holds it. **Canary:**
    /// `trust-canary-unchecked-unrecorded` drops the mark.
    pub fn judged(&self, o: Outcome) -> Judged {
        let unchecked = self.pending.replace(false) && o.result.is_ok();
        Judged { outcome: o, recovery_unchecked: unchecked && !cfg!(feature = "trust-canary-unchecked-unrecorded") }
    }

    /// A record that retires a key was admitted without a recovery signature to protect.
    pub fn passed_unprotected(&self) -> bool {
        self.unprotected.get()
    }

    /// Does the record that leads from `before` to `after` keep the recovery slot's signer verifying?
    /// **Canaries:** `trust-canary-recovery-key` admits every record, `trust-canary-recovery-unknown`
    /// admits one that retires a key when there is no signature to tell which.
    pub fn admit<const N: usize>(&self, before: &KeySet<N>, after: &KeySet<N>) -> Result<(), Refusal> {
        use azos_crypto::sig::{Rsig, TrustedKeys};
        let admitted = after.seq() <= self.admitted_seq && !cfg!(feature = "trust-canary-recovery-rejudged");
        if cfg!(feature = "trust-canary-recovery-key") || admitted {
            return Ok(());
        }
        let signer = Rsig::parse(self.r_sig).map(|s| *s.key_id);
        if signer.is_some_and(|id| after.key_by_id(&id).is_some()) {
            return Ok(());
        }
        match signer.filter(|id| before.key_by_id(id).is_some()) {
            Some(_) => Err(Refusal::RecoverySlot),
            None if after.keeps_every_key_of(before) => Ok(()),
            None if self.enforced && !cfg!(feature = "trust-canary-recovery-unknown") => Err(Refusal::RecoverySlot),
            None => {
                self.unprotected.set(true);
                self.pending.set(true);
                Ok(())
            }
        }
    }
}
