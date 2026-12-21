// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! With rotation off, only the embedded key is trusted; records return `Refusal::Disabled`.

use azos_crypto::keyset::{KeySet, Outcome, Refusal, Replay, Role};

/// Canary `trust-canary-off-applies` forces rotation on so off-build tests fail.
pub const ROTATION: bool = cfg!(feature = "key-rotation") || cfg!(feature = "trust-canary-off-applies");

/// A mirror holds 24 maximum-length records for the configured algorithm; a full chain needs a reflash.
pub const CHAIN_MAX: usize = azos_crypto::keyset::RECORD_MAX_LEN * 24;

/// Replay with the raise-only `min_key_epoch`; rotation off ignores the chain and uses embedded keys.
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

pub fn apply<const N: usize>(set: &mut KeySet<N>, rec: &[u8], rule: &RecoveryRule<'_>) -> Outcome {
    if !ROTATION {
        return Outcome { op: 0, seq: 0, key8: 0, floor: set.floor(), result: Err(Refusal::Disabled) };
    }
    set.apply_admitting(rec, |before, after| rule.admit(before, after))
}

pub const fn chain_has_room(chain_len: usize, rec_len: usize) -> bool {
    chain_len + rec_len <= CHAIN_MAX
}

#[derive(Clone, Copy)]
pub struct Mirrors<const N: usize> {
    pub replay: Replay<N>,
    /// Index of the kept mirror, 0 or 1.
    pub source: usize,
    /// Good replayed bytes; a partial tail is dropped rather than extended.
    pub good_len: usize,
    /// The chain is shorter than BOOTMETA's `min_key_seq`.
    pub cut: bool,
}

/// Keep the higher-sequence mirror, first on a tie; `each` sees its outcomes.
/// Only the in-flight record can be lost on a cut write; `stored_seq` is BOOTMETA's raise-only floor.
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

/// Replay both mirrors against BOOTMETA's floors `stored` and the hardware's `held` (update key epoch, module key
/// epoch, sequence): the higher of each holds. Also returns the floors only the chain and `held` vouch for, the
/// ones the hardware may be raised to, so a forged BOOTMETA cannot ratchet it.
pub fn replay_held<'a, const N: usize>(
    start: &KeySet<N>,
    files: [&[u8]; 2],
    stored: [u32; 3],
    held: [u32; 3],
    r_sig: &'a [u8],
    enforced: bool,
    each: impl FnMut(&Judged),
) -> (Mirrors<N>, RecoveryRule<'a>, [u32; 3]) {
    let seq = stored[2].max(held[2]);
    let rule = RecoveryRule::new(r_sig, seq, enforced);
    let mut m = replay_mirrors(start, files, held[0], seq, &rule, each);
    let set = &mut m.replay.set;
    set.lift_floor_of(Role::Module, held[1]);
    let proven = [set.floor(), set.floor_of(Role::Module), set.seq()];
    set.lift_floor(stored[0]);
    set.lift_floor_of(Role::Module, stored[1]);
    (m, rule, proven)
}

/// The proven floors once a record took `before` to `after`: a floor the record raised is the record's.
pub fn proven_after<const N: usize>(proven: [u32; 3], before: &KeySet<N>, after: &KeySet<N>) -> [u32; 3] {
    let own = |role, p| if after.floor_of(role) > before.floor_of(role) { after.floor_of(role) } else { p };
    [own(Role::Update, proven[0]), own(Role::Module, proven[1]), after.seq()]
}

#[derive(Clone, Copy)]
pub enum InForce<const N: usize> {
    /// Before replay, use the embedded key alone.
    Unloaded,
    /// A claimed chain leaves nothing verifying until boot replays it.
    Busy,
    Set(KeySet<N>),
    /// A cut chain may omit a revocation, so enforced boot verifies nothing.
    Cut,
}

/// A cut chain under enforcement leaves no keys; otherwise the replayed set and floor stand.
/// Canary: `trust-canary-cut-keeps-set` keeps the replayed set under enforcement.
pub fn in_force_after_load<const N: usize>(m: &Mirrors<N>, enforced: bool) -> InForce<N> {
    if m.cut && enforced && !cfg!(feature = "trust-canary-cut-keeps-set") {
        InForce::Cut
    } else {
        InForce::Set(m.replay.set)
    }
}

impl<const N: usize> InForce<N> {
    pub fn keys(&self, anchor: impl FnOnce() -> KeySet<N>) -> KeySet<N> {
        match self {
            InForce::Unloaded => anchor(),
            InForce::Busy | InForce::Cut => KeySet::empty(),
            InForce::Set(s) => *s,
        }
    }
}

/// Refuse a busy or cut chain, or a set inconsistent with the mirrors. **Canary:**
/// `trust-canary-busy-storage` makes a busy set appear as `Storage`.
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

/// Write the other mirror whole to preserve the kept mirror; `None` means no room.
/// Canary: `trust-canary-truncating-persist` rewrites the kept mirror in place.
pub fn persist_plan<const N: usize>(m: &Mirrors<N>, rec_len: usize) -> Option<usize> {
    chain_has_room(m.good_len, rec_len).then(|| if cfg!(feature = "trust-canary-truncating-persist") { m.source } else { 1 - m.source })
}

/// Hold raise-only `(min_key_epoch, min_key_seq)` at replay to protect provisioned chains.
/// Canary: `trust-canary-load-floors` holds nothing.
pub fn floors_to_hold<const N: usize>(set: &KeySet<N>) -> (u32, u32) {
    if cfg!(feature = "trust-canary-load-floors") { (0, 0) } else { (set.floor(), set.seq()) }
}

/// Refuse retirement of the `KERN_R.SIG` signer to keep factory recovery verifiable.
/// If its signature is missing, unreadable or unknown, refuse retirements only under enforcement.
pub struct RecoveryRule<'a> {
    r_sig: &'a [u8],
    admitted_seq: u32,
    enforced: bool,
    unprotected: core::cell::Cell<bool>,
    /// Carries an unchecked retirement to its decision record, then clears.
    pending: core::cell::Cell<bool>,
}

/// Decision-record bit for a key retirement admitted without a recovery signature.
pub const RECOVERY_UNCHECKED: u64 = 0x100;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Judged {
    pub outcome: Outcome,
    /// The record retired a key and was admitted without a verifiable recovery signature.
    pub recovery_unchecked: bool,
}

impl Judged {
    pub const fn plain(outcome: Outcome) -> Self {
        Judged { outcome, recovery_unchecked: false }
    }

    /// The decision record's three numbers, with [`RECOVERY_UNCHECKED`] carried in `op`.
    pub fn numbers(&self) -> [u64; 3] {
        let mut n = self.outcome.numbers();
        if self.recovery_unchecked {
            n[0] |= RECOVERY_UNCHECKED;
        }
        n
    }
}

impl<'a> RecoveryRule<'a> {
    /// `r_sig` is `KERN_R.SIG` or empty; `admitted_seq` is BOOTMETA's `min_key_seq`.
    /// Records through that sequence are not rejudged, so later signature damage cannot undo an admitted rotation (**canary:**
    /// `trust-canary-recovery-rejudged` judges them again). `enforced` selects secure boot enforcement.
    pub const fn new(r_sig: &'a [u8], admitted_seq: u32, enforced: bool) -> Self {
        RecoveryRule { r_sig, admitted_seq, enforced, unprotected: core::cell::Cell::new(false), pending: core::cell::Cell::new(false) }
    }

    /// Pass the outcome of the record this rule just judged.
    /// Canary `trust-canary-unchecked-unrecorded` drops its unchecked mark.
    pub fn judged(&self, o: Outcome) -> Judged {
        let unchecked = self.pending.replace(false) && o.result.is_ok();
        Judged { outcome: o, recovery_unchecked: unchecked && !cfg!(feature = "trust-canary-unchecked-unrecorded") }
    }

    /// True once a retirement was admitted without a verifiable recovery signature.
    pub fn passed_unprotected(&self) -> bool {
        self.unprotected.get()
    }

    /// Admit only records that preserve recovery verification under the configured rule.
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
