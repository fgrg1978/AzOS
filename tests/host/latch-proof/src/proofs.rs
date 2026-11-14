// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kani harnesses over the shipped estop.rs (`cargo kani`, gate row
//! "proof: e-stop latch"). The latch word is checked from ANY starting word;
//! the bound is the number of operations in a run (`OPS`).

use crate::model::{self, Op};
use crate::estop::ReleaseTarget;

/// Operations per run; a run is every sequence of this length.
const OPS: usize = 3;

fn any_op() -> Op {
    match kani::any::<u8>() % 3 {
        0 => Op::Activate,
        1 => Op::ReleaseIf { arming: kani::any(), race: kani::any() },
        _ => Op::Release,
    }
}

/// The release stamps the clock; the proofs hold for any reading.
#[allow(dead_code)]
fn now_any() -> u64 {
    kani::any()
}

fn any_target() -> ReleaseTarget {
    if kani::any() {
        ReleaseTarget::Latch { arming: kani::any() }
    } else {
        ReleaseTarget::Hold { kind: kani::any(), subject: kani::any() }
    }
}

/// The signature check is abstracted to a coin: the proofs hold whether it
/// accepts or refuses, which is every behaviour a peer can cause.
#[allow(dead_code)]
fn sig_verify_any(_key: &[u8; 32], _sig: &[u8; 64], _msg: &[u8]) -> bool {
    kani::any()
}

// P1, P2, P3
/// Any sequence of latch events and releases (with a raced latch event inside
/// any release) from any starting word keeps every property of `model::step`.
#[kani::proof]
#[kani::stub(beh_test_drivers::timebase::now, now_any)]
#[kani::unwind(7)]
fn latch_holds_under_any_interleaving() {
    model::start(kani::any());
    for _ in 0..OPS {
        model::step(any_op());
    }
}

// P2
/// A release for an older arming never clears a newer latch: read the word,
/// let any number of latch events land, release with the old word.
#[kani::proof]
#[kani::stub(beh_test_drivers::timebase::now, now_any)]
#[kani::unwind(7)]
fn release_for_an_older_arming_is_refused() {
    let start: u64 = kani::any();
    model::start(start);
    let arming = model::counter(crate::estop::estop_state());
    let landed: u8 = kani::any();
    kani::assume(landed >= 1 && landed <= 3);
    for _ in 0..landed {
        model::step(Op::Activate);
    }
    model::step(Op::ReleaseIf { arming, race: false });
    assert!(model::armed(crate::estop::estop_state()), "P2: the newer latch was cleared");
}

// P3
/// The counter advances by exactly one per latch event, modulo 2^63, from any
/// word: strictly up except the single wrap from 2^63-1 to 0, which at one
/// latch event per nanosecond is 292 years away.
#[kani::proof]
fn arming_counter_is_monotonic_modulo_2_63() {
    let start: u64 = kani::any();
    model::start(start);
    crate::estop::estop_activate();
    let after = crate::estop::estop_state();
    let (c0, c1) = (model::counter(start), model::counter(after));
    if c0 == (1 << model::COUNTER_BITS) - 1 {
        assert_eq!(c1, 0, "P3: the wrap goes to 0");
    } else {
        assert_eq!(c1, c0 + 1, "P3: the counter is strictly monotonic");
    }
    assert!(model::armed(after));
}

// P4
/// An accepted warrant is spent: a second one with a nonce not strictly newer
/// is refused, for either target, with any signature.
#[kani::proof]
#[kani::stub(azos_crypto::ed25519::sig_verify, sig_verify_any)]
#[kani::unwind(40)]
fn an_accepted_warrant_cannot_be_replayed() {
    model::provision_key(&[1u8; 32]);
    model::replay_is_refused(any_target(), kani::any(), &kani::any(), any_target(), kani::any(), &kani::any());
}

// P4
/// One nonce buys one release.
#[kani::proof]
#[kani::stub(azos_crypto::ed25519::sig_verify, sig_verify_any)]
#[kani::unwind(40)]
fn one_nonce_buys_one_release() {
    model::provision_key(&[1u8; 32]);
    model::one_nonce_buys_one_release(any_target(), any_target(), kani::any(), &kani::any());
}

// P4
/// With no key provisioned, every release is refused.
#[kani::proof]
#[kani::unwind(40)]
fn no_key_means_no_release() {
    model::no_key_refuses_everything(any_target(), kani::any(), &kani::any());
}

fn any_held() -> Option<crate::estop::Held> {
    let i: u8 = kani::any();
    crate::estop::Held::ALL.get(i as usize).copied()
}

/// The decision record a release past a held source writes; the proof is
/// about the latch word.
#[allow(dead_code)]
fn record_none(_rule: azos_decision::Rule, _verdict: azos_decision::Verdict, _subject: u32, _n: [u64; 3]) {}

// P5
/// A release never leaves the latch clear while a held source asserts its
/// condition: from any word, with any arming and any one held source or none.
#[kani::proof]
#[kani::stub(beh_test_drivers::timebase::now, now_any)]
#[kani::stub(azos_decision::record, record_none)]
#[kani::unwind(6)]
fn a_release_never_clears_past_a_held_source() {
    crate::model::release_past_a_held_source(kani::any(), kani::any(), any_held());
}

/// The clock the P6 run reads, fixed, so the proof knows a source's age.
#[allow(dead_code)]
fn now_fixed() -> u64 {
    P6_NOW
}
const P6_NOW: u64 = 1 << 40;

// P6
/// A held source no longer evaluated holds a release back but for a warrant
/// that names it; a live one always does. From any word, arming, held source,
/// named source and evaluation stamp.
#[kani::proof]
#[kani::stub(beh_test_drivers::timebase::now, now_fixed)]
#[kani::stub(azos_decision::record, record_none)]
#[kani::stub(azos_decision::record_receipt, receipt_none)]
#[kani::unwind(6)]
fn a_release_goes_past_a_held_source_only_dead_and_named() {
    crate::model::release_past_a_dead_source(kani::any(), kani::any(), any_held(), any_held(), kani::any(), P6_NOW);
}

#[allow(dead_code)]
fn receipt_none(_rule: azos_decision::Rule, _verdict: azos_decision::Verdict, _subject: u32, _n: [u64; 3]) -> u64 {
    1
}

// P4, P5
/// The path of every warrant (`release_by_warrant`): from any word, with any
/// arming, nonce, signature and held source, the latch reads clear afterwards
/// only for an accepted warrant of the arming it was in, with no held source.
#[kani::proof]
#[kani::stub(azos_crypto::ed25519::sig_verify, sig_verify_any)]
#[kani::stub(beh_test_drivers::timebase::now, now_any)]
#[kani::stub(azos_decision::record, record_none)]
#[kani::unwind(40)]
fn a_release_by_warrant_clears_only_its_arming_past_no_held_source() {
    crate::model::provision_key(&[1u8; 32]);
    crate::model::release_by_warrant_end_to_end(kani::any(), kani::any(), kani::any(), &kani::any(), any_held());
}

// P4
/// A warrant releases at most the arming it names, and once: from any latch
/// word, with any arming, nonce and signature.
#[kani::proof]
#[kani::stub(azos_crypto::ed25519::sig_verify, sig_verify_any)]
#[kani::stub(beh_test_drivers::timebase::now, now_any)]
#[kani::unwind(40)]
fn a_warrant_releases_only_the_arming_it_names_once() {
    model::provision_key(&[1u8; 32]);
    model::warrant_releases_only_its_arming(kani::any(), kani::any(), kani::any(), &kani::any());
}
