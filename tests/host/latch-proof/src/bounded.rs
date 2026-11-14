// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The same statements as `proofs.rs`, over an enumerated state space, so the
//! host suite checks them where Kani is not installed. The bound: runs of
//! `DEPTH` operations from `STARTS`, every `seen` drawn from the words the run
//! has met plus `EDGE_ARMINGS`; every pair of warrants over `NONCES`.

use crate::estop::{self, ReleaseTarget, RELEASE_CONTEXT, RELEASE_MSG_LEN, RELEASE_PURPOSE_HOLD, RELEASE_PURPOSE_LATCH};
use crate::model::{self, Op, Sig};
use ed25519_dalek::{Signer, SigningKey};
use std::sync::Mutex;

const DEPTH: usize = 4;
/// Words a run starts from: fresh, armed, either side of the counter's wrap.
const STARTS: [u64; 12] = [
    0, 1, 2, 3, 0x7FFF_FFFE, 0x7FFF_FFFF, 0x8000_0000, 0x8000_0001, 0xFFFF_FFFF_FFFF_FFFC, 0xFFFF_FFFF_FFFF_FFFD,
    0xFFFF_FFFF_FFFF_FFFE, 0xFFFF_FFFF_FFFF_FFFF,
];
/// Arming numbers offered besides the ones a run has met, 2^63 and above among them.
const EDGE_ARMINGS: [u64; 5] = [0, 1, (1 << 63) - 1, 1 << 63, u64::MAX];

/// The latch word is one process-wide static, the operator key and nonce floor
/// another: one test at a time.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn run(start: u64, seq: &mut Vec<Op>, arming_pool: &mut Vec<u64>, visited: &mut u64) {
    // Replays the prefix from the start word: the shipped statics keep no history.
    if seq.len() == DEPTH {
        return;
    }
    let mut ops = vec![Op::Activate, Op::Release];
    for &a in arming_pool.iter() {
        ops.push(Op::ReleaseIf { arming: a, race: false });
        ops.push(Op::ReleaseIf { arming: a, race: true });
    }
    for op in ops {
        seq.push(op);
        model::start(start);
        let mut pool = arming_pool.clone();
        for &o in seq.iter() {
            model::step(o);
            let a = model::counter(estop::estop_state());
            if !pool.contains(&a) {
                pool.push(a);
            }
        }
        *visited += 1;
        run(start, seq, &mut pool, visited);
        seq.pop();
    }
}

#[test]
fn the_latch_holds_under_every_bounded_interleaving() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let mut visited = 0;
    for &start in &STARTS {
        let mut pool: Vec<u64> = EDGE_ARMINGS.to_vec();
        pool.push(model::counter(start));
        run(start, &mut Vec::new(), &mut pool, &mut visited);
    }
    assert!(visited > 10_000, "the enumeration visited only {visited} runs");
    model::start(0);
}

#[test]
fn a_release_for_an_older_arming_never_clears_a_newer_latch() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    for &start in &STARTS {
        for landed in 1..=3 {
            model::start(start);
            let arming = model::counter(estop::estop_state());
            for _ in 0..landed {
                model::step(Op::Activate);
            }
            model::step(Op::ReleaseIf { arming, race: false });
            assert!(model::armed(estop::estop_state()), "start {start:#x}, {landed} latch events: the newer latch was cleared");
        }
    }
    model::start(0);
}

#[test]
fn the_arming_counter_is_monotonic_modulo_2_63() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let wrap = (1u64 << model::COUNTER_BITS) - 1;
    for &start in &STARTS {
        model::start(start);
        estop::estop_activate();
        let after = estop::estop_state();
        let c0 = model::counter(start);
        let expect = if c0 == wrap { 0 } else { c0 + 1 };
        assert_eq!(model::counter(after), expect, "start {start:#x}");
        assert!(model::armed(after));
    }
    model::start(0);
}

#[test]
fn a_release_never_clears_past_a_held_source() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let (mut relatched, mut cleared) = (0, 0);
    for &start in &STARTS {
        for arming in [0u64, 1, model::counter(start), model::counter(start).wrapping_add(1), (1 << 63) - 1, 1 << 63] {
            for held in core::iter::once(None).chain(estop::Held::ALL.map(Some)) {
                match model::release_past_a_held_source(start, arming, held) {
                    estop::Release::Relatched(_) => relatched += 1,
                    estop::Release::Cleared | estop::Release::ClearedPastDead(_) => cleared += 1,
                    estop::Release::NotAtArming => {}
                }
            }
        }
    }
    assert!(relatched > 0 && cleared > 0, "the enumeration never reached both outcomes ({relatched}, {cleared})");
    model::start(0);
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

/// The operator's warrant: the layout `estop::release_message` builds, over the
/// all-zero device id of a development build.
fn sign(target: ReleaseTarget, nonce: u64) -> Sig {
    let (purpose, kind, subject, arming) = match target {
        ReleaseTarget::Latch { arming } => (RELEASE_PURPOSE_LATCH, 0, 0, arming),
        ReleaseTarget::LatchPastDead { arming, source } => (RELEASE_PURPOSE_LATCH, source.action(), 0, arming),
        ReleaseTarget::Hold { kind, subject } => (RELEASE_PURPOSE_HOLD, kind, subject, 0),
    };
    let c = RELEASE_CONTEXT.len();
    let mut msg = [0u8; RELEASE_MSG_LEN];
    msg[..c].copy_from_slice(RELEASE_CONTEXT);
    msg[c] = purpose;
    msg[c + 17] = kind;
    msg[c + 18..c + 20].copy_from_slice(&subject.to_be_bytes());
    msg[c + 20..c + 28].copy_from_slice(&arming.to_be_bytes());
    msg[c + 28..].copy_from_slice(&nonce.to_be_bytes());
    key().sign(&msg).to_bytes()
}

fn fresh() {
    estop::test_reset_operator_authority();
    model::provision_key(&key().verifying_key().to_bytes());
}

const TARGETS: [ReleaseTarget; 3] = [
    ReleaseTarget::Latch { arming: 1 },
    ReleaseTarget::Latch { arming: 2 },
    ReleaseTarget::Hold { kind: 1, subject: 5 },
];
const NONCES: [u64; 6] = [0, 1, 2, 5, u64::MAX - 1, u64::MAX];

#[test]
fn an_accepted_warrant_cannot_be_replayed() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let mut accepted = 0u32;
    for t1 in TARGETS {
        for n1 in NONCES {
            for t2 in TARGETS {
                for n2 in NONCES {
                    for valid1 in [true, false] {
                        for valid2 in [true, false] {
                            fresh();
                            let s1 = if valid1 { sign(t1, n1) } else { [0u8; 64] };
                            let s2 = if valid2 { sign(t2, n2) } else { [0u8; 64] };
                            accepted += model::replay_is_refused(t1, n1, &s1, t2, n2, &s2) as u32;
                        }
                    }
                }
            }
        }
    }
    assert!(accepted > 0, "no warrant was ever accepted: the enumeration proves nothing");
    estop::test_reset_operator_authority();
}

#[test]
fn one_nonce_buys_one_release() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    for t1 in TARGETS {
        for t2 in TARGETS {
            for n in NONCES {
                fresh();
                model::one_nonce_buys_one_release(t1, t2, n, &sign(t1, n));
            }
        }
    }
    estop::test_reset_operator_authority();
}

#[test]
fn no_key_means_no_release() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    estop::test_reset_operator_authority();
    for t in TARGETS {
        for n in NONCES {
            model::no_key_refuses_everything(t, n, &[0u8; 64]);
        }
    }
}

#[test]
fn a_release_goes_past_a_held_source_only_dead_and_named() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let now = 1u64 << 40;
    beh_test_drivers::clint::set_test_time(now);
    let ticks = estop::HELD_DEAD_TICKS;
    let (mut past_dead, mut held_back) = (0, 0);
    for &start in &STARTS {
        let a = model::counter(start);
        for held in core::iter::once(None).chain(estop::Held::ALL.map(Some)) {
            for past in core::iter::once(None).chain(estop::Held::ALL.map(Some)) {
                for seen in [now, now - ticks, now - ticks - 1, 1] {
                    match model::release_past_a_dead_source(start, a, held, past, seen, now) {
                        estop::Release::ClearedPastDead(_) => past_dead += 1,
                        estop::Release::Relatched(_) if past.is_some() => held_back += 1,
                        _ => {}
                    }
                }
            }
        }
    }
    beh_test_drivers::clint::clear_test_time();
    assert!(past_dead > 0 && held_back > 0, "the enumeration never reached both outcomes ({past_dead}, {held_back})");
    model::start(0);
}

#[test]
fn a_release_by_warrant_clears_only_its_arming_past_no_held_source() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let mut cleared = 0;
    for &start in &STARTS {
        let a = model::counter(start);
        for arming in [a, a.wrapping_add(1), 0] {
            for held in [None, Some(estop::Held::RcKill), Some(estop::Held::Geofence)] {
                for valid in [true, false] {
                    fresh();
                    let sig = if valid { sign(ReleaseTarget::Latch { arming }, 3) } else { [0u8; 64] };
                    model::release_by_warrant_end_to_end(start, arming, 3, &sig, held);
                    cleared += (!model::armed(estop::estop_state()) && model::armed(start)) as u32;
                }
            }
        }
    }
    assert!(cleared > 0, "no warrant ever released: the enumeration proves nothing");
    estop::test_reset_operator_authority();
    model::start(0);
}

#[test]
fn a_warrant_releases_only_the_arming_it_names_once() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let (mut released, mut refused) = (0, 0);
    for start in STARTS.iter().copied().chain([5, 7, 6, 4]) {
        for arming in [0u64, 1, 2, 3, 5, 6, (1 << 63) - 1, 1 << 63, u64::MAX] {
            for nonce in [1u64, 9] {
                fresh();
                let sig = sign(ReleaseTarget::Latch { arming }, nonce);
                model::warrant_releases_only_its_arming(start, arming, nonce, &sig);
                let word = model::counter(start);
                if model::armed(start) && word == arming {
                    released += 1;
                } else {
                    refused += 1;
                }
            }
        }
    }
    assert!(released > 0 && refused > 0, "the enumeration never reached both outcomes ({released}, {refused})");
    estop::test_reset_operator_authority();
    model::start(0);
}
