//! The same statements as `proofs.rs`, over an enumerated state space, so the
//! host suite checks them where Kani is not installed. The bound: runs of
//! `DEPTH` operations from `STARTS`, every `seen` drawn from the words the run
//! has met plus `EDGE_SEEN`; every pair of warrants over `NONCES`.

use crate::estop::{self, ReleaseTarget, RELEASE_CONTEXT, RELEASE_MSG_LEN, RELEASE_PURPOSE_HOLD, RELEASE_PURPOSE_LATCH};
use crate::model::{self, Op, Sig};
use ed25519_dalek::{Signer, SigningKey};
use std::sync::Mutex;

const DEPTH: usize = 4;
/// Words a run starts from: fresh, armed, either side of the counter's wrap.
const STARTS: [u32; 12] = [
    0, 1, 2, 3, 0x7FFF_FFFE, 0x7FFF_FFFF, 0x8000_0000, 0x8000_0001, 0xFFFF_FFFC, 0xFFFF_FFFD, 0xFFFF_FFFE, 0xFFFF_FFFF,
];
const EDGE_SEEN: [u32; 3] = [0, 1, u32::MAX];

/// The latch word is one process-wide static, the operator key and nonce floor
/// another: one test at a time.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn run(start: u32, seq: &mut Vec<Op>, seen_pool: &mut Vec<u32>, visited: &mut u64) {
    // Replays the prefix from the start word: the shipped statics keep no history.
    if seq.len() == DEPTH {
        return;
    }
    let mut ops = vec![Op::Activate, Op::Release];
    for &s in seen_pool.iter() {
        ops.push(Op::ReleaseIf { seen: s, race: false });
        ops.push(Op::ReleaseIf { seen: s, race: true });
    }
    for op in ops {
        seq.push(op);
        model::start(start);
        let mut pool = seen_pool.clone();
        for &o in seq.iter() {
            model::step(o);
            let w = estop::estop_state();
            if !pool.contains(&w) {
                pool.push(w);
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
        let mut pool: Vec<u32> = EDGE_SEEN.to_vec();
        pool.push(start);
        pool.push(start ^ 1);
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
            let seen = estop::estop_state();
            for _ in 0..landed {
                model::step(Op::Activate);
            }
            model::step(Op::ReleaseIf { seen, race: false });
            assert!(model::armed(estop::estop_state()), "start {start:#x}, {landed} latch events: the newer latch was cleared");
        }
    }
    model::start(0);
}

#[test]
fn the_arming_counter_is_monotonic_modulo_2_31() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let wrap = (1u32 << model::COUNTER_BITS) - 1;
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

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

/// The operator's warrant: the layout `estop::release_message` builds, over the
/// all-zero device id of a development build.
fn sign(target: ReleaseTarget, nonce: u64) -> Sig {
    let (purpose, kind, subject) = match target {
        ReleaseTarget::Latch => (RELEASE_PURPOSE_LATCH, 0, 0),
        ReleaseTarget::Hold { kind, subject } => (RELEASE_PURPOSE_HOLD, kind, subject),
    };
    let c = RELEASE_CONTEXT.len();
    let mut msg = [0u8; RELEASE_MSG_LEN];
    msg[..c].copy_from_slice(RELEASE_CONTEXT);
    msg[c] = purpose;
    msg[c + 17] = kind;
    msg[c + 18..c + 20].copy_from_slice(&subject.to_be_bytes());
    msg[c + 20..].copy_from_slice(&nonce.to_be_bytes());
    key().sign(&msg).to_bytes()
}

fn fresh() {
    estop::test_reset_operator_authority();
    model::provision_key(&key().verifying_key().to_bytes());
}

const TARGETS: [ReleaseTarget; 2] = [ReleaseTarget::Latch, ReleaseTarget::Hold { kind: 1, subject: 5 }];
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
