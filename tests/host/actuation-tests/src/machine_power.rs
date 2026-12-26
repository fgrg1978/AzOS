// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A power-off, a reboot and a suspend are judged by the shipping gate on the data their caller works on.

use crate::effect_gate::{self, Class, Effect, Refusal, Why, KIND_MACHINE_POWER};
use crate::logger::{cpu_for_test, logger_ring_len, LOG_QUEUES};
use crate::tests::fresh;
use azos_common::envelope::PowerOp;
use azos_decision::{Rule, Verdict};

const USER: u32 = 1 << 2;
const AGENT: u32 = 1 << 3;

const PERSON: u32 = 0xB6_0000;
const HELPER: u32 = 0xB6_0010;

const OPS: [PowerOp; 3] = [PowerOp::Off, PowerOp::Reboot, PowerOp::Suspend];

/// `HELPER + n` works on an agent's data held to level `n`.
fn probe(tid: u32) -> (u32, u8) {
    match tid {
        PERSON => (USER, 0),
        HELPER..=0xB6_0013 => (AGENT, (tid - HELPER) as u8),
        _ => (0, 0),
    }
}

fn ask(tid: u32, op: PowerOp) -> Result<(), Refusal> {
    effect_gate::record(&Effect { kind: KIND_MACHINE_POWER, class: Class::Reversible, subject: op as u16, tid, a0: 0, a1: 0 })
}

/// **Mutant** `power-kind-uncapped`.
#[test]
fn held_agent_keeps_machine_up() {
    let _g = fresh();
    effect_gate::set_provenance_probe(probe);
    let queued = logger_ring_len();
    for level in 1..=3u32 {
        for op in OPS {
            let refusal = ask(HELPER + level, op).expect_err("an agent's data took the machine down");
            assert_eq!(refusal.why, Why::Provenance, "level {level} {op:?}");
            let rec = azos_decision::lookup(refusal.receipt).expect("the receipt is a decision record");
            assert_eq!((rec.rule, rec.verdict, rec.subject), (Rule::ProvenanceMeet as u8, Verdict::Refuse as u8, HELPER + level));
            assert_eq!(rec.n, [1, AGENT as u64, level as u64]);
        }
    }
    assert_eq!(logger_ring_len(), queued, "a refused op left a record on the ring");
    for op in OPS {
        assert!(ask(HELPER, op).is_ok(), "full lets {op:?} through");
    }
    assert_eq!(logger_ring_len(), queued + OPS.len(), "an agent's op is recorded before it runs");
}

/// A recorder with no room refuses an agent and never a person.
/// **Mutant** `power-person-recorded`.
#[test]
fn person_powers_off_unrecorded() {
    let _g = fresh();
    effect_gate::set_provenance_probe(probe);
    for q in 0..LOG_QUEUES {
        cpu_for_test(Some(q));
        while ask(HELPER, PowerOp::Off).is_ok() {}
    }
    let queued = logger_ring_len();
    let agent = ask(HELPER, PowerOp::Off).map_err(|r| r.why);
    let person = OPS.map(|op| ask(PERSON, op).is_ok());
    let after = logger_ring_len();
    cpu_for_test(None);
    assert_eq!((agent, person, after), (Err(Why::RingFull), [true; 3], queued));
}

/// The kernel's own hook, which this suite cannot install, judges the caller it is told.
/// **Mutant** `power-ask-current-task`.
#[test]
fn power_ask_names_caller() {
    assert_eq!(OPS.map(|op| op as u8), [1, 2, 3]);
    let kernel = include_str!("../../../../crates/core/actuation/src/envelope.rs");
    assert!(kernel.contains("Ask::Power { op, tid } => Effect { kind: KIND_MACHINE_POWER, class: Class::Reversible, subject: op as u16, tid, a0: 0, a1: 0 },"));
}
