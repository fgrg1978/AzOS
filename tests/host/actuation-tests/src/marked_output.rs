// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An output the topology marks is judged by the shipping gate as a wheel is: its envelope, its record, the latched stop.

use crate::effect_gate::{self, Standing, KIND_OUTPUT};
use crate::estop::{self, ReleaseAuthority};
use crate::logger::{cpu_for_test, logger_ring_len, LOG_QUEUES, LOG_QUEUE_CAPACITY};
use crate::output::issue;
use crate::tests::fresh;
use azos_decision::{Rule, Verdict};

const USER: u32 = 1 << 2;
const AGENT: u32 = 1 << 3;
const SLOW: u8 = 2;
const CONTAINED: u8 = 3;

const PWM: u16 = 10;
const CHANNEL: u32 = 3;

const PERSON: u32 = 0xB5_0001;
const HELPER: u32 = 0xB5_0002;
const HELD: u32 = 0xB5_0003;

fn probe(tid: u32) -> (u32, u8) {
    match tid {
        PERSON => (USER, 0),
        HELPER => (AGENT, SLOW),
        HELD => (AGENT, CONTAINED),
        _ => (0, 0),
    }
}

/// Was it admitted, and did the output move?
fn drive(tid: u32, pct: u32) -> (bool, bool) {
    drive_known(tid, pct, true)
}

fn drive_known(tid: u32, pct: u32, stop_known: bool) -> (bool, bool) {
    let mut moved = false;
    let admitted = issue(tid, PWM, CHANNEL, pct, stop_known, &mut || {
        moved = true;
        true
    });
    (admitted.is_some(), moved)
}

const LANDED: (bool, bool) = (true, true);
const REFUSED: (bool, bool) = (false, false);

/// The record of a refusal names the task and the label of the data behind it.
/// **Mutant** `output-kind-uncapped`.
#[test]
fn agent_output_keeps_its_envelope() {
    let _g = fresh();
    effect_gate::set_provenance_probe(probe);
    let base = azos_decision::total();
    let queued = logger_ring_len();
    assert_eq!(drive(HELPER, 31), REFUSED);
    assert_eq!(logger_ring_len(), queued, "a refused move left a record on the ring");
    let mut refusals = Vec::new();
    azos_decision::for_each(|r| {
        if r.seq > base && r.rule == Rule::ProvenanceMeet as u8 {
            refusals.push((r.verdict, r.subject, r.n));
        }
    });
    assert_eq!(refusals, vec![(Verdict::Refuse as u8, HELPER, [1, AGENT as u64, SLOW as u64])]);

    assert_eq!(drive(HELPER, 30), LANDED);
    assert_eq!(logger_ring_len(), queued + 1, "a move is recorded before it runs");
    assert_eq!(drive(PERSON, 100), LANDED);
    assert_eq!(logger_ring_len(), queued + 2);
    assert_eq!(effect_gate::level_of(HELPER, KIND_OUTPUT), SLOW);
}

/// **Mutants** `output-stop-reversible`, `output-latch-unasked`, `output-latch-cuts-stop`.
#[test]
fn output_stop_lands_when_latched() {
    let _g = fresh();
    effect_gate::set_provenance_probe(probe);
    assert_eq!(drive(HELD, 1), REFUSED);
    assert_eq!(drive(HELD, 0), LANDED, "a stop under containment");
    effect_gate::set_envelope_probe(|_, _| Standing::Gone);
    let ended = (drive(PERSON, 1), drive(PERSON, 0));
    effect_gate::clear_envelope_probe_for_test();
    assert_eq!(ended, (REFUSED, LANDED), "a stop for a task that has ended");

    assert!(estop::estop_stop(estop::ESTOP_ACTION_REMOTE_FRAME, 0));
    let queued = logger_ring_len();
    assert_eq!(drive(PERSON, 1), REFUSED, "a move under the latched stop");
    assert_eq!(logger_ring_len(), queued, "it would fill the queue the stops need");
    for tid in [PERSON, HELPER, HELD] {
        assert_eq!(drive(tid, 0), LANDED, "a stop under the latched stop");
    }
    assert_eq!(drive_known(PERSON, 100, false), LANDED, "a write nobody can read may be the stop");
    assert_eq!(drive_known(HELPER, 100, false), REFUSED, "and stays inside its envelope");
    estop::estop_release(ReleaseAuthority::for_test());
    assert_eq!(drive(PERSON, 1), LANDED);
}

/// A stop runs with the queues full, and its caller is told that no record was kept.
/// **Mutant** `output-lost-record-untold`.
#[test]
fn unrecorded_stop_is_told() {
    let _g = fresh();
    effect_gate::set_provenance_probe(probe);
    let ask = |pct| {
        let mut ran = false;
        let told = issue(PERSON, PWM, CHANNEL, pct, true, &mut || {
            ran = true;
            true
        });
        (told, ran)
    };
    for q in 0..LOG_QUEUES {
        cpu_for_test(Some(q));
        while ask(1) == (Some(true), true) {}
    }
    let most = LOG_QUEUES * LOG_QUEUE_CAPACITY;
    let kept = (0..=most).take_while(|_| ask(0) == (Some(true), true)).count();
    let full = (ask(0), ask(1));
    cpu_for_test(None);
    assert!(kept > 0 && kept < most, "the stops have room of their own, and it ends: {kept}");
    assert_eq!(full, ((Some(false), true), (None, false)));
}

/// The boot hands the gate to the device servers, and names the marks that are none.
/// **Mutants** `output-gate-unwired`, `output-marks-unread`.
#[test]
fn boot_wires_output_gate() {
    let seams = include_str!("../../../../kernel/src/boot/seams.rs");
    assert!(seams.contains("    #[cfg(feature = \"effect-gate\")]\n    azos_devhost::output_gate::set_output_gate(|e, op| azos_actuation::output::issue(e.tid, e.iface, e.badge, e.pct, e.stop_known, op) == Some(true));\n"));
    let topology = include_str!("../../../../kernel/src/boot/topology.rs");
    assert!(topology.contains("\n        azos_devhost::output_gate::say_bad_marks();\n"));
}
