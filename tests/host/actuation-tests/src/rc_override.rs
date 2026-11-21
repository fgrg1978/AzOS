// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The RC override's record (`effect_gate::record_unrefused`): a human taking
//! control is recorded where the enforcer publishes the sticks, on the stop's
//! admission. Recorded when there is room, never refused, never a flush.
//!
//! **Canary** `unrefused-refusable-canary`: the record takes the effect limit
//! of a reversible one, so a queue a command filled refuses it, red.

use crate::effect_gate::{self, record_unrefused, Class, Effect, Refusal, Timing, Why, KIND_MOTOR};
use crate::logger::*;
use crate::medium;
use crate::tests::fresh;

/// The slots a reversible effect may take, written out (see `tests::LIMIT`).
const LIMIT: usize = LOG_QUEUE_CAPACITY - QUEUE_SAFETY_RESERVE;

fn command(tag: u32) -> Effect {
    Effect { kind: KIND_MOTOR, class: Class::Reversible, subject: 0, tid: 7, a0: 0, a1: tag }
}

fn sticks(pct: u32) -> Effect {
    Effect { kind: KIND_MOTOR, class: Class::Reversible, subject: 1, tid: 0x5C, a0: 1, a1: pct }
}

fn effects_on_medium() -> Vec<Effect> {
    let mut out = Vec::new();
    for f in medium::durable() {
        for rec in f.get(LOG_FILE_HEADER_BYTES..).unwrap_or(&[]).chunks_exact(LOG_RECORD_SIZE) {
            let r = LogRecord::decode(rec.try_into().unwrap());
            if r.kind == LOG_EVT_ACTUATOR_CMD && r.flags == LOG_FLAG_EFFECT {
                out.push(Effect::from_payload(&r.payload).expect("a known class"));
            }
        }
    }
    out
}

/// A queue a command stream filled to its effect limit refuses the next
/// command, and still takes the override's record, with the class it has, no
/// flush and nothing evicted. Canary `unrefused-refusable-canary`: red.
#[test]
fn override_recorded_past_effect_limit() {
    let _g = fresh();
    cpu_for_test(Some(0));
    for i in 0..LIMIT as u32 {
        effect_gate::issue(&command(i), &Timing::NONE, || ((), true)).expect("under the limit");
    }
    let r = effect_gate::issue(&command(999), &Timing::NONE, || ((), true));
    assert!(matches!(r, Err(Refusal { why: Why::RingFull, .. })), "the queue is not at its limit: {r:?}");
    assert!(record_unrefused(&sticks(40)), "a full queue refused the operator's record");
    assert_eq!(logger_ring_len(), LIMIT + 1, "the record was flushed, or a command record evicted");
    cpu_for_test(None);
    logger_flusher_pass();
    let got = effects_on_medium();
    assert_eq!(got.len(), LIMIT + 1, "a command record was evicted");
    assert_eq!(got.last(), Some(&sticks(40)));
}

/// Past the stop limit of every queue the record is lost, not forced in:
/// `false`, and no record of the stops is evicted.
#[test]
fn override_lost_past_stop_limit() {
    let _g = fresh();
    for q in 0..LOG_QUEUES {
        cpu_for_test(Some(q));
        for i in 0..LIMIT as u32 {
            effect_gate::issue(&command(i), &Timing::NONE, || ((), true)).unwrap();
        }
    }
    cpu_for_test(Some(0));
    let stop = Effect { class: Class::Safe, a1: 0, ..command(0) };
    for _ in 0..4 * LOG_QUEUES * QUEUE_SAFETY_RESERVE {
        effect_gate::issue(&stop, &Timing::NONE, || ((), true)).expect("a stop");
    }
    let held = logger_ring_len();
    assert!(!record_unrefused(&sticks(60)), "a record past the stop limit");
    assert_eq!(logger_ring_len(), held);
    cpu_for_test(None);
}

/// With no recorder there is nothing to record into, and nothing refuses.
#[test]
fn no_recorder_leaves_override_unrecorded() {
    let _g = fresh();
    logger_shutdown();
    assert!(!record_unrefused(&sticks(30)));
    assert_eq!(logger_ring_len(), 0);
}

/// Lines of `src` that are code, not comments.
fn code(src: &str) -> String {
    src.lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n")
}

/// The override takes its record where it enters (the enforcer, before the
/// sticks are published, with the gate built in), through the unrefused
/// admission and the command channel's own wheel mapping; the control loop
/// that drives from it never calls the gate.
#[test]
fn rc_override_records_at_ingress() {
    let enforce = code(include_str!("../../../../crates/domains/robot/safety-core/src/enforce.rs"));
    let call = enforce.find("rc_record(sticks);").expect("the enforcer records the sticks");
    let publish = enforce.find("RC_OVERRIDE.publish(").expect("the enforcer publishes the sticks");
    assert!(call < publish, "the sticks are published before their record");
    assert!(enforce[..call].trim_end().ends_with("#[cfg(feature = \"effect-gate\")]"));
    let body = &enforce[enforce.find("fn rc_record(").expect("rc_record")..];
    let body = &body[..body.find("\n}").unwrap()];
    assert!(body.contains("record_unrefused(") && body.contains("command_effect("), "{body}");
    let rt = code(include_str!("../../../../crates/domains/robot/safety-core/src/rt_motor.rs"));
    assert!(!rt.contains("effect_gate") && !rt.contains("record_unrefused"), "the control loop calls the gate");
}
