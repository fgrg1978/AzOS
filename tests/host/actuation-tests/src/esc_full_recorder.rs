// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A flight against a recorder with no room: the motors stay under command and no throttle runs ahead of its record.
use crate::effect_gate::{self, Class, Effect, Timing, KIND_ESC, KIND_MOTOR};
use crate::esc_rule::{esc_needs_record, esc_write_recorded, EscWrite, ESC_RECORD_STEP_TENTHS};
use crate::ext_conformance::{fresh, install};
use crate::logger::*;
use azos_ext_api::{Manifest, Provider, API_LEVEL};

static ESC: Manifest = Manifest {
    name: "esc",
    api_level: API_LEVEL,
    providers: &[Provider { name: "esc", kinds: &[KIND_ESC], stop: || {}, panic_stop: || {}, on_latch: None, ready: None }],
    hooks: &[],
};

/// One channel: what it runs at, and what its record says.
struct Motor {
    throttle: u16,
    recorded: u16,
}

impl Motor {
    /// The wiring of `actuation::esc_throttle_gate`, over the real gate and queues.
    fn ask(&mut self, tenths: u16) -> EscWrite {
        let room = !matches!(effect_room(), EffectRoom::Full { .. });
        let throttle = &mut self.throttle;
        let done = esc_write_recorded(self.recorded, tenths, room, &mut |down, t, write| {
            let e = Effect {
                kind: KIND_ESC,
                class: if down { Class::Safe } else { Class::Reversible },
                subject: 2, tid: 7, a0: 0, a1: (t / 10) as u32,
            };
            let mut stood = false;
            effect_gate::issue_served(&e, &mut || { stood = write(t); stood }).then_some(stood)
        }, &mut |t| { *throttle = t; true });
        if let Some(t) = done.recorded {
            self.recorded = t;
        }
        done
    }
}

fn fill() {
    while !matches!(effect_room(), EffectRoom::Full { .. }) {
        let e = Effect { kind: KIND_MOTOR, class: Class::Reversible, subject: 0, tid: 7, a0: 0, a1: 1 };
        effect_gate::issue(&e, &Timing::NONE, || ((), true)).expect("room");
    }
}

fn hovering() -> Motor {
    let mut m = Motor { throttle: 0, recorded: 0 };
    assert_eq!(m.ask(500), EscWrite { stood: true, recorded: Some(500), held: false });
    m
}

/// Every throttle asked of a full recorder stands, so the flight loop sees no failed ESC; a raise stops where a record would be due.
#[test]
fn full_recorder_keeps_the_motor() {
    let _g = fresh();
    install(&ESC);
    let mut m = hovering();
    fill();
    let queued = logger_ring_len();
    for asked in [520, 549, 560, 900, 510, 1_000] {
        let done = m.ask(asked);
        assert!(done.stood, "{asked} was read as a failed ESC");
        assert_eq!(m.throttle, asked.min(500 + ESC_RECORD_STEP_TENTHS - 1), "asked {asked}");
        assert!(!esc_needs_record(m.recorded, m.throttle), "{} ran without the record it needs", m.throttle);
    }
    assert_eq!(logger_ring_len(), queued, "a held raise wrote a refusal each tick");
    logger_flusher_pass();
    assert_eq!(m.ask(900), EscWrite { stood: true, recorded: Some(900), held: false }, "room again: the raise is made and recorded");
}

/// A descent goes through a full recorder: down is toward the ESC's safe state, which the gate never refuses.
#[test]
fn full_recorder_lets_it_descend() {
    let _g = fresh();
    install(&ESC);
    let mut m = hovering();
    fill();
    let done = m.ask(300);
    assert_eq!((done.stood, done.recorded, m.throttle), (true, Some(300), 300), "the stop's slots take the record");
    assert!(m.ask(0).stood);
    assert_eq!(m.throttle, 0);
}

/// A motor at rest does not start on a full recorder, and that is no failure either.
#[test]
fn full_recorder_starts_no_motor() {
    let _g = fresh();
    install(&ESC);
    let mut m = Motor { throttle: 0, recorded: 0 };
    fill();
    assert_eq!(m.ask(50), EscWrite { stood: true, recorded: None, held: true });
    assert_eq!(m.throttle, 0);
}

/// The production gate writes through the function tested here.
#[test]
fn gate_records_through_the_rule() {
    let src = include_str!("../../../../crates/domains/robot/safety-core/src/actuation.rs");
    let gate = src.split("fn esc_throttle_gate(").nth(1).and_then(|b| b.split("\n}\n").next()).unwrap();
    assert!(gate.contains("esc_write_recorded(last, allowed, room, &mut |down, throttle, put|"));
    assert!(gate.contains("let room = !matches!(effect_room(), EffectRoom::Full { .. });"));
    assert!(gate.trim_end().ends_with("done.stood\n    }"));
}
