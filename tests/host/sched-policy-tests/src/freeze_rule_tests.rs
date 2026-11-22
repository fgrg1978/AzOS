// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The freezer's rule (`crates/core/sched/src/freeze_rule.rs`): what a task
//! of a frozen row does at its return to user mode.

use crate::freeze_rule::*;

const BUTTON: u16 = 2;
const UI: u16 = 3;
const DISP: u16 = 4;
const TICK: u16 = 5;
const OTHER: u16 = 6;

fn set(rows: &[u16]) -> RowMask {
    let mut m = EMPTY;
    for &r in rows {
        add(&mut m, r);
    }
    m
}

fn sources() -> [Source; 2] {
    [
        Source { kind: SourceKind::Irq, holder: BUTTON, root: UI, set: source_set(&set(&[UI, DISP]), BUTTON) },
        Source { kind: SourceKind::Timer, holder: TICK, root: TICK, set: set(&[TICK]) },
    ]
}

#[test]
fn a_thawed_row_runs() {
    assert_eq!(decide(UI, Cause::None, &sources(), &set(&[UI])), Verdict::Run);
}

/// Only the wake its source declares thaws: the button's event, the timer
/// row's own timer.
#[test]
fn source_wake_thaws_its_set() {
    let s = sources();
    assert_eq!(decide(BUTTON, Cause::Event, &s, &EMPTY), Verdict::Thaw(0));
    assert_eq!(decide(TICK, Cause::Timer, &s, &EMPTY), Verdict::Thaw(1));
    assert_eq!(decide(BUTTON, Cause::Timer, &s, &EMPTY), Verdict::Park);
    assert_eq!(decide(TICK, Cause::Event, &s, &EMPTY), Verdict::Park);
    assert_eq!(decide(OTHER, Cause::Timer, &s, &EMPTY), Verdict::Park);
    assert_eq!(decide(OTHER, Cause::None, &s, &EMPTY), Verdict::Park);
    assert_eq!(s[0].set, set(&[BUTTON, UI, DISP]));
}

/// **Canary** `freeze-no-widen-canary`: the callee parks, red.
#[test]
fn a_call_widens_the_set() {
    let s = sources();
    assert_eq!(decide(OTHER, Cause::Call { from: UI }, &s, &set(&[UI])), Verdict::Widen);
    assert_eq!(decide(OTHER, Cause::Call { from: TICK }, &s, &set(&[UI])), Verdict::Park);
    assert_eq!(decide(OTHER, Cause::Call { from: 0 }, &s, &set(&[UI])), Verdict::Park);
}

#[test]
fn row_zero_is_never_thawed() {
    let mut m = EMPTY;
    add(&mut m, 0);
    assert_eq!(m, EMPTY);
    assert!(!has(&m, 0));
    assert_eq!(decide(0, Cause::Timer, &sources(), &m), Verdict::Park);
}

#[test]
fn cause_words_round_trip() {
    for c in [Cause::None, Cause::Timer, Cause::Event, Cause::Call { from: 0 }, Cause::Call { from: 513 }] {
        assert_eq!(cause_of(cause_word(c)), c);
    }
}
