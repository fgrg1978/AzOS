// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The CPU offline step table: rank order down, reverse order back, a refusal
//! undoes what already left and runs nothing after it.

#[expect(dead_code, reason = "Only the refusal reasons are used by the step table")]
#[path = "../../../../crates/core/sched/src/hart_set.rs"]
mod hart_set;
#[path = "../../../../crates/core/sched/src/offline_steps.rs"]
mod offline_steps;

use hart_set::HotplugReason as Why;
use offline_steps::{back_all, leave_all, register, table, Back, Rank, Step, Table, RANKS};
use std::sync::Mutex;

/// Each test owns its log: the steps are plain `fn`s, so they write to one
/// shared log, and the tests that use it take this lock.
static LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());
static SERIAL: Mutex<()> = Mutex::new(());

fn note(s: String) {
    LOG.lock().unwrap().push(s);
}

fn a_leave(cpu: usize, to: usize) -> Result<(), Why> {
    note(format!("a leave {cpu}->{to}"));
    Ok(())
}
fn a_back(cpu: usize, how: Back) {
    note(format!("a back {cpu} {how:?}"));
}
fn b_leave(cpu: usize, _to: usize) -> Result<(), Why> {
    note(format!("b leave {cpu}"));
    Ok(())
}
fn b_refuse(cpu: usize, _to: usize) -> Result<(), Why> {
    note(format!("b refuse {cpu}"));
    Err(Why::InterruptStays)
}
fn b_back(cpu: usize, how: Back) {
    note(format!("b back {cpu} {how:?}"));
}

static A: Step = Step { name: "a", leave: a_leave, back: a_back };
static B: Step = Step { name: "b", leave: b_leave, back: b_back };
static B_REFUSES: Step = Step { name: "b", leave: b_refuse, back: b_back };

fn run(f: impl FnOnce()) -> Vec<String> {
    let _one = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    LOG.lock().unwrap().clear();
    f();
    std::mem::take(&mut *LOG.lock().unwrap())
}

#[test]
fn steps_leave_in_rank_order_and_come_back_in_reverse() {
    let t: Table = [Some(&A), Some(&B)];
    let log = run(|| {
        assert_eq!(leave_all(&t, 3, 1), Ok(()));
        back_all(&t, 3, Back::Online);
    });
    assert_eq!(log, ["a leave 3->1", "b leave 3", "b back 3 Online", "a back 3 Online"]);
}

#[test]
fn a_refused_step_undoes_the_earlier_ones_and_keeps_its_own() {
    let t: Table = [Some(&A), Some(&B_REFUSES)];
    let mut out = Ok(());
    let log = run(|| out = leave_all(&t, 2, 0));
    assert_eq!(out, Err(("b", Why::InterruptStays)));
    assert_eq!(log, ["a leave 2->0", "b refuse 2", "a back 2 Undone"]);
}

#[test]
fn a_refusal_runs_no_later_step() {
    let t: Table = [Some(&B_REFUSES), Some(&A)];
    let mut out = Ok(());
    let log = run(|| out = leave_all(&t, 1, 0));
    assert_eq!(out, Err(("b", Why::InterruptStays)));
    assert_eq!(log, ["b refuse 1"]);
}

#[test]
fn an_empty_rank_is_skipped_both_ways() {
    let t: Table = [None, Some(&B)];
    let log = run(|| {
        assert_eq!(leave_all(&t, 1, 0), Ok(()));
        back_all(&t, 1, Back::Resumed);
    });
    assert_eq!(log, ["b leave 1", "b back 1 Resumed"]);
}

/// The one test of the global table: a slot is set once, and the order is the
/// rank's, not the registration's.
#[test]
fn registration_places_by_rank_and_refuses_a_second_step() {
    assert_eq!(RANKS, 2);
    register(Rank::FrameCache, &B);
    register(Rank::Interrupts, &A);
    let t = table();
    assert!(t[0].is_some_and(|s| s.name == "a") && t[1].is_some_and(|s| s.name == "b"));
    assert!(std::panic::catch_unwind(|| register(Rank::Interrupts, &B)).is_err());
    assert_eq!(table()[0].map(|s| s.name), Some("a"));
}
