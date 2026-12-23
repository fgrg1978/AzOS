// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! When the kernel ends a listed Domain because the pressure service is late or dead.

use super::last_resort_rule::{deadline_ms, last_service_act, note_service_act, Step, Victim, Watch};

const D: u64 = 1000;

fn pressed(stall: u16) -> Victim {
    Victim { critical: true, stall }
}

fn calm(stall: u16) -> Victim {
    Victim { critical: false, stall }
}

#[test]
fn timely_service_keeps_kernel_out() {
    let mut w = Watch::new();
    let v = [pressed(300), calm(900)];
    assert_eq!(w.look(10, D, 0, &v), Step::Wait, "pressure just began");
    assert_eq!(w.look(10 + D - 1, D, 0, &v), Step::Wait, "one tick short of the deadline");
    assert_eq!(w.look(10 + D + 1, D, 10 + D / 2, &v), Step::Wait, "the service acted half a deadline ago");
    assert_eq!(w.look(10 + D / 2 + D - 1, D, 10 + D / 2, &v), Step::Wait, "still inside the deadline from its act");
}

#[test]
fn dead_service_ends_worst_victim() {
    let mut w = Watch::new();
    let v = [pressed(100), calm(700), pressed(400)];
    assert_eq!(w.look(5, D, 0, &v), Step::Wait);
    assert_eq!(w.look(5 + D, D, 0, &v), Step::End(1), "the largest stalled share, pressed or not");
}

#[test]
fn late_service_overruled_after_deadline() {
    let mut w = Watch::new();
    let v = [pressed(0), pressed(0)];
    assert_eq!(w.look(0, D, 0, &v), Step::Wait);
    assert_eq!(w.look(D + 200, D, 300, &v), Step::Wait, "the act at 300 restarts the deadline");
    assert_eq!(w.look(D + 300, D, 300, &v), Step::End(0), "a tie ends the most expendable");
}

#[test]
fn end_restarts_full_deadline() {
    let mut w = Watch::new();
    let v = [pressed(500), pressed(200)];
    w.look(0, D, 0, &v);
    assert_eq!(w.look(D, D, 0, &v), Step::End(0));
    assert_eq!(w.look(D + D - 1, D, 0, &v), Step::Wait, "no second end inside the deadline");
    assert_eq!(w.look(D + D, D, 0, &v), Step::End(0));
}

#[test]
fn unlisted_pressure_ends_nothing() {
    let mut w = Watch::new();
    let listed = [calm(1000), calm(1000)];
    for t in 0..5 {
        assert_eq!(w.look(t * D, D, 0, &listed), Step::Quiet, "an essential Domain at Critical is not passed and ends nothing");
    }
    assert_eq!(w.look(6 * D, D, 0, &[]), Step::Quiet, "no listed Domain is running");
}

#[test]
fn lifted_pressure_restarts_deadline() {
    let mut w = Watch::new();
    let on = [pressed(10)];
    w.look(0, D, 0, &on);
    assert_eq!(w.look(D - 1, D, 0, &[calm(10)]), Step::Quiet);
    assert_eq!(w.look(D + 1, D, 0, &on), Step::Wait, "a new episode waits its own deadline");
    assert_eq!(w.look(2 * D + 1, D, 0, &on), Step::End(0));
}

/// **Canary** `last-resort-hold-noop-canary`: the silence of a frozen service counts.
#[test]
fn frozen_service_not_silent() {
    let mut w = Watch::new();
    let v = [pressed(300)];
    assert_eq!(w.look(0, D, 0, &v), Step::Wait);
    w.hold();
    assert_eq!(w.look(D + 1, D, 0, &v), Step::Wait, "the freeze did not count");
    assert_eq!(w.look(2 * D + 2, D, 0, &v), Step::End(0), "the deadline runs again from the thaw");
}

/// **Canary** `last-resort-gap-ignored-canary`: a clock that ran through the sleep ends the Domain at the first look.
#[test]
fn sleep_between_looks_restarts_deadline() {
    let mut w = Watch::new();
    let v = [pressed(300)];
    assert_eq!(w.look(0, D, 0, &v), Step::Wait);
    assert_eq!(w.look(100 * D, D, 0, &v), Step::Wait, "the look after a long gap starts the episode over");
    assert_eq!(w.look(101 * D, D, 0, &v), Step::End(0));
}

#[test]
fn deadline_covers_wait_and_look() {
    assert_eq!(deadline_ms(2000, 500, 100), 2000);
    assert_eq!(deadline_ms(500, 900, 100), 1000, "a live service is silent for its whole trim wait");
}

#[test]
fn service_last_act_moves_forward() {
    note_service_act(50);
    note_service_act(20);
    assert_eq!(last_service_act(), 50, "a late note from another CPU does not move it back");
}
