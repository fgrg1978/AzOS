// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `instances = 2` holds a parent, takes one fork child, and refuses the next. The exit of one gives the place back. Canary `fork-row-instance-canary` (a fork child is never refused): red.
//! Same canary: the default row (1) takes no fork child.

use crate::row_gate::*;

// The statics are process-wide: each test owns a row of its own.

#[test]
fn a_fork_child_is_refused_past_its_rows_instances() {
    const ROW: u16 = 5;
    assert!(row_claim(ROW, 2), "the parent's own count");
    assert!(row_claim_for_fork(ROW), "the first child fits");
    assert_eq!(row_live(ROW), 2);
    assert!(!row_claim_for_fork(ROW), "the row is full: the child is refused");
    assert_eq!(row_live(ROW), 2, "a refusal takes nothing");
    row_release(ROW);
    assert!(row_claim_for_fork(ROW), "an exit gives its place back");
    row_release(ROW);
    row_release(ROW);
    assert_eq!(row_live(ROW), 0);
}

#[test]
fn a_row_with_one_instance_takes_no_fork_child() {
    const ROW: u16 = 6;
    assert!(row_claim(ROW, 1));
    assert!(!row_claim_for_fork(ROW));
    assert_eq!(row_live(ROW), 1);
    row_release(ROW);
}

#[test]
fn a_row_that_never_counted_refuses_closed() {
    const ROW: u16 = 7;
    assert_eq!(row_cap(ROW), 0);
    assert!(!row_claim_for_fork(ROW) || cfg!(feature = "fork-row-instance-canary"));
    assert_eq!(row_live(ROW), 0);
}

#[test]
fn no_row_counts_nothing() {
    assert!(row_claim_for_fork(0));
    assert!(row_claim(0, 1));
    assert_eq!(row_live(0), 0);
}

/// A live update runs its successor beside the one instance a row has, and never a second one. Its place takes nothing from the row's
/// `instances`: the next spawn and the next fork child are refused as before. Mutants `swap-seat-missing`, `swap-seat-for-all`.
#[test]
fn successor_sits_beside_one_instance() {
    const ROW: u16 = 14;
    assert!(row_claim(ROW, 1), "the old server");
    assert!(!row_claim(ROW, 1), "another program of the row");
    assert!(row_claim_seat(ROW, 1, Seat::Successor), "the swap is refused");
    assert_eq!((row_live(ROW), row_cap(ROW)), (2, 1), "the row allows more than it declares");
    assert!(!row_claim_seat(ROW, 1, Seat::Successor), "a second swap before the old server is gone");
    assert!(!row_claim(ROW, 1) && !row_claim_for_fork(ROW));
    row_release(ROW);
    assert_eq!(row_live(ROW), 1);
    assert!(!row_claim(ROW, 1), "the successor is the row's instance now");
    row_release(ROW);
}

/// An exec re-pins: the reservation's single hart, else none.
///
/// **Canary.** `exec-pin-kept-canary`: hart 0 always.
#[test]
fn an_exec_pins_to_the_rows_hart_or_to_none() {
    assert_eq!(exec_pin(None), -1);
    assert_eq!(exec_pin(Some(0)), -1);
    assert_eq!(exec_pin(Some(0b1000)), 3);
    assert_eq!(exec_pin(Some(0b1100)), -1, "a mask of several harts pins none");
}

#[test]
fn finished_run_stays_done() {
    const ROW: u16 = 8;
    assert!(!row_done(ROW));
    assert!(row_claim(ROW, 1));
    assert!(!row_done(ROW), "still running");
    row_end(ROW, true);
    assert_eq!((row_live(ROW), row_done(ROW)), (0, true));
    assert!(row_claim(ROW, 1), "the flags take no instance");
    row_end(ROW, false);
    assert!(row_done(ROW), "a later run takes nothing back");
}

#[test]
fn failed_run_is_not_done() {
    const ROW: u16 = 9;
    assert!(row_claim(ROW, 1));
    row_end(ROW, false);
    assert!(!row_done(ROW));
    assert!(row_claim(ROW, 2));
    assert!(row_claim_for_fork(ROW));
    row_end(ROW, false);
    row_end(ROW, true);
    assert_eq!((row_live(ROW), row_done(ROW)), (0, false), "one of its instances failed");
    assert!(row_claim(ROW, 1));
    row_end(ROW, true);
    assert!(row_done(ROW), "the failure belonged to the run before");
}

#[test]
fn released_claim_is_no_run() {
    const ROW: u16 = 10;
    assert!(row_claim(ROW, 1));
    row_release(ROW);
    assert_eq!((row_live(ROW), row_done(ROW)), (0, false));
    row_end(ROW, true);
    assert_eq!((row_live(ROW), row_done(ROW)), (0, false), "nothing was running");
    assert!(!row_done(0));
}

#[test]
fn restart_starts_the_time_again() {
    const ROW: u16 = 11;
    assert_eq!((row_started(ROW), row_since(ROW)), (false, None));
    assert!(row_claim(ROW, 1));
    assert_eq!(row_since(ROW), Some(0), "claimed, not yet running");
    row_note_start(ROW, 100);
    assert_eq!((row_started(ROW), row_since(ROW), row_live(ROW)), (true, Some(100), 1));
    row_end(ROW, false);
    assert_eq!((row_started(ROW), row_since(ROW)), (true, None));
    assert!(row_claim(ROW, 1));
    assert_eq!(row_since(ROW), Some(0), "never the time of the run before");
    row_note_start(ROW, 900);
    assert_eq!(row_since(ROW), Some(900));
    row_end(ROW, true);
}

#[test]
fn forks_keep_the_servers_time() {
    const ROW: u16 = 12;
    assert!(row_claim(ROW, 2));
    row_note_start(ROW, 50);
    assert!(row_claim_for_fork(ROW));
    row_end(ROW, false);
    assert_eq!(row_since(ROW), Some(50), "a client cannot reset a server by ending its child");
    row_end(ROW, false);
    row_note_start(0, 1);
    assert_eq!((row_started(0), row_since(0)), (false, None));
}

#[test]
fn fork_children_share_limit() {
    use crate::row_gate::copies::{release, Claim};
    const ROW: u16 = 13;
    assert!(Claim::take(ROW, Some(0)).is_none());
    let first = Claim::take(ROW, Some(1)).unwrap();
    assert!(Claim::take(ROW, Some(1)).is_none());
    drop(first);
    Claim::take(ROW, Some(1)).unwrap().install(0);
    assert!(Claim::take(ROW, Some(1)).is_none());
    release(0);
    release(0);
    assert!(Claim::take(ROW, Some(1)).is_some());
}
