// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Each test uses a wheel of its own, below 32 and in no other file: the index is process state.

use crate::effect_gate::{self, Class, Effect, Timing, KIND_MOTOR};
use crate::logger::*;
use crate::tests::fresh;

const DRIVE: u8 = 1;
const STOP: u8 = 0;

fn wheel(subject: u16, class: Class) -> Effect {
    Effect { kind: KIND_MOTOR, class, subject, tid: 7, a0: 1, a1: 50 }
}

fn device(subject: u16) -> u16 {
    (KIND_MOTOR as u16) << 8 | subject
}

fn issue(e: &Effect) -> Result<(), effect_gate::Refusal> {
    effect_gate::issue(e, &Timing::NONE, || ((), true))
}

fn at(ms: u64) {
    beh_test_drivers::clint::set_test_time(ms * (azos_time::TIMER_FREQ / 1000));
}

/// **Canary.** Skip `receipt_note` in `note_effect_receipt`: every row below
/// finds no receipt, red.
#[test]
fn an_issued_effect_leaves_a_receipt_and_a_stop_contradicts_a_drive() {
    let _g = fresh();
    at(1_000);
    issue(&wheel(25, Class::Reversible)).expect("issued");
    at(1_300);
    assert_eq!(receipt_ages(device(25), DRIVE), (300, NO_RECEIPT_AGE), "driven 300 ms ago, no stop since");
    assert_eq!(receipt_ages(device(25), STOP), (NO_RECEIPT_AGE, 300));
    assert_eq!(receipt_ages(device(26), DRIVE), (NO_RECEIPT_AGE, NO_RECEIPT_AGE), "another wheel");

    issue(&wheel(25, Class::Safe)).expect("a stop is never refused");
    at(1_400);
    assert_eq!(receipt_ages(device(25), STOP), (100, 400), "stopped 100 ms ago, after the drive");
    let (drive_age, stop_age) = receipt_ages(device(25), DRIVE);
    assert!(stop_age < drive_age, "the stop contradicts the drive: {stop_age} < {drive_age}");

    issue(&wheel(25, Class::Reversible)).expect("issued");
    at(1_450);
    let (drive_age, stop_age) = receipt_ages(device(25), DRIVE);
    assert!(drive_age < stop_age, "driven again after the stop");
    beh_test_drivers::clint::clear_test_time();
}

/// **Canary.** Note the receipt before the ring's verdict in `commit_effect_record`: the refused effect leaves one, red.
#[test]
fn a_refused_effect_leaves_no_receipt() {
    let _g = fresh();
    at(2_000);
    let limit = LOG_QUEUE_CAPACITY - QUEUE_SAFETY_RESERVE;
    for _ in 0..limit {
        issue(&wheel(27, Class::Reversible)).expect("under the limit");
    }
    assert!(issue(&wheel(28, Class::Reversible)).is_err(), "the ring is at its effect limit");
    assert_eq!(receipt_ages(device(28), DRIVE), (NO_RECEIPT_AGE, NO_RECEIPT_AGE));
    assert_eq!(receipt_ages(device(27), DRIVE).0, 0, "the wheel that did reach its device has one");
    beh_test_drivers::clint::clear_test_time();
}

/// **Canary** `receipt-before-op-canary`: a stop's receipt is noted at the record's commit, so it is there while the op still runs.
#[test]
fn receipt_follows_the_op() {
    let _g = fresh();
    at(3_000);
    let during = std::cell::Cell::new((0, 0));
    effect_gate::issue(&wheel(20, Class::Safe), &Timing::NONE, || {
        during.set(receipt_ages(device(20), STOP));
        ((), true)
    })
    .expect("issued");
    assert_eq!(during.get(), (NO_RECEIPT_AGE, NO_RECEIPT_AGE), "a stop receipt stood before the device was written");
    assert_eq!(receipt_ages(device(20), STOP).0, 0, "and it stands once the op landed");
    beh_test_drivers::clint::clear_test_time();
}

/// **Canary** `move-receipt-after-op-canary`: a move is on the table while its op runs, so a stop noted in the middle of it is not the last word.
#[test]
fn move_receipt_before_op() {
    let _g = fresh();
    at(3_500);
    let during = std::cell::Cell::new((0, 0));
    effect_gate::issue(&wheel(21, Class::Reversible), &Timing::NONE, || {
        during.set(receipt_ages(device(21), DRIVE));
        ((), true)
    })
    .expect("issued");
    assert_eq!(during.get().0, 0, "a move was written to the device before it was noted");
    beh_test_drivers::clint::clear_test_time();
}

/// **Canary** `receipt-before-op-canary`: a stop that did not land still leaves its receipt. A move that did not land leaves one by design: it can only refuse a stop's receipt.
#[test]
fn unlanded_op_no_receipt() {
    let _g = fresh();
    at(4_000);
    effect_gate::issue(&wheel(31, Class::Safe), &Timing::NONE, || ((), false)).expect("admitted");
    assert_eq!(receipt_ages(device(31), STOP), (NO_RECEIPT_AGE, NO_RECEIPT_AGE), "a stop that did not land left a receipt");
    effect_gate::issue(&wheel(22, Class::Reversible), &Timing::NONE, || ((), false)).expect("admitted");
    assert_eq!(receipt_ages(device(22), STOP), (NO_RECEIPT_AGE, 0), "a move is noted before its op, landed or not");
    beh_test_drivers::clint::clear_test_time();
}
