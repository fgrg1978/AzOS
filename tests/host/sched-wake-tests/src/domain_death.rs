// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests for the death hook of `crates/core/sched/src/domain.rs`
//! (`end_member`, Kconfig DOMAIN_DEATH_NOTICE): the hook is told once, when the
//! last member of a Domain exits and never for a thread's exit, with the exit
//! code; the code is kept for a binder that comes late and does not outlive the
//! Domain.
//!
//! **Canaries.** `death-notice-on-thread-exit-canary`: every member's exit
//! tells, and `a_domains_end_is_told_once_and_a_threads_exit_is_not` goes red.
//! `domain-last-member-snapshot-canary`: the last member is decided on the
//! member count as read, and
//! `two_members_exiting_at_once_are_one_last_member_and_one_notice` goes red.
//! `domain-exit-code-through-get-canary`: the code is read through the live
//! check, and `the_exit_code_outlives_the_last_leave_until_the_slot_is_taken_again`
//! goes red.

use crate::domain::{self, Key};
use crate::domain_tests::serial;
use std::sync::{Mutex, Once};

static TOLD: Mutex<Vec<(Key, i32)>> = Mutex::new(Vec::new());
static HOOK: Once = Once::new();

fn tell(key: Key, code: i32) {
    TOLD.lock().unwrap_or_else(|e| e.into_inner()).push((key, code));
}

fn told() -> Vec<(Key, i32)> {
    std::mem::take(&mut *TOLD.lock().unwrap_or_else(|e| e.into_inner()))
}

fn armed() {
    HOOK.call_once(|| domain::set_death_hook(tell));
    let _ = told();
}

/// A member's exit as the exit path makes it: counted out, then told.
fn exit(k: Key, code: i32) -> bool {
    let last = domain::depart(k);
    domain::end_member(k, last, code);
    last
}

#[test]
fn a_domains_end_is_told_once_and_a_threads_exit_is_not() {
    let _s = serial();
    armed();
    let k = domain::create().unwrap();
    assert!(domain::join(k), "a thread");
    assert!(!exit(k, 9), "a thread, with the leader still there, is not the last");
    assert_eq!(told(), vec![], "a thread's exit tells nobody");
    assert_eq!(domain::exit_code(k), None, "and the Domain's end is not told");
    assert!(!domain::leave_departed(k), "the thread is gone");
    assert!(exit(k, 3));
    assert_eq!(told(), vec![(k, 3)], "the last member: one notice, with the exit code");
    assert_eq!(domain::exit_code(k), Some(3), "kept for a binder that comes late");
    domain::end_member(k, true, 4);
    assert_eq!(told(), vec![], "told once");
    assert_eq!(domain::exit_code(k), Some(3));
    assert!(domain::leave_departed(k));
}

/// **The end is still told after the last `leave`.** A binder checks its handle
/// while the Domain lives, and the last member's end and `leave` both land
/// before its bind looks for the end: the code is there by generation, so the
/// binder reports it, until the slot holds another Domain.
///
/// **Canary.** `domain-exit-code-through-get-canary`: the code is read through
/// the live check, and the binder after the leave hears nothing.
#[test]
fn the_exit_code_outlives_the_last_leave_until_the_slot_is_taken_again() {
    let _s = serial();
    armed();
    let k = domain::create().unwrap();
    assert!(domain::held(k), "the binder's check");
    assert!(exit(k, 12));
    assert!(domain::leave_departed(k));
    assert!(!domain::held(k), "the handle answers stale from now on");
    assert_eq!(domain::exit_code(k), Some(12), "the bind that passed its check still learns the end");
    let next = domain::create().unwrap();
    assert_eq!(domain::index(next), domain::index(k));
    assert_eq!(domain::exit_code(k), None, "the slot's next Domain is not the one that ended");
    domain::leave(next);
}

/// **Two processes of one Domain exit at once** (a live-update swap's old
/// server and its successor, which joined the Domain): both are counted out
/// before either leaves, the interleaving in which each used to read two
/// members and leave the end untold. One of them is the last, the Domain's end
/// is told once, and nobody joins a Domain whose every member is going.
#[test]
fn two_members_exiting_at_once_are_one_last_member_and_one_notice() {
    let _s = serial();
    armed();
    let k = domain::create().unwrap();
    assert!(domain::join(k), "the successor joins the server's Domain");
    let first = domain::depart(k);
    let second = domain::depart(k);
    assert_eq!((first, second), (false, true), "exactly one of the two is the last");
    assert!(!domain::join(k), "a Domain whose members are all exiting takes nobody in");
    domain::end_member(k, first, 5);
    domain::end_member(k, second, 6);
    assert_eq!(told(), vec![(k, 6)], "the end is told once, by the last");
    assert!(!domain::leave_departed(k));
    assert!(domain::leave_departed(k), "and the Domain ends");
}

/// A member that leaves without an exit (a refused creation) is not counted as
/// exiting: the next exit is still the last one.
#[test]
fn a_leave_without_an_exit_keeps_the_count() {
    let _s = serial();
    armed();
    let k = domain::create().unwrap();
    assert!(domain::join(k));
    assert!(!domain::leave(k), "a member that never ran");
    assert!(exit(k, 2), "the one left is the last");
    assert_eq!(told(), vec![(k, 2)]);
    assert!(domain::leave_departed(k));
}

#[test]
fn the_exit_code_does_not_outlive_the_domain_into_the_slots_next_occupant() {
    let _s = serial();
    armed();
    let k = domain::create().unwrap();
    assert!(exit(k, -7));
    assert_eq!(domain::exit_code(k), Some(-7));
    assert!(domain::leave_departed(k));
    let next = domain::create().unwrap();
    assert_eq!(domain::index(next), domain::index(k), "the slot is reused");
    assert_eq!(domain::exit_code(k), None, "the old key names nobody now");
    assert_eq!(domain::exit_code(next), None, "and the new Domain has not ended");
    domain::end_member(k, true, 1);
    assert_eq!(told(), vec![(k, -7)], "a stale key tells nobody");
    domain::leave(next);
}

#[test]
fn a_leave_that_is_no_exit_tells_nobody() {
    let _s = serial();
    armed();
    let k = domain::create().unwrap();
    assert!(domain::leave(k), "a refused creation's Domain goes without a notice");
    assert_eq!(told(), vec![]);
}
