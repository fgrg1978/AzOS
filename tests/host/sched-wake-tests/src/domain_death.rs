// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests for the death hook of `crates/core/sched/src/domain.rs`
//! (`end_member`, Kconfig DOMAIN_DEATH_NOTICE): the hook is told once, when the
//! last member of a Domain exits and never for a thread's exit, with the exit
//! code; the code is kept for a binder that comes late and does not outlive the
//! Domain.
//!
//! **Canary** `death-notice-on-thread-exit-canary`: every member's exit tells,
//! and `a_domains_end_is_told_once_and_a_threads_exit_is_not` goes red.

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

#[test]
fn a_domains_end_is_told_once_and_a_threads_exit_is_not() {
    let _s = serial();
    armed();
    let k = domain::create().unwrap();
    assert!(domain::join(k), "a thread");
    domain::end_member(k, 9);
    assert_eq!(told(), vec![], "a thread's exit, with the leader still there, tells nobody");
    assert_eq!(domain::exit_code(k), None, "and the Domain's end is not told");
    assert!(!domain::leave(k), "the thread is gone");
    domain::end_member(k, 3);
    assert_eq!(told(), vec![(k, 3)], "the last member: one notice, with the exit code");
    assert_eq!(domain::exit_code(k), Some(3), "kept for a binder that comes late");
    domain::end_member(k, 4);
    assert_eq!(told(), vec![], "told once");
    assert_eq!(domain::exit_code(k), Some(3));
    assert!(domain::leave(k));
    assert_eq!(domain::exit_code(k), None, "an ended Domain's key names nobody");
}

#[test]
fn the_exit_code_does_not_outlive_the_domain_into_the_slots_next_occupant() {
    let _s = serial();
    armed();
    let k = domain::create().unwrap();
    domain::end_member(k, -7);
    assert_eq!(domain::exit_code(k), Some(-7));
    assert!(domain::leave(k));
    let next = domain::create().unwrap();
    assert_eq!(domain::index(next), domain::index(k), "the slot is reused");
    assert_eq!(domain::exit_code(k), None, "the old key names nobody now");
    assert_eq!(domain::exit_code(next), None, "and the new Domain has not ended");
    domain::end_member(k, 1);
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
