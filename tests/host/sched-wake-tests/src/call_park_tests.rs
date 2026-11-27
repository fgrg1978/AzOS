// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The call task parks on `Timer(park_reason(now))`. The client wakes that value. Each side computed the reason at its own time.

use crate::task::sched_word::{self, commit_blocked_or_consume_wake, wake_transition, WakeTransition};
use crate::task::TaskState;
use azos_devif::call_slot::park_reason;
use core::sync::atomic::{AtomicU32, Ordering};

fn running() -> AtomicU32 {
    AtomicU32::new(sched_word::pack(TaskState::Running))
}

/// The client's wake against the word, naming `named` while the task sleeps on
/// `parked`.
fn wake(w: &AtomicU32, named: u64, parked: u64) -> WakeTransition {
    wake_transition(w, || true, || named == parked, true, || true)
}

#[test]
fn a_wake_before_the_commit_is_kept_and_the_task_does_not_sleep() {
    let (t_client, t_task) = (5, 9);
    let w = running();
    assert_eq!(wake(&w, park_reason(t_client), park_reason(t_task)), WakeTransition::Stamped);
    assert!(!commit_blocked_or_consume_wake(&w), "the stamp ends the park before it starts");
}

#[test]
fn a_wake_after_the_commit_finds_the_task_parked_on_the_reason_it_names() {
    let (t_client, t_task) = (5, 9);
    let w = running();
    assert!(commit_blocked_or_consume_wake(&w));
    assert_eq!(
        wake(&w, park_reason(t_client), park_reason(t_task)),
        WakeTransition::Dispatched,
        "a wake that names another value than the park's is dropped and the task sleeps on"
    );
    assert_eq!(sched_word::state_of(w.load(Ordering::Acquire)), TaskState::Ready);
}

const HANDLE: u64 = 0x1_0000_0003;

fn reply_wake(w: &AtomicU32, parked: crate::task::WaitReason, handle: u64) -> WakeTransition {
    wake_transition(w, || true, || crate::wait::client_waits_on(&parked, handle), true, || true)
}

#[test]
fn a_reply_wakes_timed_caller() {
    let w = running();
    assert!(commit_blocked_or_consume_wake(&w));
    assert_eq!(
        reply_wake(&w, crate::task::WaitReason::Timer(123_456), HANDLE),
        WakeTransition::Dispatched,
        "the caller sleeps on its deadline and the reply ends the sleep"
    );
}

#[test]
fn an_early_reply_is_kept() {
    let w = running();
    assert_eq!(reply_wake(&w, crate::task::WaitReason::Timer(123_456), HANDLE), WakeTransition::Stamped);
    assert!(!commit_blocked_or_consume_wake(&w), "the stamp ends the timed wait before it starts");
}

#[test]
fn a_reply_wakes_own_exchange() {
    use crate::task::WaitReason::*;
    let w = running();
    assert!(commit_blocked_or_consume_wake(&w));
    assert_eq!(reply_wake(&w, FastIpcClient(HANDLE + 1), HANDLE), WakeTransition::Mismatch);
    assert_eq!(reply_wake(&w, Port(7), HANDLE), WakeTransition::Mismatch);
    assert_eq!(reply_wake(&w, FastIpcClient(HANDLE), HANDLE), WakeTransition::Dispatched);
}
