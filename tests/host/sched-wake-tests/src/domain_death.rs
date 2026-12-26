// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Told once, when the last member exits, never for a thread's exit. The code is kept for a late binder until the slot's next end.
//! `death-notice-on-thread-exit-canary`: every member's exit tells, and `a_domains_end_is_told_once_and_a_threads_exit_is_not` goes red.
//! `domain-last-member-snapshot-canary`: the last member is decided on the member count as read, and `two_members_exiting_at_once_are_one_last_member_and_one_notice` goes red.
//! `domain-exit-code-through-get-canary`: the code is read through the live check, and `exit_code_outlives_last_leave` goes red.

use crate::domain::{self, Key};
use crate::domain_tests::{note_sweep, serial};
use std::sync::atomic::AtomicU8;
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
/// binder reports it, with the slot already another Domain's too.
///
/// **Canary.** `domain-exit-code-through-get-canary`: the code is read through
/// the live check, and the binder after the leave hears nothing.
#[test]
fn exit_code_outlives_last_leave() {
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
    assert_eq!(domain::exit_code(k), Some(12), "the slot taken again does not take the end back");
    assert_eq!(domain::exit_code(next), None, "the slot's next Domain has not ended");
    assert!(exit(next, 0));
    assert_eq!(domain::exit_code(next), Some(0), "0 is a code like another");
    assert_eq!(domain::exit_code(k), None, "never the code of the Domain that ended after it");
    assert!(!domain::held(k), "which the binder tells from a Domain that lives");
    assert!(domain::leave_departed(next));
}

/// **An end kept from before a wrap is no live Domain's.** The slot's generations start over, and the Domain that draws the one the
/// kept end carries has not ended: its first exit is told.
#[test]
fn wrap_forgets_kept_end() {
    let _s = serial();
    armed();
    domain::set_sweep_hook(note_sweep);
    let k = domain::create().unwrap();
    let slot = domain::index(k);
    assert!(domain::leave(k));
    assert!(domain::seed_gen(slot, 0));
    let first = domain::create().unwrap();
    assert_eq!((domain::index(first), domain::LAYOUT.gen(first)), (slot, 1));
    assert!(exit(first, 5));
    assert!(domain::leave_departed(first));
    assert!(domain::seed_gen(slot, domain::LAYOUT.gen_max()));
    let again = domain::create().unwrap();
    assert_eq!(again, first, "the same key after the wrap");
    assert_eq!(domain::exit_code(again), None, "it lives");
    let _ = told();
    assert!(exit(again, 6));
    assert_eq!(told(), vec![(again, 6)]);
    assert!(domain::leave_departed(again));
}

/// **A look at an ended Domain's key never answers for the slot's next Domain.** The slot is taken again between the two loads that
/// decide whether the key names a live one.
#[test]
fn look_across_reuse_is_stale() {
    let _s = serial();
    let k = domain::create().unwrap();
    let mut next = domain::NONE;
    let held = domain::held_in(k, || {
        assert!(domain::leave(k));
        next = domain::create().unwrap();
    });
    assert_eq!(domain::index(next), domain::index(k), "the slot is reused");
    assert!(!held, "the ended Domain's key named the next one");
    domain::leave(next);
}

/// **A Domain is observed only through its own key.** The observer's bind is on its way when the Domain ends and the slot is taken
/// again: the next Domain, whose handle the observer does not hold, starts and stays unobserved.
#[test]
fn late_observer_misses_next_domain() {
    let _s = serial();
    let k = domain::create().unwrap();
    let bind = domain::PressureBind { port: 3, epoch: 1, key: 9 };
    let mut next = domain::NONE;
    let r = domain::set_pressure_observer_in(k, bind, None, || {
        assert!(domain::leave(k));
        next = domain::create().unwrap();
    });
    assert_eq!(domain::index(next), domain::index(k), "the slot is reused");
    assert_eq!(r, Err(false), "the key names no live Domain");
    assert_eq!(domain::pressure_observer(next), None, "the next Domain is observed by nobody");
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

/// The old server exits while its successor's join may still be refused: it is the last, whatever comes of the join, and the join is
/// refused. An exit after the join is not. Mutants `visitor-counts-as-member`, `visitor-stays-alone`.
#[test]
fn refused_join_hides_no_member() {
    let _s = serial();
    armed();
    let k = domain::create().unwrap();
    assert!(domain::visit(k));
    assert!(exit(k, 7), "told that the visitor remains");
    assert_eq!(told(), vec![(k, 7)]);
    assert!(!domain::stay(k), "joined a Domain that was taken down");
    assert!(!domain::leave_departed(k));
    assert!(!domain::stay(k), "the visitor is alone");
    assert!(domain::leave_departed(k), "and the Domain ends");

    let k = domain::create().unwrap();
    assert!(domain::visit(k) && domain::stay(k));
    assert!(!exit(k, 7), "the successor remains");
    assert!(!domain::leave_departed(k));
    assert!(exit(k, 8));
    assert_eq!(told(), vec![(k, 8)]);
    assert!(domain::leave_departed(k));
}

/// A kernel task that panics in its exit hook exits again: it departs once and is told the same, and the last of the others is
/// still the last. Mutant `second-exit-departs-again`.
#[test]
fn second_exit_departs_once() {
    let _s = serial();
    let k = domain::create().unwrap();
    assert!(domain::join(k), "a peer");
    let told = [const { AtomicU8::new(domain::DEPART_NONE) }; 2];
    let exit = |i: usize| domain::depart_once(&told[i], || domain::depart_from(|| k));
    assert_eq!((exit(0), exit(0)), (false, false), "it was counted twice");
    assert_eq!((exit(1), exit(1)), (true, true));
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
fn stale_key_ends_nobody() {
    let _s = serial();
    armed();
    let k = domain::create().unwrap();
    assert!(exit(k, -7));
    assert_eq!(domain::exit_code(k), Some(-7));
    assert!(domain::leave_departed(k));
    let next = domain::create().unwrap();
    assert_eq!(domain::index(next), domain::index(k), "the slot is reused");
    assert_eq!(domain::exit_code(k), Some(-7), "the old key still reads its own end");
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

/// **A Domain's pressure is told to its own listeners.** The kernel task that tells it looks the listener up when the Domain has ended
/// and its slot is another's, with listeners of its own: neither is given.
#[test]
fn late_tell_misses_next_listeners() {
    let _s = serial();
    for observer in [true, false] {
        let k = domain::create().unwrap();
        let bind = domain::PressureBind { port: 3, epoch: 1, key: 9 };
        let listen = |k: Key| {
            domain::set_pressure_observer(k, bind, None).unwrap();
            assert!(domain::set_pressure_port(k, bind));
        };
        listen(k);
        assert_eq!(domain::pressure_bound_in(k, observer, || {}), Some(bind));
        let mut next = domain::NONE;
        let told = domain::pressure_bound_in(k, observer, || {
            assert!(domain::leave(k));
            next = domain::create().unwrap();
            listen(next);
        });
        assert_eq!(domain::index(next), domain::index(k), "the slot is reused");
        assert_eq!(told, None, "observer {observer}: the next Domain's listener was found");
        domain::leave(next);
    }
}
