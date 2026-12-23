// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The forced-stop count of the stop policy.

use azos_abi::ushell::StopReason;
use crate::stop_policy::*;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// The forced-stop count stays balanced on every path: a stop counted
/// once however often it is repeated; consumed at exit; a stop recorded
/// AFTER the exit hook (the task is still valid until its slot is freed)
/// not counted; a slot reused by a new TID counted afresh; a stale
/// counted word taken over, not stacked. Canary `forced-seal-skip-canary`
/// (the hook consumes without sealing): the late stop leaks one count.
#[test]
fn the_forced_stop_count_is_balanced_on_every_path() {
    let w = AtomicU64::new(ACCT_NONE);
    let p = AtomicU32::new(0);
    let n = || p.load(Ordering::Relaxed);
    assert!(forced_count(&w, &p, 7));
    assert!(!forced_count(&w, &p, 7), "a repeated stop was counted twice");
    assert_eq!(n(), 1);
    // The exit hook: consume, then seal.
    assert!(forced_uncount(&w, &p, 7));
    forced_seal(&w, &p, 7);
    assert_eq!(n(), 0);
    // A stop that lands between the hook and the slot's free.
    let _ = forced_count(&w, &p, 7);
    assert_eq!(n(), 0, "a stop recorded after the exit hook leaked the count");
    // The slot is reused by TID 9, stopped, and exits without consuming
    // (a supervised kill whose code path never took it).
    forced_clear(&w, &p);
    assert!(forced_count(&w, &p, 9));
    assert_eq!(n(), 1);
    forced_seal(&w, &p, 9);
    assert_eq!(n(), 0, "the seal did not settle a counted stop");
    // A stale counted word (TID 11 never reached its hook) taken over by
    // TID 12 in the same slot: still one.
    forced_clear(&w, &p);
    assert!(forced_count(&w, &p, 11));
    assert!(!forced_count(&w, &p, 12));
    assert_eq!(n(), 1);
    assert!(!forced_uncount(&w, &p, 11), "the stale TID's uncount hit the new TID's count");
    assert!(forced_uncount(&w, &p, 12));
    assert_eq!(n(), 0);
}

/// Two harts stopping the same task at once count it once (the CAS),
/// and a racing seal leaves the count at 0.
#[test]
fn concurrent_stops_and_a_seal_stay_balanced() {
    use std::sync::Arc;
    for _ in 0..200 {
        let w = Arc::new(AtomicU64::new(ACCT_NONE));
        let p = Arc::new(AtomicU32::new(0));
        let hs: Vec<_> = (0..4).map(|k| {
            let (w, p) = (w.clone(), p.clone());
            std::thread::spawn(move || {
                if k == 3 { forced_seal(&w, &*p, 5) } else { let _ = forced_count(&w, &*p, 5); }
            })
        }).collect();
        for h in hs { h.join().unwrap(); }
        forced_seal(&w, &*p, 5);
        assert_eq!(p.load(Ordering::Relaxed), 0);
    }
}

/// parent links: 10 <- 11 <- 12 <- 13, and 20 (a kernel task) <- 21 (a
/// supervised driver).
fn parent(t: u32) -> u32 {
    match t {
        11 => 10,
        12 => 11,
        13 => 12,
        21 => 20,
        _ => 0,
    }
}

#[test]
fn an_ancestor_may_stop_a_descendant_and_nothing_else() {
    assert!(is_ancestor(10, 13, parent, MAX_ANCESTRY));
    assert!(is_ancestor(12, 13, parent, MAX_ANCESTRY));
    assert!(!is_ancestor(13, 10, parent, MAX_ANCESTRY), "a child is not its parent's ancestor");
    assert!(!is_ancestor(13, 13, parent, MAX_ANCESTRY), "nor its own");
    assert!(!is_ancestor(10, 21, parent, MAX_ANCESTRY), "a shell cannot reach a supervised driver");
    assert!(!is_ancestor(10, 99, parent, MAX_ANCESTRY), "absent answers like foreign");
    assert!(!is_ancestor(0, 13, parent, MAX_ANCESTRY));
}

/// **Canary.** Drop the step bound: a parent cycle (corrupt links) never
/// ends.
#[test]
fn the_walk_is_bounded() {
    assert!(!is_ancestor(10, 13, parent, 2), "three steps up is past a bound of 2");
    assert!(is_ancestor(11, 13, parent, 2));
    let cyc = |t: u32| if t == 1 { 2 } else { 1 };
    assert!(!is_ancestor(5, 1, cyc, MAX_ANCESTRY));
}

/// **The stop record keeps the reason, the caller's tag included:** the
/// word round trips, force sticks, and the first reason stays.
#[test]
fn the_stop_word_round_trips_and_force_sticks() {
    let s = Stop { force: false, reason: StopReason::OPERATOR.with_tag(2) };
    assert_eq!(Stop::decode(s.encode()), Some(s));
    assert_eq!(Stop::decode(0), None);
    let f = Stop::merge(Some(s), Stop { force: true, reason: StopReason::SUPERVISOR });
    assert_eq!(f, Stop { force: true, reason: StopReason::OPERATOR.with_tag(2) }, "force sticks; the first reason stays");
    let r = Stop::merge(Some(f), Stop { force: false, reason: StopReason::TEST });
    assert!(r.force, "a later request does not undo a force");
    for reason in [StopReason::OPERATOR, StopReason::PARENT_ENDED, StopReason::TEST.with_tag(0xff)] {
        let w = Stop { force: true, reason };
        assert_eq!(Stop::decode(w.encode()).map(|d| d.reason), Some(reason), "{reason:?}");
    }
}

/// **A forced stop ends its task with the note `Stopped { forced, reason }`,**
/// the reason the record kept.
#[test]
fn a_forced_stop_ends_with_its_reason_in_the_note() {
    use azos_abi::exit_note::ExitNote;
    let reason = StopReason::SUPERVISOR.with_tag(3);
    let code = Stop { force: true, reason }.exit_code();
    assert_eq!(ExitNote::from_code(code), ExitNote::Stopped { forced: true, reason });
}

/// Canary `exec-stop-dropped-canary`.
#[test]
fn stop_follows_exec() {
    let stop = |force, reason| Stop { force, reason };
    let (leader, thread) = (AtomicU64::new(0), AtomicU64::new(0));
    assert_eq!(asked_carry(&leader, 10, &thread, 11), None, "the exec's own stop of the leader is not one of these");

    asked_add(&leader, 10, stop(true, StopReason::OPERATOR));
    assert_eq!(asked_carry(&leader, 10, &thread, 11), Some(stop(true, StopReason::OPERATOR)), "a kill of the process was lost in its exec");
    assert_eq!(asked_carry(&leader, 10, &thread, 11), None, "it is carried once");

    asked_add(&thread, 11, stop(true, StopReason::OPERATOR));
    assert_eq!(asked_carry(&leader, 10, &thread, 11), Some(stop(true, StopReason::OPERATOR)), "a kill of the exec'ing thread was lost");

    asked_add(&leader, 10, stop(false, StopReason::SHUTDOWN));
    asked_add(&thread, 11, stop(true, StopReason::OPERATOR));
    assert_eq!(asked_carry(&leader, 10, &thread, 11), Some(stop(true, StopReason::SHUTDOWN)), "force sticks, the first reason stays");

    asked_add(&leader, 9, stop(true, StopReason::OPERATOR));
    assert_eq!(asked_carry(&leader, 10, &thread, 11), None, "a stop of the slot's previous task");
}
