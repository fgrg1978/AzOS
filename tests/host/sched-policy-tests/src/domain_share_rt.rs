// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `rt_time` row of a Domain holds what all its threads book, not each of them.

#[path = "../../../../crates/core/sched/src/rt/share.rs"]
mod share;

mod domain {
    pub fn index(key: u32) -> usize {
        key as usize
    }
}

use super::tid_lookup::{body, strip};
use azos_common::envelope::rt_permitted;
use share::Shares;

type S = Shares<4, 8>;

const FULL: u8 = 0;
const SLOW: u8 = 2;
/// 6 % of a CPU; a `slow` Domain may book 10 %.
const SIX: u32 = 60_000;

/// What `rt::reserve` and `rt::declare` do around the row: `Denied` is `false`.
fn ask(s: &S, level: u8, dom: u32, task: usize, ppm: u32) -> bool {
    let claim = s.claim(dom, ppm);
    if !rt_permitted(level, ppm + claim.beside()) {
        return false;
    }
    claim.keep(task);
    true
}

/// Mutant `rt-row-per-request`.
#[test]
fn second_thread_is_denied() {
    let s = S::new();
    assert!(ask(&s, SLOW, 1, 0, SIX));
    assert!(!ask(&s, SLOW, 1, 1, SIX), "two threads at 6 % under a row of 10 %");
    assert!(ask(&s, SLOW, 1, 1, 40_000), "what is left of it, and the refused request left nothing");
    assert!(ask(&s, SLOW, 2, 2, SIX), "another Domain has its own");
    for task in 3..8 {
        assert!(ask(&s, FULL, 3, task, 900_000), "`full` leaves the sum to admission");
    }
}

/// Both ask before either is booked.
#[test]
fn two_at_once_see_each_other() {
    let s = S::new();
    let (a, b) = (s.claim(1, SIX), s.claim(1, SIX));
    assert_eq!((a.beside(), b.beside()), (0, SIX));
    drop(b);
    a.keep(0);
    assert_eq!(s.claim(1, 0).beside(), SIX);
    for _ in 0..200 {
        let s = S::new();
        let go = std::sync::Barrier::new(4);
        let taken: usize = std::thread::scope(|t| {
            let asks: Vec<_> = (0..4).map(|k| {
                let (s, go) = (&s, &go);
                t.spawn(move || {
                    go.wait();
                    ask(s, SLOW, 1, k, SIX)
                })
            }).collect();
            asks.into_iter().map(|h| h.join().unwrap() as usize).sum()
        });
        assert!(taken <= 1, "{taken} threads took 6 % each");
        assert_eq!(s.claim(1, 0).beside(), taken as u32 * SIX, "a refused request stayed in the sum");
    }
}

/// Mutant `rt-share-ends-twice`.
#[test]
fn ended_booking_leaves_once() {
    let s = S::new();
    let sum = |d| s.claim(d, 0).beside();
    assert!(ask(&s, SLOW, 1, 0, 40_000) && ask(&s, SLOW, 1, 1, 30_000));
    s.end(0);
    s.end(0);
    assert_eq!(sum(1), 30_000);
    s.follow(1, 2);
    s.follow(5, 2);
    assert_eq!((sum(1), sum(2)), (0, 30_000), "a thread that changes Domain takes its share along");
    s.end(1);
    assert_eq!(sum(2), 0);
    assert!(ask(&s, FULL, 0, 3, SIX), "a task in no Domain is not counted");
    assert_eq!(s.end(3), 0);
}

/// A task that changes Domain is in one sum or the other at any instant, or a request asked meanwhile finds room that is not there.
/// The Domain is the same one here, so its sum may never look smaller. Mutant `rt-share-dips-in-swap`.
#[test]
fn moving_share_never_dips() {
    let follow = strip(include_str!("../../../../crates/core/sched/src/rt/share.rs"));
    assert!(!body(&follow, "pub fn follow(").contains(".end("), "it leaves the old sum before it is in the new one");
    let s = S::new();
    assert!(ask(&s, SLOW, 1, 0, SIX));
    let least = std::thread::scope(|t| {
        let looker = t.spawn(|| (0..200_000).map(|_| s.claim(1, 0).beside()).min().unwrap());
        while !looker.is_finished() {
            s.follow(0, 1);
        }
        looker.join().unwrap()
    });
    assert_eq!((least, s.claim(1, 0).beside(), s.end(0)), (SIX, SIX, 1));
}

/// One request, tried on one CPU after another: it counts once, for as long as it is asked or booked. Mutant `rt-second-booking-uncounted`.
#[test]
fn request_counts_once() {
    let s = S::new();
    let sum = || s.claim(1, 0).beside();
    let asked = s.claim(1, SIX);
    assert_eq!(sum(), SIX);
    asked.keep(0);
    assert_eq!(sum(), SIX);
    s.end(0);
    assert_eq!(sum(), 0, "a booking taken back");
    asked.keep(0);
    assert_eq!(sum(), SIX);
    drop(asked);
    assert_eq!(sum(), SIX, "the booking stands");
    s.end(0);
    assert_eq!(sum(), 0);
}

/// The kernel's side: every booking is kept before it is published and ended where it leaves the ledger, all under the admission lock.
///
/// Whether the task has a booking is read once: one that ends between two reads would leave the row unasked and the request admitted.
///
/// Mutants `rt-share-never-ends`, `rt-booked-read-twice`.
#[test]
fn bookings_enter_and_leave() {
    let rt = strip(include_str!("../../../../crates/core/sched/src/rt.rs"));
    let declare = strip(include_str!("../../../../crates/core/sched/src/rt/declare.rs"));
    for (f, publish) in [
        (body(&rt, "fn reserve_asked("), "set_of(cpu)[k].store(idx"),
        (body(&declare, "fn declare_booked("), "fp_set[k].store(idx"),
    ] {
        let at = |s: &str| f.find(s).unwrap_or_else(|| panic!("`{s}` is gone"));
        assert!(!f.contains("booked_anywhere("));
        let busy = at("if asked.was_booked {\n            cause = BUSY_BOOKED;\n            return Err(Refusal::Busy);");
        assert!(at("if let Some(why) = asked.held {") < busy && busy < at("place(idx, me, online"));
        assert!(at("admit_fit(") < at("asked.keep(idx)") && at("asked.keep(idx)") < at(publish));
    }
    let row = strip(include_str!("../../../../crates/core/sched/src/rt/row.rs"));
    let new = body(&row, "fn new(");
    let at = |s: &str| new.find(s).unwrap_or_else(|| panic!("`{s}` is gone"));
    assert_eq!(new.matches("booked_anywhere(").count(), 1);
    assert!(at("SHARES.claim(") < at("let was_booked = booked_anywhere(idx);"));
    assert!(at("booked_anywhere(") < at("let held = if was_booked || idx >= MAX_TASKS {"));
    for f in ["fn unbook_fp(", "fn unbook("] {
        let b = body(&rt, f);
        let (lock, end) = (b.rfind("ADMIT.lock_irqsave()"), b.find("owe(&mut load, cpu, idx, "));
        assert!(lock.is_some() && lock < end, "{f} keeps the share booked, or ends it off the lock");
    }
    assert!(body(&row, "fn owe(").contains("let key = SHARES.end(idx);"));
}
