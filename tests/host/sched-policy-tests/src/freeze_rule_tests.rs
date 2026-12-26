// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a task of a frozen row does at its return to user mode.

use crate::freeze_rule::*;

const BUTTON: u16 = 2;
const UI: u16 = 3;
const DISP: u16 = 4;
const TICK: u16 = 5;
const OTHER: u16 = 6;

fn set(rows: &[u16]) -> RowMask {
    let mut m = EMPTY;
    for &r in rows {
        add(&mut m, r);
    }
    m
}

fn sources() -> [Source; 2] {
    [
        Source { kind: SourceKind::Irq, holder: BUTTON, root: UI, set: source_set(&set(&[UI, DISP]), BUTTON) },
        Source { kind: SourceKind::Timer, holder: TICK, root: TICK, set: set(&[TICK]) },
    ]
}

/// Canary `freeze-waits-for-none`: the machine is called frozen while a task still computes on another CPU.
#[test]
fn freeze_waits_for_runners() {
    assert!(awaited(true, false, true, false));
    for (user, thawed, runnable, caller) in [(false, false, true, false), (true, true, true, false), (true, false, false, false), (true, false, true, true)] {
        assert!(!awaited(user, thawed, runnable, caller), "{user} {thawed} {runnable} {caller}");
    }
}

/// An idle task always runs, on the kernel's root: a freeze that waits for it never ends. Mutant `freeze-waits-for-kernel-tasks`.
#[test]
fn freeze_waits_for_no_kernel_task() {
    let f = crate::tid_lookup::strip(include_str!("../../../../crates/core/sched/src/freezer.rs"));
    let rule = crate::tid_lookup::body(&f, "fn runs_user(");
    assert!(rule.contains("runs_user_code(super::TASKS[idx].task_satp, crate::kernel_task_satp())"), "{rule}");
    assert_eq!(f.matches("task_satp").count(), rule.matches("task_satp").count(), "a user task told by another rule");
    for sig in ["pub fn still_running()", "pub fn would_freeze(", "pub fn set_busy()"] {
        assert!(crate::tid_lookup::body(&f, sig).contains("runs_user(idx)"), "{sig}");
    }
}

#[test]
fn a_thawed_row_runs() {
    assert_eq!(decide(UI, Cause::None, &sources(), &set(&[UI])), Verdict::Run);
}

#[test]
fn source_wake_thaws_its_set() {
    let s = sources();
    assert_eq!(decide(BUTTON, Cause::Event, &s, &EMPTY), Verdict::Thaw(0));
    assert_eq!(decide(TICK, Cause::Timer, &s, &EMPTY), Verdict::Thaw(1));
    assert_eq!(decide(BUTTON, Cause::Timer, &s, &EMPTY), Verdict::Park);
    assert_eq!(decide(TICK, Cause::Event, &s, &EMPTY), Verdict::Park);
    assert_eq!(decide(OTHER, Cause::Timer, &s, &EMPTY), Verdict::Park);
    assert_eq!(decide(OTHER, Cause::None, &s, &EMPTY), Verdict::Park);
    assert_eq!(s[0].set, set(&[BUTTON, UI, DISP]));
}

/// **Canary** `freeze-no-widen-canary`: the callee parks, red.
#[test]
fn a_call_widens_the_set() {
    let s = sources();
    assert_eq!(decide(OTHER, Cause::Call { from: UI }, &s, &set(&[UI])), Verdict::Widen);
    assert_eq!(decide(OTHER, Cause::Call { from: TICK }, &s, &set(&[UI])), Verdict::Park);
    assert_eq!(decide(OTHER, Cause::Call { from: 0 }, &s, &set(&[UI])), Verdict::Park);
}

#[test]
fn row_zero_is_never_thawed() {
    let mut m = EMPTY;
    add(&mut m, 0);
    assert_eq!(m, EMPTY);
    assert!(!has(&m, 0));
    assert_eq!(decide(0, Cause::Timer, &sources(), &m), Verdict::Park);
}

#[test]
fn cause_words_round_trip() {
    for c in [Cause::None, Cause::Timer, Cause::Event, Cause::Call { from: 0 }, Cause::Call { from: 513 }] {
        assert_eq!(cause_of(cause_word(c)), c);
    }
}

/// In order, past the end of the list, and never one that was not pushed. Mutant `freezer-event-newest-lost`.
#[test]
fn events_come_in_order() {
    let mut l = Events::new();
    assert_eq!((l.any(), l.take()), (false, None));
    for row in 0..EVENTS as u16 + 2 {
        l.push(if row == 3 { Event::Partial { root: 3 } } else { Event::Widen { row } });
    }
    for row in 2..EVENTS as u16 + 2 {
        assert!(l.any());
        assert_eq!(l.take(), Some(if row == 3 { Event::Partial { root: 3 } } else { Event::Widen { row } }));
    }
    assert_eq!((l.any(), l.take()), (false, None));
}

/// The drivers run on under a suspend's freeze until they answered: the rows they called are no wake, a wake source's thaw is one. Mutant `freezer-forgets-a-wake`.
#[test]
fn drivers_calls_are_no_wake() {
    let mut l = Events::new();
    for e in [Event::Widen { row: 4 }, Event::Partial { root: 2 }, Event::Widen { row: 5 }, Event::Partial { root: 3 }] {
        l.push(e);
    }
    l.forget_widens();
    assert_eq!((l.take(), l.take(), l.take()), (Some(Event::Partial { root: 2 }), Some(Event::Partial { root: 3 }), None));
    l.push(Event::Widen { row: 6 });
    l.forget_widens();
    assert!(!l.any());
}

/// Mutant `freezer-rest-loses-a-wake`.
#[test]
fn drivers_stop_after_their_answer() {
    let f = crate::tid_lookup::strip(include_str!("../../../../crates/core/sched/src/freezer.rs"));
    let b = crate::tid_lookup::body(&f, "pub fn freeze_rest()");
    let at = |s: &str| b.find(s).unwrap_or_else(|| panic!("`{s}` is gone"));
    assert!(at("redark();") < at("EVENTS.lock_irqsave()"));
    assert!(at("forget_widens();") < at("WOKE.store(events.any(), Ordering::Release);"), "a wake between the freeze and the answers is lost");
}

/// A task that woke between the look at the set and the redark computes on another CPU: it is called in once no row runs on.
///
/// Mutant `redark-lets-run`.
#[test]
fn redark_calls_the_others_in() {
    let f = crate::tid_lookup::strip(include_str!("../../../../crates/core/sched/src/freezer.rs"));
    let b = crate::tid_lookup::body(&f, "pub fn redark()");
    let at = |s: &str| b.find(s).unwrap_or_else(|| panic!("`{s}` is gone"));
    assert!(at("w.store(0, Ordering::SeqCst);") < at("call_in();"), "called in while its row still ran on");
}

/// The caller's interrupt lands after it is named and before the freeze: its line stays masked until it acknowledges, so no
/// second one comes. Mutant `full-wake-late`.
#[test]
fn full_wake_counts_from_arm() {
    let w = FullWake::new();
    assert!(!w.delivered(0) && !w.delivered(7) && !w.seen(), "nobody suspends");
    w.arm(7);
    assert!(!w.delivered(8) && !w.seen(), "another task's line");
    assert!(w.delivered(7) && w.seen());
    w.disarm();
    assert!(w.seen(), "the resume reads it");
    assert!(!w.delivered(7));
    w.arm(9);
    assert!(!w.seen(), "the last suspend's wake refuses this one");
}

/// Mutants `full-wake-cleared-by-freeze`, `full-wake-only-frozen`, `shared-line-lets-freeze`.
#[test]
fn freeze_keeps_an_early_wake() {
    let f = crate::tid_lookup::strip(include_str!("../../../../crates/core/sched/src/freezer.rs"));
    let b = crate::tid_lookup::body(&f, "pub fn freeze()");
    assert!(b.contains("FREEZING.store(true") && !b.contains("FULL"), "the freeze forgets a wake that came first");
    let i = include_str!("../../../../crates/core/ipc/src/irq_bind.rs");
    assert_eq!(i.matches("\n    azos_sched::scheduler::freezer::irq_delivered(spec.owner);").count(), 2, "a delivery is told only once frozen");
    let shared = include_str!("../../../../crates/core/ipc/src/irq_shared.rs");
    assert!(shared.contains("\n        azos_sched::scheduler::freezer::irq_delivered(owner);"), "a shared line's delivery lets the freeze go on");
}

/// A task that parks while everything thaws is woken: each side stores, fences and then looks at what the other stores. A load that is not
/// ordered after the task's own store is one the thaw does not see it by.
///
/// Mutants `park-looks-unfenced`, `thaw-looks-unfenced`.
#[test]
fn park_sees_the_thaw() {
    let f = crate::tid_lookup::strip(include_str!("../../../../crates/core/sched/src/freezer.rs"));
    let order = |sig: &str, steps: &[&str]| {
        let b = crate::tid_lookup::body(&f, sig);
        let mut from = 0;
        for s in steps {
            from += b[from..].find(s).unwrap_or_else(|| panic!("`{sig}`: `{s}` is gone or in another order"));
        }
    };
    order("fn park(", &["PARKED[idx].store(true", "fence(Ordering::SeqCst)", "pending()", "wq_block_current()"]);
    order("fn wake_parked(", &["fence(Ordering::SeqCst)", "PARKED[idx].load("]);
    order("pub fn thaw_all(", &["FREEZING.store(false", "wake_parked("]);
    order("fn thaw(", &["fetch_or(", "wake_parked("]);
}

/// The awake clock stands once every row is frozen and runs before the first one does.
///
/// Mutants `freeze-clock-runs`, `redark-clock-runs`, `partial-wake-clock-stands`, `thaw-clock-stands`.
#[test]
fn clock_stops_with_the_rows() {
    let f = crate::tid_lookup::strip(include_str!("../../../../crates/core/sched/src/freezer.rs"));
    for (sig, first, then) in [
        ("pub fn freeze()", "FREEZING.store(true", "azos_time::machine_sleeps();"),
        ("pub fn redark(", "w.store(0", "azos_time::machine_sleeps();"),
        ("fn thaw(", "azos_time::machine_wakes();", "wake_parked("),
        ("pub fn thaw_all(", "azos_time::machine_wakes();", "wake_parked("),
    ] {
        let b = crate::tid_lookup::body(&f, sig);
        let at = |s: &str| b.find(s).unwrap_or_else(|| panic!("`{sig}` lost `{s}`"));
        assert!(at(first) < at(then), "`{sig}`: in another order");
    }
}
