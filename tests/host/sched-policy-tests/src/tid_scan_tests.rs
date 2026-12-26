// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The TID lookup against a pool whose other CPU writes between the two passes. Canary `tid-noconfirm-canary` (the match is not read again): `a_reallocated_slot_never_matches` goes red.

use crate::tid_scan::{find, live_after, read_held, read_of, write_held, Slots};
use std::cell::Cell;

const SLOTS: usize = 4;
const RACED: usize = 2;

/// The first read of slot `RACED`'s TID is followed at once by the other CPU's write of `after` into it.
struct Pool {
    live: [bool; SLOTS],
    tid: [Cell<u32>; SLOTS],
    after: Option<u32>,
    raced: Cell<bool>,
}

impl Pool {
    fn new(held: [u32; SLOTS], after: Option<u32>) -> Self {
        Pool { live: [true; SLOTS], tid: held.map(Cell::new), after, raced: Cell::new(false) }
    }
}

impl Slots for Pool {
    fn live(&self, idx: usize) -> bool {
        self.live[idx]
    }
    fn tid(&self, idx: usize) -> u32 {
        let seen = self.tid[idx].get();
        if let Some(next) = self.after {
            if idx == RACED && !self.raced.replace(true) {
                self.tid[idx].set(next);
            }
        }
        seen
    }
}

#[test]
fn a_reallocated_slot_never_matches() {
    for hint in [2, usize::MAX] {
        // The slot is freed and claimed again (its sentinel 0) after the first read named the dead TID.
        let pool = Pool::new([0, 0, 7, 0], Some(0));
        assert!(find(&pool, hint, 7, SLOTS).is_none(), "hint {hint}: the dead TID matched a slot that no longer holds it");
        // Or the next occupant's TID is already in.
        let pool = Pool::new([0, 0, 7, 0], Some(9));
        assert!(find(&pool, hint, 7, SLOTS).is_none(), "hint {hint}: the dead TID matched the next occupant");
    }
}

#[test]
fn a_stable_slot_matches() {
    let pool = Pool::new([5, 6, 7, 8], None);
    let by_hint = find(&pool, 2, 7, SLOTS).expect("hinted");
    assert_eq!((by_hint.idx, by_hint.scanned), (2, false));
    for hint in [0, usize::MAX] {
        let by_scan = find(&pool, hint, 7, SLOTS).expect("scanned");
        assert_eq!((by_scan.idx, by_scan.scanned), (2, true), "hint {hint}: a wrong hint costs the scan, not the answer");
    }
}

#[test]
fn zero_and_dead_never_match() {
    let mut pool = Pool::new([0, 7, 0, 0], None);
    assert!(find(&pool, 0, 0, SLOTS).is_none(), "TID 0 is the sentinel, never a task");
    pool.live[1] = false;
    assert!(find(&pool, 1, 7, SLOTS).is_none(), "a slot not live holds no task");
}

/// Mutant `tid-live-without-second-look`: the dead TID reads as live on the next task's cleared mark.
#[test]
fn reused_slot_is_not_live() {
    // The slot goes to the next task after the lookup and before the mark is read: its claim, or its TID, is in.
    for next in [0, 9] {
        let pool = Pool::new([0, 0, 7, 0], None);
        let found = find(&pool, 2, 7, SLOTS).expect("held when it was looked up").idx;
        let cleared = |i: usize| {
            pool.tid[i].set(next);
            false
        };
        assert!(!live_after(&pool, found, 7, cleared), "TID 7 ended and its slot holds {next}");
    }
    let pool = Pool::new([0, 0, 7, 0], None);
    assert!(live_after(&pool, 2, 7, |_| false));
    assert!(!live_after(&pool, 2, 7, |_| true), "it has begun to exit");
}

/// **What is read of a slot is its task's, or nothing**: the slot freed and claimed again under the read gives none of the next occupant's.
///
/// **Canary (mutant `slot-read-not-confirmed`).** A record of the task that is gone names the launch of the one that has its slot.
#[test]
fn reused_slot_answers_for_nobody() {
    let pool = Pool::new([5, 6, 7, 8], None);
    assert_eq!(read_held(&pool, 2, 7, |i| i * 10), Some(20));
    for next in [0, 9] {
        let read = |i: usize| {
            pool.tid[i].set(next);
            "the next one's"
        };
        assert_eq!(read_held(&pool, 2, 7, read), None, "TID {next} is in by the end of the read");
        pool.tid[2].set(7);
    }
}

/// **What is read of a TID is of that task or of none**, and the running task, which keeps its slot, is not looked up.
///
/// **Canary (mutants `other-task-taken-for-running`, `running-task-looked-up`).**
#[test]
fn read_of_tid_is_own() {
    let pool = Pool::new([5, 6, 7, 8], None);
    let look = |tid| find(&pool, RACED, tid, SLOTS).map(|f| f.idx);
    assert_eq!(read_of(&pool, Some((1, 6)), 7, look, |i| i), Some(2), "another task is found by its TID");
    assert_eq!(read_of(&pool, None, 7, look, |i| i), Some(2));
    assert_eq!(read_of(&pool, Some((1, 6)), 9, look, |i| i), None, "no such task");
    assert_eq!(read_of(&pool, Some((1, 0)), 0, look, |i| i), None, "TID 0 is no task");
    assert_eq!(read_of(&pool, Some((1, 6)), 6, |_| panic!("a lookup"), |i| i), Some(1));
    let reused = |i: usize| {
        pool.tid[i].set(9);
        "the next one's"
    };
    assert_eq!(read_of(&pool, Some((1, 6)), 7, look, reused), None);
}

/// **What is written for a TID lands in that task's slot or nowhere**, and the slot goes to nobody before the write is over.
///
/// **Canary (mutants `slot-write-not-confirmed`, `slot-let-go-before-write`, `running-task-held`).**
#[test]
fn write_for_tid_is_own() {
    struct Held<'a>(&'a Cell<bool>);
    impl Drop for Held<'_> {
        fn drop(&mut self) {
            self.0.set(false);
        }
    }
    let held = Cell::new(false);
    let hold = || {
        held.set(true);
        Held(&held)
    };
    let pool = Pool::new([5, 6, 7, 8], None);
    let look = |tid| find(&pool, RACED, tid, SLOTS).map(|f| f.idx);
    assert_eq!(write_held(&pool, Some((1, 6)), 7, look, hold, |i| (i, held.get())), Some((2, true)), "written while the slot is held");
    assert!(!held.get(), "the slot stayed held");
    assert_eq!(write_held(&pool, Some((1, 0)), 0, look, hold, |i| i), None, "TID 0 is no task");
    assert_eq!(write_held(&pool, Some((1, 6)), 6, |_| panic!("a lookup"), || panic!("a lock"), |i| i), Some(1));
    for next in [0, 9] {
        let late = || pool.tid[RACED].set(next);
        assert_eq!(write_held(&pool, Some((1, 6)), 7, look, late, |_| panic!("wrote on TID {next}")), None::<()>);
        pool.tid[RACED].set(7);
    }
    let budget = include_str!("../../../../crates/core/sched/src/scheduler/budget.rs");
    assert!(budget.contains("write_held(&lifecycle::Pool, current_task_slot(), tid, idx_for_tid, PoolGuard::acquire, write)"), "held by the pool's lock");
}

/// **A record of a program that may not let its records leave is not shown because another that may has its place by then.**
///
/// **Canary (mutant `record-of-the-next-tasks-domain`).** The next occupant's right answers for the record.
#[test]
fn ended_task_exports_nothing() {
    use azos_decision::{owned::domain_of, Rule};
    const KEEPS: u32 = 0x0001_0002;
    const EXPORTS: u32 = 0x0001_0003;
    let export = |rule: Rule, subject: u32, reused: bool| {
        let pool = Pool::new([5, 6, 7, 8], None);
        let domain = |i: usize| {
            if reused {
                pool.tid[i].set(9);
            }
            if pool.tid[i].get() == 7 { KEEPS } else { EXPORTS }
        };
        let of_task = |tid| read_held(&pool, find(&pool, RACED, tid, SLOTS)?.idx, tid, domain);
        domain_of(rule as u8, subject, of_task).is_some_and(|key| key == EXPORTS)
    };
    assert!(export(Rule::EffectDeadline, 8, false), "its own program may");
    assert!(!export(Rule::EffectDeadline, 7, false));
    assert!(!export(Rule::EffectDeadline, 7, true), "the right of the program that took the slot was used");
    assert!(export(Rule::KmemCharge, EXPORTS, false), "a record of a Domain asks no task");
    assert!(!export(Rule::DeviceAdmission, 8, false), "a device is of no Domain");
}

/// **No view reads a task's Domain past the confirmed lookup**, nor a row of the task list past the confirmed read of its slot.
///
/// **Canary (mutants `view-export-unconfirmed`, `task-row-unconfirmed`).**
#[test]
fn views_confirm_the_tid() {
    for (file, src) in [
        ("inspect_views.rs", include_str!("../../../../kernel/src/boot/inspect_views.rs")),
        ("inspect.rs", include_str!("../../../../kernel/src/boot/inspect.rs")),
        ("early.rs", include_str!("../../../../kernel/src/boot/early.rs")),
        ("denial.rs", include_str!("../../../../crates/core/devhost/src/denial.rs")),
    ] {
        assert!(!src.contains("idx_for_tid"), "{file} looks a slot up and reads it unconfirmed");
        assert!(!src.contains("azos_sched::task_domain"), "{file} reads the Domain of a slot");
    }
    let budget = include_str!("../../../../crates/core/sched/src/scheduler/budget.rs");
    for sig in ["pub fn task_row_at(", "pub fn task_switches_at(", "pub fn blocked_task_at(", "pub fn blocked_fastipc_ids("] {
        let body = budget.split_once(sig).unwrap_or_else(|| panic!("`{sig}` moved or was renamed")).1;
        let body = &body[..body.find("\n}\n").expect("its end")];
        assert!(body.contains("task_at(") && !body.contains("t.tid()"), "{sig} reads a slot unconfirmed");
    }
    let lifecycle = include_str!("../../../../crates/core/sched/src/scheduler/lifecycle.rs");
    let named = lifecycle.find("task.name[len] = 0;").expect("the name");
    assert!(named < lifecycle.find("task.publish_tid(tid);").expect("the TID"), "a TID is out before its task's name");
}

/// **Nothing that decides or bills by TID reads the Domain of the slot itself.** tools/lint/tid_domain_lint.py holds the rest of the tree to it.
///
/// **Canary (mutants `child-handle-unconfirmed`, `ring-owner-unconfirmed`, `held-drive-unconfirmed`, `victim-row-unconfirmed`).**
#[test]
fn authority_confirms_the_tid() {
    for (file, src) in [
        ("domain_cap.rs", include_str!("../../../../crates/core/syscall/src/domain_cap.rs")),
        ("ioring_ops.rs", include_str!("../../../../crates/core/syscall/src/ioring_ops.rs")),
        ("keys.rs", include_str!("../../../../crates/core/syscall/src/keys.rs")),
        ("first_user.rs", include_str!("../../../../crates/core/syscall/src/first_user.rs")),
        ("invoke.rs", include_str!("../../../../crates/core/syscall/src/invoke.rs")),
        ("ipc_handlers.rs", include_str!("../../../../crates/core/syscall/src/ipc_handlers.rs")),
        ("families.rs", include_str!("../../../../crates/core/syscall/src/families.rs")),
        ("ushell.rs", include_str!("../../../../crates/core/syscall/src/ushell.rs")),
        ("motor_host.rs", include_str!("../../../../crates/core/devhost/src/motor_host.rs")),
        ("envelope.rs", include_str!("../../../../crates/core/actuation/src/envelope.rs")),
        ("actuation.rs", include_str!("../../../../crates/domains/robot/safety-core/src/actuation.rs")),
        ("pressure_observer.rs", include_str!("../../../../kernel/src/tasks/pressure_observer.rs")),
    ] {
        assert!(!src.contains("task_domain"), "{file} reads the Domain of a slot");
        assert!(src.contains("azos_sched::domain_of_tid(") || src.contains("azos_sched::tid_domain("), "{file} no longer asks: drop it here");
    }
}
