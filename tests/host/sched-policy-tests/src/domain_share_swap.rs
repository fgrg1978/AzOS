// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A task changes Domain while a real-time request of its own is on the way: the booking counts for the new Domain, or there is none.

#[path = "../../../../crates/core/sched/src/rt/owed.rs"]
mod owed;
#[path = "../../../../crates/core/sched/src/rt/row.rs"]
mod row;
#[path = "../../../../crates/core/sched/src/rt/share.rs"]
mod share;

use super::rt_core::{self, Lead, Refusal};
use super::tid_lookup::{body, strip};
use owed::{Debt, Ledger};
use row::{domain_changed, owe, Asked, SHARES};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering, Ordering::Relaxed};
use std::sync::{Barrier, Mutex, MutexGuard, PoisonError};

const MAX_TASKS: usize = 8;
const MAX_CPUS: usize = 1;
static CANARY_ENDED_OWES_NOTHING: AtomicBool = AtomicBool::new(false);

mod domain {
    pub type Key = u32;
    pub const DOMAINS_MAX: usize = 16;
    pub const NONE: Key = 0;
    pub fn index(key: Key) -> usize {
        key as usize
    }
}

/// The Domain word of each task, and whether a CPU's set names it. The tests run at once: each has its own task and Domains.
static DOMAIN: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(domain::NONE) }; MAX_TASKS];
static BOOKED: [AtomicBool; MAX_TASKS] = [const { AtomicBool::new(false) }; MAX_TASKS];
static ADMIT: Admit = Admit(Mutex::new(Ledger::new()));

thread_local! {
    /// What another CPU does while this one waits for [`ADMIT`].
    static MEANWHILE: Cell<Option<Box<dyn FnOnce()>>> = const { Cell::new(None) };
}

fn meanwhile() {
    if let Some(step) = MEANWHILE.take() {
        step();
    }
}

struct Admit(Mutex<Ledger<MAX_CPUS>>);

impl Admit {
    fn lock_irqsave(&self) -> MutexGuard<'_, Ledger<MAX_CPUS>> {
        meanwhile();
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn task_domain(idx: usize) -> domain::Key {
    DOMAIN[idx].load(Relaxed)
}

fn booked_anywhere(idx: usize) -> bool {
    BOOKED[idx].load(Relaxed)
}

fn tid_of(idx: usize) -> u32 {
    idx as u32 + 1
}

fn now() -> u64 {
    0
}

/// A row with room for what is booked and none for a debt.
fn held_by_row(_tid: u32, _runtime_us: u64, _period_us: u64, _deadline_us: u64, _beside: u32, owes: u32) -> Option<Refusal> {
    (owes != 0).then_some(Refusal::RunAhead)
}

/// In ppm of a CPU, and what [`ask`] asks for.
const SIX: u32 = 60_000;

fn ask(task: usize) -> Asked {
    let asked = Asked::new(task, 60_000, 1_000_000, 0);
    assert!(asked.held.is_none() && !asked.was_booked);
    asked
}

fn keep(asked: &Asked, task: usize) {
    asked.keep(task);
    BOOKED[task].store(true, Relaxed);
}

/// What `reserve_asked` and `declare_booked` do with the admission lock in hand.
fn book(asked: &Asked, task: usize) -> Result<(), Refusal> {
    let _held = ADMIT.lock_irqsave();
    if asked.has_moved(task) {
        return Err(Refusal::Busy);
    }
    keep(asked, task);
    Ok(())
}

fn leave(task: usize) {
    BOOKED[task].store(false, Relaxed);
    SHARES.end(task);
}

/// What `task_adopt_domain` does.
fn swap(task: usize, to: domain::Key) {
    DOMAIN[task].store(to, Relaxed);
    domain_changed(task, to);
}

fn sum(key: domain::Key) -> u32 {
    SHARES.claim(key, 0).beside()
}

/// The admission has the lock and has seen the old Domain when the task changes it, and books after that. Mutant `rt-swap-looks-first`.
#[test]
fn swap_waits_for_the_booking() {
    const T: usize = 0;
    DOMAIN[T].store(1, Relaxed);
    let asked = ask(T);
    assert!(!asked.has_moved(T));
    MEANWHILE.set(Some(Box::new(move || keep(&asked, T))));
    swap(T, 2);
    // A change that did not wait: the admission books all the same.
    meanwhile();
    assert_eq!((sum(1), sum(2)), (0, SIX), "the booking counts for the Domain the task left");
    leave(T);
    assert_eq!(sum(2), 0);
}

/// The Domain changes between the question and the admission. Mutant `rt-moved-task-booked`.
#[test]
fn moved_task_is_busy() {
    const T: usize = 1;
    DOMAIN[T].store(3, Relaxed);
    let asked = ask(T);
    swap(T, 4);
    assert_eq!(book(&asked, T), Err(Refusal::Busy));
    drop(asked);
    assert_eq!((sum(3), sum(4)), (0, 0));
    assert_eq!(book(&ask(T), T), Ok(()), "asked again, the new Domain's row answers");
    assert_eq!((sum(3), sum(4)), (0, SIX));
    leave(T);
}

/// The task asks once its Domain word has changed and books before its old booking is looked for: it is booked in the new Domain already.
/// Mutant `rt-swap-counts-twice`.
#[test]
fn early_booking_counts_once() {
    const T: usize = 3;
    DOMAIN[T].store(7, Relaxed);
    MEANWHILE.set(Some(Box::new(|| {
        let asked = ask(T);
        assert_eq!(book(&asked, T), Ok(()));
    })));
    swap(T, 8);
    assert_eq!((sum(7), sum(8)), (0, SIX));
    leave(T);
    assert_eq!(sum(8), 0);
}

/// A thread that ends leaves its Domain first and its booking when its CPU has switched away. The others of its Domain find what it ran
/// ahead all the same. Mutant `rt-exit-owes-nobody`.
#[test]
fn ended_thread_still_owes() {
    const T: usize = 4;
    const NEXT: usize = 5;
    for t in [T, NEXT] {
        DOMAIN[t].store(9, Relaxed);
    }
    let asked = ask(T);
    assert_eq!(book(&asked, T), Ok(()));
    drop(asked);
    DOMAIN[T].store(domain::NONE, Relaxed);
    let debt = Debt::new(Lead { until: 1_000, ran: 10 }, SIX, true);
    owe(&mut ADMIT.lock_irqsave(), 0, T, debt, now());
    BOOKED[T].store(false, Relaxed);
    assert_eq!((sum(9), ADMIT.lock_irqsave().owes(9, now())), (0, SIX));
    assert_eq!(Asked::new(NEXT, 60_000, 1_000_000, 0).held, Some(Refusal::RunAhead));
}

/// Both at once, on two CPUs.
#[test]
fn swap_races_with_a_booking() {
    const T: usize = 2;
    for _ in 0..500 {
        DOMAIN[T].store(5, Relaxed);
        let go = Barrier::new(2);
        let booked = std::thread::scope(|s| {
            let booker = s.spawn(|| {
                let asked = ask(T);
                go.wait();
                book(&asked, T).is_ok()
            });
            go.wait();
            swap(T, 6);
            booker.join().unwrap()
        });
        assert_eq!((sum(5), sum(6)), (0, if booked { SIX } else { 0 }));
        leave(T);
    }
}

/// The kernel's side: both admissions look between the lock and the booking, and the Domain word changes before the bookings are looked at.
/// Mutants `rt-reserve-overtaken-books`, `rt-declare-overtaken-books`, `rt-moved-task-unasked`, `rt-swap-told-early`.
#[test]
fn admission_looks_before_booking() {
    let ordered = |src: &str, f: &str, steps: &[&str]| {
        let src = strip(src);
        let b = body(&src, f);
        let at: Vec<_> = steps.iter().map(|s| b.find(s).unwrap_or_else(|| panic!("{f} lost `{s}`"))).collect();
        assert!(at.is_sorted(), "{f}: {steps:?} at {at:?}");
    };
    let admission = [
        "admit_fit(",
        "if let Some(why) = overtaken(asked, idx, cpu) {\n            cause = why;\n            return Err(Refusal::Busy);",
        "asked.keep(idx)",
    ];
    ordered(include_str!("../../../../crates/core/sched/src/rt.rs"), "fn reserve_asked(", &admission);
    ordered(include_str!("../../../../crates/core/sched/src/rt/declare.rs"), "fn declare_booked(", &admission);
    ordered(include_str!("../../../../crates/core/sched/src/rt/admit.rs"), "fn overtaken(",
        &["else if asked.has_moved(idx) {\n        Some(BUSY_DOMAIN_CHANGED)"]);
    ordered(include_str!("../../../../crates/core/sched/src/scheduler/adopt.rs"), "fn move_task(",
        &["domain.swap(key, Ordering::Relaxed)", "super::rt::domain_changed(idx, key);"]);
}
