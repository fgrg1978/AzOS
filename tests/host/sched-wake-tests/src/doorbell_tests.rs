// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! No wake is lost by a doorbell that did not ring: the kernel's own `Cover`, `must_ring` and `wake_list`, in every order of the two harts.

use crate::doorbell::{must_ring, Cover, Target};
use crate::interleave::{every_order, Step};
use crate::wake_list::{drain, push, NIL};
use std::cell::{Cell, RefCell};
use std::sync::atomic::AtomicU32;

const IDLE: usize = 0;
const RUNNER: usize = 1;
const OTHER: usize = 2;
const WOKEN: usize = 3;

/// One target CPU: its queue behind its lock, the task it runs, its timer.
struct Cpu {
    irq_masked: Cell<bool>,
    covered_seen: Cell<bool>,
    locked: Cell<bool>,
    queue: RefCell<Vec<usize>>,
    current: Cell<usize>,
    cover: Cover,
    slice_timer: Cell<bool>,
    due: Cell<bool>,
    rung: Cell<bool>,
    picked: Cell<usize>,
}

impl Cpu {
    fn covered_runner(queue: &[usize]) -> Self {
        let cover = Cover::new();
        cover.raise();
        Cpu {
            irq_masked: Cell::new(false),
            covered_seen: Cell::new(false),
            locked: Cell::new(false),
            queue: RefCell::new(queue.to_vec()),
            current: Cell::new(RUNNER),
            cover,
            slice_timer: Cell::new(true),
            due: Cell::new(true),
            rung: Cell::new(false),
            picked: Cell::new(usize::MAX),
        }
    }
}

fn lock(c: &Cpu) -> bool {
    !c.locked.replace(true)
}
fn unlock(c: &Cpu) -> bool {
    c.locked.set(false);
    true
}

/// The waker, on another hart: the queue section of `remote_wake_try`, then `ring_doorbell`.
const WAKER: &[Step<Cpu>] = &[
    |c| !c.irq_masked.replace(true),
    lock,
    |c| {
        c.queue.borrow_mut().push(WOKEN);
        true
    },
    |c| { c.covered_seen.set(c.cover.is_up()); true },
    |c| {
        let t = Target { covered: c.covered_seen.get(), tickless: false, core_scheduled: false };
        c.due.set(must_ring(t, true, || c.current.get() == IDLE));
        true
    },
    unlock,
    |c| c.irq_masked.replace(false),
    |c| {
        if c.due.get() {
            c.rung.set(true);
        }
        true
    },
];

/// `do_schedule` on the target when the runner leaves this CPU (a misfit move): it is still `current` until the switch.
const LEAVES: &[Step<Cpu>] = &[
    |c| {
        c.cover.lower();
        true
    },
    lock,
    |c| {
        let mut q = c.queue.borrow_mut();
        c.picked.set(if q.is_empty() { IDLE } else { q.remove(0) });
        true
    },
    unlock,
    |c| {
        c.current.set(c.picked.get());
        true
    },
    |c| {
        let contested = c.current.get() != IDLE && !c.queue.borrow().is_empty();
        c.slice_timer.set(contested);
        if contested {
            c.cover.raise();
        }
        true
    },
];

/// The slice end fires: the handler wrote the next tick over it, then `schedule` asks the rule, which keeps the runner.
const TICKS: &[Step<Cpu>] = &[
    |c| {
        c.slice_timer.set(false);
        true
    },
    |c| {
        c.cover.lower();
        true
    },
    lock,
    |c| {
        c.picked.set(c.queue.borrow().len());
        true
    },
    unlock,
    |c| {
        if !c.queue.borrow().is_empty() {
            c.slice_timer.set(true);
            c.cover.raise();
        }
        true
    },
];

fn not_lost(c: &Cpu, order: &[usize]) {
    let looked_at = c.current.get() == WOKEN || c.rung.get() || c.slice_timer.get();
    assert!(looked_at, "the woken task waits for nobody: {order:?}");
    assert!(!c.cover.is_up() || c.slice_timer.get(), "covered with no slice end programmed: {order:?}");
}

#[test]
fn leaving_runner_loses_no_wake() {
    assert!(every_order(|| Cpu::covered_runner(&[]), &[WAKER, LEAVES], not_lost) > 100);
    assert!(every_order(|| Cpu::covered_runner(&[OTHER]), &[WAKER, LEAVES], not_lost) > 100);
}

#[test]
fn slice_end_loses_no_wake() {
    assert!(every_order(|| Cpu::covered_runner(&[]), &[WAKER, TICKS], not_lost) > 100);
}

#[test]
fn covered_wake_rings_nothing() {
    let c = Cpu::covered_runner(&[OTHER]);
    assert!(WAKER.iter().all(|s| s(&c)));
    assert!(!c.rung.get());
}

const COVERED: Target = Target { covered: true, tickless: false, core_scheduled: false };

#[test]
fn tickless_hart_always_rings() {
    assert!(must_ring(Target { tickless: true, ..COVERED }, true, || false));
}

#[test]
fn winner_and_better_class_ring() {
    assert!(must_ring(COVERED, true, || true));
    assert!(must_ring(COVERED, false, || false));
    assert!(must_ring(Target { core_scheduled: true, ..COVERED }, true, || false));
    assert!(!must_ring(COVERED, true, || false));
}

/// The deferred list of one CPU and its doorbell line.
struct List {
    head: AtomicU32,
    next: [AtomicU32; 4],
    first: [Cell<bool>; 2],
    pending: Cell<bool>,
    rings: Cell<u32>,
    acked: Cell<bool>,
    got: RefCell<Vec<usize>>,
}

impl List {
    fn new() -> Self {
        List {
            head: AtomicU32::new(NIL),
            next: [const { AtomicU32::new(NIL) }; 4],
            first: Default::default(),
            pending: Cell::new(false),
            rings: Cell::new(0),
            acked: Cell::new(false),
            got: RefCell::new(Vec::new()),
        }
    }
    fn push(&self, who: usize) -> bool {
        self.first[who].set(push(&self.head, &self.next, who));
        true
    }
    fn ring(&self, who: usize) -> bool {
        if self.first[who].get() {
            self.pending.set(true);
            self.rings.set(self.rings.get() + 1);
        }
        true
    }
    fn ack(&self) -> bool {
        self.acked.set(self.pending.replace(false));
        true
    }
    fn take(&self) -> bool {
        if self.acked.get() {
            drain(&self.head, &self.next, |s| self.got.borrow_mut().push(s));
        }
        true
    }
}

#[test]
fn deferred_wakes_all_drain() {
    let a: &[Step<List>] = &[|l| l.push(0), |l| l.ring(0)];
    let b: &[Step<List>] = &[|l| l.push(1), |l| l.ring(1)];
    let target: &[Step<List>] = &[List::ack, List::take, List::ack, List::take];
    let orders = every_order(List::new, &[a, b, target], |l, order| {
        // The hart takes what is still pending, and nothing else will come.
        l.ack();
        l.take();
        let mut got = l.got.borrow().clone();
        got.sort_unstable();
        assert_eq!(got, [0, 1], "a deferred wake stayed on the list: {order:?}");
        assert!((1..=2).contains(&l.rings.get()));
    });
    assert_eq!(orders, 420);
}

#[test]
fn burst_before_drain_rings_once() {
    let (head, next) = (AtomicU32::new(NIL), [const { AtomicU32::new(NIL) }; 4]);
    let rings = |slots: &[usize]| slots.iter().filter(|&&s| push(&head, &next, s)).count();
    assert_eq!(rings(&[0, 1, 2]), 1);
    assert_eq!(drain(&head, &next, |_| ()), 3);
    assert_eq!(rings(&[3, 0]), 1);
}
