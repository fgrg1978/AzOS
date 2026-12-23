// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An idle CPU that watches its word loses no wake: the kernel's own `IdleWord` and `wake_list`, in every order of the two CPUs.

use crate::idle_word::{IdleWord, WATCHING};
use crate::interleave::{every_order, Step};
use crate::wake_list::{drain, push, NIL};
use std::cell::Cell;
use std::sync::atomic::{AtomicU32, Ordering};

struct Cpu {
    word: IdleWord,
    head: AtomicU32,
    next: [AtomicU32; 2],
    /// A task on the locked queue, and one the drain took off the deferred list.
    queued: Cell<bool>,
    drained: Cell<bool>,
    runs: Cell<bool>,
    ipi: Cell<bool>,
    timer: Cell<bool>,
}

impl Cpu {
    fn new() -> Self {
        Cpu {
            word: IdleWord::new(),
            head: AtomicU32::new(NIL),
            next: [const { AtomicU32::new(NIL) }; 2],
            queued: Cell::new(false),
            drained: Cell::new(false),
            runs: Cell::new(false),
            ipi: Cell::new(false),
            timer: Cell::new(true),
        }
    }
    fn drain(&self) {
        drain(&self.head, &self.next, |_| self.drained.set(true));
    }
    /// `do_schedule` on this CPU: the word goes back first, then the pick.
    fn pass(&self) -> bool {
        if self.word.is_watched() && self.word.leave() {
            self.drain();
        }
        true
    }
    fn pick(&self) -> bool {
        self.runs.set(self.runs.get() || self.queued.get() || self.drained.get());
        true
    }
    /// The interrupt a doorbell raises: drain, then a pass.
    fn interrupt(&self) {
        if self.ipi.replace(false) {
            self.drain();
            self.pass();
            self.pick();
        }
    }
    fn wake_or_ring(&self) -> bool {
        if !self.word.ask() {
            self.ipi.set(true);
        }
        true
    }
}

/// Watch, wait until the word changes or an interrupt is pending, take the word back, pick.
const IDLES: &[Step<Cpu>] = &[
    |c| {
        c.word.watch();
        true
    },
    |c| c.word.word().load(Ordering::Relaxed) != WATCHING || c.ipi.get(),
    Cpu::pass,
    Cpu::pick,
];

const DIRECT: &[Step<Cpu>] = &[
    |c| {
        c.queued.set(true);
        true
    },
    Cpu::wake_or_ring,
];

const DEFERRED: &[Step<Cpu>] = &[
    |c| {
        assert!(push(&c.head, &c.next, 0));
        true
    },
    Cpu::wake_or_ring,
];

fn ran(c: &Cpu, order: &[usize]) {
    c.interrupt();
    assert!(c.runs.get(), "the woken task never ran: {order:?}");
}

#[test]
fn watched_word_loses_no_wake() {
    assert!(every_order(Cpu::new, &[IDLES, DIRECT], ran) > 1);
}

#[test]
fn deferred_push_reaches_the_watcher() {
    assert!(every_order(Cpu::new, &[IDLES, DEFERRED], ran) > 1);
}

/// The timer interrupt ends the wait and dispatches another task: the CPU is no longer watching.
#[test]
fn busy_cpu_is_rung() {
    let timer: &[Step<Cpu>] = &[
        |c| {
            c.word.watch();
            true
        },
        |c| c.timer.replace(false),
        Cpu::pass,
        Cpu::pick,
    ];
    every_order(Cpu::new, &[timer, DIRECT], ran);
    let c = Cpu::new();
    assert!(timer.iter().all(|s| s(&c)));
    assert!(!c.word.ask(), "a CPU that runs a task was woken by its word");
}

#[test]
fn second_waker_joins_the_first() {
    let w = IdleWord::new();
    assert!(!w.ask());
    w.watch();
    assert!(w.ask() && w.ask());
    assert!(w.leave());
    assert!(!w.leave() && !w.ask());
}

#[test]
fn unsleeping_wait_is_given_up() {
    let w = IdleWord::new();
    for _ in 0..100 {
        w.note(0, true);
        w.note(500, false);
        w.note(0, false);
    }
    assert!(w.sleeps(), "a short wait among long ones, or one that was asked to end, says nothing");
    for _ in 0..100 {
        w.note(0, false);
    }
    assert!(!w.sleeps());
    w.note(500, false);
    assert!(!w.sleeps(), "given up for good");
}
