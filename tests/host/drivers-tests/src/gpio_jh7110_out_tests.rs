// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The JH7110's packed level words with more than one writer: one runs whole at every point between the other's register
//! accesses, then two and three in every order of their first accesses, then on free threads. The word is the real one's
//! shape: four pins, one byte each, no set or clear.

use super::gpio_jh7110_out::{Outputs, DOUT};
use azos_drvkit::{Mmio, Width};
use azos_sync::spinlock::{irqs_masked, masked};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
use std::sync::{Condvar, Mutex};

/// Pin 3 carries a peripheral's signal, not a level.
const MUXED: u32 = 0x2A << 24;

struct Block<'a> {
    word: Cell<u32>,
    /// The other side runs before access `at`; an access past the last means after everything.
    at: usize,
    seen: Cell<usize>,
    other: Cell<Option<&'a dyn Fn(&Block)>>,
}

impl<'a> Block<'a> {
    fn new(word: u32, at: usize, other: &'a dyn Fn(&Block)) -> Self {
        Block { word: Cell::new(word), at, seen: Cell::new(0), other: Cell::new(Some(other)) }
    }

    fn step(&self) {
        let n = self.seen.replace(self.seen.get() + 1);
        if n == self.at {
            self.run_other();
        }
    }

    /// Whether the other side was still to run.
    fn run_other(&self) -> bool {
        self.other.take().map(|f| f(self)).is_some()
    }
}

impl Mmio for Block<'_> {
    fn load(&self, off: usize, w: Width) -> u64 {
        assert_eq!((off, w), (DOUT, Width::W32));
        self.step();
        self.word.get().into()
    }
    fn store(&self, off: usize, w: Width, v: u64) {
        assert_eq!((off, w), (DOUT, Width::W32));
        self.step();
        self.word.set(v as u32);
    }
    fn base(&self) -> usize {
        0
    }
}

/// `one`, with `two` whole at every point of it; the word must end as `want` each time.
fn interleaved(start: u32, one: impl Fn(&Outputs, &Block), two: impl Fn(&Outputs, &Block), want: u32) {
    let mut at = 0;
    loop {
        let out = Outputs::new();
        let other = |b: &Block| two(&out, b);
        let b = Block::new(start | MUXED, at, &other);
        one(&out, &b);
        let after = b.run_other();
        assert_eq!(b.word.get(), want | MUXED, "the other side ran before access {at}");
        if after {
            assert!(at >= 2, "a side is a load and a store at least");
            return;
        }
        at += 1;
    }
}

#[test]
fn stop_keeps_a_neighbours_write() {
    interleaved(0x01_0101, |o, b| o.stop(b, 0, false), |o, b| assert!(o.write(b, 1, false)), 0x01_0000);
    interleaved(0x00_0001, |o, b| o.stop(b, 0, false), |o, b| assert!(o.write(b, 2, true)), 0x01_0000);
}

#[test]
fn write_keeps_a_neighbours_stop() {
    interleaved(0x01_0101, |o, b| assert!(o.write(b, 1, false)), |o, b| o.stop(b, 0, false), 0x01_0000);
    interleaved(0x01_0100, |o, b| assert!(o.toggle(b, 1)), |o, b| o.stop(b, 2, false), 0);
}

#[test]
fn two_stops_both_land() {
    interleaved(0x01_0101, |o, b| o.stop(b, 0, false), |o, b| o.stop(b, 2, false), 0x00_0100);
}

#[test]
fn stop_wins_its_own_pin() {
    interleaved(0x01, |o, b| { o.write(b, 0, true); }, |o, b| o.stop(b, 0, false), 0);
    interleaved(0x01, |o, b| o.stop(b, 0, false), |o, b| { o.write(b, 0, true); }, 0);
}

/// The hold moves to the brake's level while the coast's store is under way, or while a neighbour is written.
#[test]
fn moved_hold_is_seen() {
    let coast_then_write = |o: &Outputs, b: &Block| {
        o.stop(b, 0, false);
        assert!(o.write(b, 1, true));
    };
    interleaved(0, coast_then_write, |o, b| o.stop(b, 0, true), 0x0101);
}

/// The pin mux routes a peripheral's signal to a neighbour of the pin a stop drives; it cannot route a held pin away.
#[test]
fn mux_and_stop_both_land() {
    const SIGNAL: u32 = 0x14;
    interleaved(0x01_0101, |o, b| o.stop(b, 0, false), |o, b| assert!(o.select(b, 1, SIGNAL)), 0x01_1400);
    interleaved(0x01_0101, |o, b| assert!(o.select(b, 1, SIGNAL)), |o, b| o.stop(b, 0, false), 0x01_1400);
    interleaved(0x01, |o, b| { o.select(b, 0, SIGNAL); }, |o, b| o.stop(b, 0, false), 0);
    let none = |_: &Block| {};
    let (out, b) = (Outputs::new(), Block::new(1, usize::MAX, &none));
    out.stop(&b, 0, false);
    assert!(!out.select(&b, 0, SIGNAL) && out.select(&b, 0, 0));
    out.hold.release(0);
    assert!(out.select(&b, 0, SIGNAL));
    assert_eq!(b.word.get(), SIGNAL);
}

/// A stop took the pin low and its hold was released: neither a neighbour's repair nor a write it overtook raises the pin.
#[test]
fn released_pin_is_not_raised() {
    let stop_then_release = |o: &Outputs, b: &Block| {
        o.stop(b, 1, false);
        o.hold.release(1);
    };
    let write_first = |o: &Outputs, b: &Block| {
        assert!(o.write(b, 1, true));
        stop_then_release(o, b);
    };
    interleaved(0x01, |o, b| o.stop(b, 0, false), write_first, 0);
    let write_then_neighbour = |o: &Outputs, b: &Block| {
        o.write(b, 1, true);
        o.stop(b, 0, false);
    };
    interleaved(0x01, write_then_neighbour, stop_then_release, 0);
}

/// A word several sides reach in a given order. A side runs alone from one access to its next, so an order always plays out
/// the same.
struct Turns {
    state: Mutex<Play>,
    moved: Condvar,
}

struct Play {
    word: u32,
    /// The side of each access, a digit each in the base of their number, lowest first. Past its end the first side left runs.
    order: usize,
    left: Vec<bool>,
    waiting: usize,
    next: Option<usize>,
}

impl Turns {
    /// Give the next turn once every side left waits for one.
    fn pick(&self, s: &mut Play) {
        if s.waiting == s.left.iter().filter(|left| **left).count() {
            let sides = s.left.len();
            let due = s.order % sides;
            s.order /= sides;
            s.next = [due].into_iter().chain(0..sides).find(|side| s.left[*side]);
            self.moved.notify_all();
        }
    }
}

struct Side<'a>(&'a Turns, usize);

impl Side<'_> {
    fn turn(&self, access: impl FnOnce(&mut u32)) {
        let mut s = self.0.state.lock().unwrap();
        s.waiting += 1;
        self.0.pick(&mut s);
        while s.next != Some(self.1) {
            s = self.0.moved.wait(s).unwrap();
        }
        s.next = None;
        s.waiting -= 1;
        access(&mut s.word);
    }
}

/// Also when its side panics, or the others would wait for ever.
impl Drop for Side<'_> {
    fn drop(&mut self) {
        let mut s = self.0.state.lock().unwrap();
        s.left[self.1] = false;
        self.0.pick(&mut s);
    }
}

impl Mmio for Side<'_> {
    fn load(&self, off: usize, _w: Width) -> u64 {
        assert_eq!(off, DOUT);
        let mut v = 0;
        self.turn(|word| v = *word);
        v.into()
    }
    fn store(&self, off: usize, _w: Width, v: u64) {
        assert_eq!(off, DOUT);
        self.turn(|word| *word = v as u32);
    }
    fn base(&self) -> usize {
        0
    }
}

type Work<'a> = &'a (dyn Fn(&Outputs, &Side) + Sync);

/// Every order of the first `steps` steps of sides that really overlap; a side's start is a step too.
fn overlapped(start: u32, steps: u32, sides: &[Work], want: u32) {
    for order in 0..sides.len().pow(steps) {
        let out = Outputs::new();
        let play = Play { word: start | MUXED, order, left: vec![true; sides.len()], waiting: 0, next: None };
        let t = Turns { state: Mutex::new(play), moved: Condvar::new() };
        std::thread::scope(|s| {
            let (t, out) = (&t, &out);
            for (me, work) in sides.iter().enumerate() {
                s.spawn(move || {
                    let bus = Side(t, me);
                    bus.turn(|_| ());
                    work(out, &bus);
                });
            }
        });
        assert_eq!(t.state.lock().unwrap().word, want | MUXED, "order {order}");
    }
}

#[test]
fn overlapped_writes_all_land() {
    overlapped(0x01_0101, 12, &[&|o, b| o.stop(b, 0, false), &|o, b| assert!(o.write(b, 1, false))], 0x01_0000);
    overlapped(0x01_0101, 12, &[&|o, b| o.stop(b, 0, false), &|o, b| o.stop(b, 2, false)], 0x00_0100);
    overlapped(0x01, 12, &[&|o, b| o.stop(b, 0, false), &|o, b| { o.write(b, 0, true); }], 0);
    overlapped(0x01_0101, 12, &[&|o, b| o.stop(b, 0, false), &|o, b| assert!(o.select(b, 1, 0x14))], 0x01_1400);
}

/// Two stops and a writer on one word. A stop undoes the write and repairs it while the other stop holds the word it read in
/// between.
#[test]
fn three_sides_lose_no_level() {
    overlapped(0x01_0001, 8, &[&|o, b| o.stop(b, 0, false), &|o, b| assert!(o.write(b, 1, true)), &|o, b| o.stop(b, 2, false)], 0x00_0100);
}

/// As above, and the pin is written again while both stops may be repairing it.
#[test]
fn two_repairs_lose_no_level() {
    let write_twice = |o: &Outputs, b: &Side| assert!(o.write(b, 1, true) && o.write(b, 1, false));
    overlapped(0x01_0001, 8, &[&|o, b| o.stop(b, 0, false), &write_twice, &|o, b| o.stop(b, 2, false)], 0);
}

struct Shared(AtomicU32);

impl Mmio for Shared {
    fn load(&self, off: usize, _w: Width) -> u64 {
        // The other pins' words have nobody on them.
        if off == DOUT { self.0.load(SeqCst).into() } else { 0 }
    }
    fn store(&self, off: usize, _w: Width, v: u64) {
        if off == DOUT { self.0.store(v as u32, SeqCst) }
    }
    fn base(&self) -> usize {
        0
    }
}

/// A shared word with something that happens before each access; `true` before a store.
struct Hooked<'a> {
    word: &'a Shared,
    before: &'a dyn Fn(bool),
}

impl Mmio for Hooked<'_> {
    fn load(&self, off: usize, w: Width) -> u64 {
        (self.before)(false);
        self.word.load(off, w)
    }
    fn store(&self, off: usize, w: Width, v: u64) {
        (self.before)(true);
        self.word.store(off, w, v);
    }
    fn base(&self) -> usize {
        0
    }
}

#[test]
fn raised_held_pin_heals() {
    let (out, word) = (Outputs::new(), Shared(AtomicU32::new(0)));
    out.stop(&word, 1, false);
    word.0.store(0x0100, SeqCst);
    assert!(out.write(&word, 2, true));
    assert_eq!(word.0.load(SeqCst), 0x01_0000);
}

#[test]
fn stop_runs_with_interrupts_off() {
    let (out, word) = (Outputs::new(), Shared(AtomicU32::new(0x01)));
    let bus = Hooked { word: &word, before: &|_| assert!(masked()) };
    out.stop(&bus, 0, false);
    assert!(!masked());
    irqs_masked(|| {
        out.stop(&bus, 0, true);
        assert!(masked());
    });
}

/// A neighbour is written before every store of a stop, so the stop runs out of looks; another pin is stopped before one of
/// the stores, the last too.
#[test]
fn last_look_keeps_every_hold() {
    let stores_with_stop_at = |at: u32| {
        let (out, word, stores) = (Outputs::new(), Shared(AtomicU32::new(0x01_0001)), Cell::new(0));
        let before = |store: bool| {
            if store {
                stores.set(stores.get() + 1);
                if stores.get() == at {
                    out.stop(&word, 2, false);
                }
                out.write(&word, 1, stores.get() % 2 == 0);
            }
        };
        out.stop(&Hooked { word: &word, before: &before }, 0, false);
        let pin_2 = if at == 0 { 0x01_0000 } else { 0 };
        assert_eq!(word.0.load(SeqCst) & 0xFF_00FF, pin_2, "pin 2 stopped before store {at}");
        stores.get()
    };
    let looks = stores_with_stop_at(0);
    for at in 1..=looks {
        assert!(stores_with_stop_at(at) <= looks + 1);
    }
}

/// Two harts stop two pins while a third, the one writer the lock lets in, works a neighbour.
#[test]
fn threads_lose_no_level() {
    for round in 0..2000 {
        let (out, reg, go) = (Outputs::new(), Shared(AtomicU32::new(0x01_0001)), AtomicBool::new(false));
        std::thread::scope(|s| {
            let (out, reg) = (&out, &reg);
            let wait = || while !go.load(SeqCst) { std::hint::spin_loop() };
            s.spawn(move || { wait(); out.stop(reg, 0, false) });
            s.spawn(move || { wait(); out.stop(reg, 2, false) });
            s.spawn(move || {
                wait();
                for i in 0..9 {
                    assert!(out.write(reg, 1, i % 2 == 0));
                }
            });
            go.store(true, SeqCst);
        });
        assert_eq!(reg.0.load(SeqCst), 0x00_0100, "round {round}");
    }
}
