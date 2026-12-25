// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The JH7110's packed level words with two writers: one runs whole at every point between the other's register accesses,
//! then in every overlap of their accesses, then on free threads. The word is the real one's shape: four pins, one byte each, no set or clear.

use super::gpio_jh7110_out::{Outputs, DOUT};
use azos_drvkit::{Mmio, Width};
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

/// A word two sides reach in the order a schedule gives, one bit an access.
struct Turns {
    schedule: u32,
    state: Mutex<(u32, usize, [bool; 2])>,
    moved: Condvar,
}

struct Side<'a>(&'a Turns, usize);

impl Side<'_> {
    fn turn(&self, access: impl FnOnce(&mut u32)) {
        let (t, me) = (self.0, self.1);
        let mut s = t.state.lock().unwrap();
        while !s.2[1 - me] && t.schedule >> s.1.min(31) & 1 != me as u32 {
            s = t.moved.wait(s).unwrap();
        }
        access(&mut s.0);
        s.1 += 1;
        t.moved.notify_all();
    }

    fn run(self, side: impl FnOnce(&Self)) {
        self.turn(|_| ());
        side(&self);
        self.0.state.lock().unwrap().2[self.1] = true;
        self.0.moved.notify_all();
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

/// Every order of the first twelve steps of two sides that really overlap.
fn overlapped(start: u32, one: impl Fn(&Outputs, &Side) + Sync, two: impl Fn(&Outputs, &Side) + Sync, want: u32) {
    for schedule in 0..1 << 12 {
        let out = Outputs::new();
        let t = Turns { schedule, state: Mutex::new((start | MUXED, 0, [false; 2])), moved: Condvar::new() };
        std::thread::scope(|s| {
            s.spawn(|| Side(&t, 0).run(|b| one(&out, b)));
            s.spawn(|| Side(&t, 1).run(|b| two(&out, b)));
        });
        assert_eq!(t.state.lock().unwrap().0, want | MUXED, "schedule {schedule:#014b}");
    }
}

#[test]
fn overlapped_writes_all_land() {
    overlapped(0x01_0101, |o, b| o.stop(b, 0, false), |o, b| assert!(o.write(b, 1, false)), 0x01_0000);
    overlapped(0x01_0101, |o, b| o.stop(b, 0, false), |o, b| o.stop(b, 2, false), 0x00_0100);
    overlapped(0x01, |o, b| o.stop(b, 0, false), |o, b| { o.write(b, 0, true); }, 0);
    overlapped(0x01_0101, |o, b| o.stop(b, 0, false), |o, b| assert!(o.select(b, 1, 0x14)), 0x01_1400);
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
