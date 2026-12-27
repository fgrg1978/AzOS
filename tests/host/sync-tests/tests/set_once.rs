// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `SetOnce`: a boot-time hook written once, read lock-free after.

use azos_common::cell::SetOnce;
use std::sync::atomic::{AtomicUsize, Ordering};

trait Hook: Sync {
    fn id(&self) -> u32;
}
struct Seven;
impl Hook for Seven {
    fn id(&self) -> u32 {
        7
    }
}
static SEVEN: Seven = Seven;
static OTHER: Seven = Seven;

/// **Canary** `set-once-never-open`. Reading before the put answers nothing; after it, the object put. A put that does not open the cell fails the second assert.
#[test]
fn reads_none_until_put() {
    let cell: SetOnce<&'static dyn Hook> = SetOnce::new();
    assert!(cell.get().is_none());
    cell.put(&SEVEN);
    assert_eq!(cell.get().map(|h| h.id()), Some(7));
}

/// **Canary.** Deleting the assert lets a second hook replace the first without a word.
#[test]
#[should_panic(expected = "hook registered twice")]
fn second_put_panics() {
    let cell: SetOnce<&'static dyn Hook> = SetOnce::new();
    cell.put(&SEVEN);
    cell.put(&OTHER);
}

/// Four threads run down the same cells. Each cell keeps one whole value, and the threads it turned away are told that one.
///
/// **Canary** `set-once-two-writers`: a second caller writes while the first still does.
#[test]
fn one_put_wins_race() {
    const CELLS: usize = 20_000;
    let cells: Vec<SetOnce<[usize; 32]>> = (0..CELLS).map(|_| SetOnce::new()).collect();
    let wins = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for me in 0..4 {
            let (cells, wins) = (&cells, &wins);
            s.spawn(move || {
                for c in cells {
                    match c.try_put([me; 32]) {
                        Ok(()) => {
                            wins.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(there) => {
                            assert!(there.iter().all(|&w| w == there[0]), "a value of two writers");
                            assert_eq!(c.get(), Some(there));
                        }
                    }
                }
            });
        }
    });
    assert_eq!(wins.load(Ordering::Relaxed), CELLS);
}

/// Not `Copy`: the cell lends it, it never copies it out.
#[derive(Debug, PartialEq)]
struct Whole([usize; 32]);

impl Whole {
    fn of(me: usize) -> Self {
        Self([me; 32])
    }
    fn is_whole(&self) -> bool {
        self.0.iter().all(|&w| w == self.0[0] && w != 0)
    }
}

/// The first `get_or_put` makes the value; a later one gets the same place and never makes again.
#[test]
fn lent_value_is_made_once() {
    static CELL: SetOnce<Whole> = SetOnce::new();
    assert!(CELL.get_ref().is_none());
    let first: &'static Whole = CELL.get_or_put(|| Whole::of(3));
    let again = CELL.get_or_put(|| panic!("made twice"));
    assert!(std::ptr::eq(first, again), "the value moved");
    assert_eq!(CELL.get_ref(), Some(&Whole::of(3)));
}

/// A `make` that panics leaves the cell empty, so the next caller makes the value.
#[test]
fn a_panicking_make_leaves_the_cell_makeable() {
    let cell: SetOnce<Whole> = SetOnce::new();
    let died = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cell.get_or_put(|| panic!("make died")).0[0]));
    assert!(died.is_err());
    assert!(cell.get_ref().is_none());
    assert_eq!(cell.get_or_put(|| Whole::of(4)), &Whole::of(4));
}

/// While the first caller is still in `make`, a second caller and a reader see nothing; the second returns the first's value.
///
/// **Canary** `set-once-ref-two-makers`: the second caller makes a value too.
#[test]
fn a_second_caller_waits_for_the_maker() {
    let cell: SetOnce<Whole> = SetOnce::new();
    let (making, open, second_done) = (AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0));
    std::thread::scope(|s| {
        s.spawn(|| {
            cell.get_or_put(|| {
                making.store(1, Ordering::Release);
                while open.load(Ordering::Acquire) == 0 {
                    std::hint::spin_loop();
                }
                Whole::of(1)
            });
        });
        while making.load(Ordering::Acquire) == 0 {
            std::hint::spin_loop();
        }
        s.spawn(|| {
            assert_eq!(cell.get_or_put(|| panic!("a second maker")), &Whole::of(1));
            second_done.store(1, Ordering::Release);
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        let early = cell.get_ref().is_some();
        let no_wait = second_done.load(Ordering::Acquire) != 0;
        open.store(1, Ordering::Release);
        assert!(!early, "a value before its make ended");
        assert!(!no_wait, "the second caller did not wait");
    });
    assert_eq!(second_done.load(Ordering::Acquire), 1);
    assert_eq!(cell.get_ref(), Some(&Whole::of(1)));
}

/// Two racers on each cell and a reader behind them: one make per cell, and every value seen is whole and the same for all.
#[test]
fn two_racers_one_make_readers_see_it_whole() {
    const CELLS: usize = 20_000;
    let cells: Vec<SetOnce<Whole>> = (0..CELLS).map(|_| SetOnce::new()).collect();
    let makes = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for me in 1..=2 {
            let (cells, makes) = (&cells, &makes);
            s.spawn(move || {
                for c in cells {
                    let v = c.get_or_put(|| {
                        makes.fetch_add(1, Ordering::Relaxed);
                        Whole::of(me)
                    });
                    assert!(v.is_whole(), "a value of two writers");
                    assert!(std::ptr::eq(v, c.get_ref().expect("put")));
                }
            });
        }
        s.spawn(|| {
            for c in &cells {
                if let Some(v) = c.get_ref() {
                    assert!(v.is_whole(), "a reader saw half a value");
                }
            }
        });
    });
    assert_eq!(makes.load(Ordering::Relaxed), CELLS);
}
