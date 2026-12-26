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
