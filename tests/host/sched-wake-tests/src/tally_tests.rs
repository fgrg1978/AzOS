// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What another CPU does between a count and its mark never lowers the count under the tasks it still counts.

use crate::stop_policy::{forced_count, forced_uncount, ACCT_NONE};
use crate::tally::{recount, Tally};
use core::cell::Cell;
use core::sync::atomic::{AtomicU16, AtomicU64};

/// One other task is counted. `race` runs just before the next `up`.
struct Racy<'a> {
    n: Cell<i32>,
    lowest: Cell<i32>,
    race: Cell<Option<&'a dyn Fn()>>,
}

impl Racy<'_> {
    fn one() -> Self {
        Racy { n: Cell::new(1), lowest: Cell::new(1), race: Cell::new(None) }
    }
}

impl Tally for Racy<'_> {
    fn up(&self) {
        if let Some(f) = self.race.take() {
            f();
        }
        self.n.set(self.n.get() + 1);
    }
    fn down(&self) {
        self.n.set(self.n.get() - 1);
        self.lowest.set(self.lowest.get().min(self.n.get()));
    }
}

/// Task 7 consumes its stop as it is counted. Another stopped task about to block reads the count: 0, and it sleeps for good.
/// Mutant `forced-counted-late`.
#[test]
fn racing_exit_hides_no_stop() {
    let word = AtomicU64::new(ACCT_NONE);
    let count = Racy::one();
    let race = || {
        let _ = forced_uncount(&word, &count, 7);
    };
    count.race.set(Some(&race));
    assert!(forced_count(&word, &count, 7));
    assert!(count.race.take().is_none(), "nothing was counted");
    assert_eq!((count.lowest.get(), count.n.get()), (1, 2), "another task's stop read as none");
    assert!(!forced_count(&word, &count, 7));
    assert_eq!(count.n.get(), 2, "a repeated stop stayed counted");
}

/// The slot leaves the CPU as it is counted there. Mutant `band-counted-late`.
#[test]
fn racing_move_hides_no_pin() {
    const NONE: u16 = u16::MAX;
    let mark = AtomicU16::new(NONE);
    let counts = [Racy::one(), Racy::one()];
    let race = || recount(&mark, NONE, &counts);
    counts[1].race.set(Some(&race));
    recount(&mark, 1, &counts);
    assert_eq!((counts[1].lowest.get(), counts[1].n.get()), (1, 2), "the CPU read as free of real-time tasks");
    counts[1].race.set(None);
    recount(&mark, 0, &counts);
    recount(&mark, 0, &counts);
    assert_eq!((counts[0].n.get(), counts[1].n.get()), (2, 1));
}
