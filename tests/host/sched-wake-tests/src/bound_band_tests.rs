// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The per-CPU count of band tasks pinned to a CPU: it follows a sweep of the pool through every move.

use super::bound_band::{home_of, BoundBand, MAX_CPUS, NONE};
use core::cell::Cell;

const POOL: usize = 64;

#[test]
fn home_needs_all_three() {
    assert_eq!(home_of(3, true, true), 3);
    assert_eq!(home_of(-1, true, true), NONE, "unpinned");
    assert_eq!(home_of(3, false, true), NONE, "outside the band");
    assert_eq!(home_of(3, true, false), NONE, "exited");
}

#[test]
fn pinned_band_task_is_counted() {
    let b = BoundBand::new();
    b.account(5, || 3);
    assert_eq!(b.on(3), 1);
    assert_eq!(b.recorded(5), 3);
}

#[test]
fn leaving_the_band_uncounts() {
    let b = BoundBand::new();
    b.account(5, || 3);
    b.account(5, || NONE);
    assert_eq!(b.on(3), 0, "the CPU it left still counts it");
}

#[test]
fn a_move_changes_the_cpu() {
    let b = BoundBand::new();
    b.account(5, || 3);
    b.account(5, || 1);
    assert_eq!((b.on(3), b.on(1)), (0, 1));
}

#[test]
fn an_unchanged_slot_counts_once() {
    let b = BoundBand::new();
    for _ in 0..5 {
        b.account(5, || 2);
    }
    assert_eq!(b.on(2), 1);
}

#[test]
fn slot_past_the_pool_ignored() {
    let b = BoundBand::new();
    b.account(crate::task::MAX_TASKS, || 0);
    b.account(usize::MAX, || 0);
    assert_eq!(b.on(0), 0);
    assert_eq!(b.on(MAX_CPUS), 0, "a CPU past the table reads zero");
}

#[test]
fn a_racing_writer_converges() {
    let b = BoundBand::new();
    let seen = Cell::new(0);
    b.account(7, || {
        seen.set(seen.get() + 1);
        if seen.get() <= 1 { 2 } else { 4 }
    });
    assert_eq!(b.recorded(7), 4, "the record is not what the fields hold");
    assert_eq!((b.on(2), b.on(4)), (0, 1));
}

/// A model pool: fields move at random, the count must equal a sweep after each move.
#[test]
fn count_equals_sweep_after_churn() {
    let b = BoundBand::new();
    let fields = std::cell::RefCell::new([(-1i8, false, false); POOL]);
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for step in 0..4000 {
        let idx = (next() % POOL as u64) as usize;
        {
            let mut f = fields.borrow_mut();
            let r = next();
            match r % 3 {
                0 => f[idx].0 = ((r >> 8) % 4) as i8 - 1,
                1 => f[idx].1 = !f[idx].1,
                _ => f[idx].2 = !f[idx].2,
            }
        }
        b.account(idx, || {
            let (a, rt, alive) = fields.borrow()[idx];
            home_of(a, rt, alive)
        });
        for cpu in 0..3 {
            let swept = fields.borrow().iter().filter(|(a, rt, alive)| home_of(*a, *rt, *alive) == cpu as u16).count();
            assert_eq!(b.on(cpu) as usize, swept, "step {step}: cpu {cpu}");
        }
    }
}
