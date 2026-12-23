// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The stall clock of a Domain: wall time while a task waits, "full" only while every non-idle task does, and the window it is told over.
//! Canary `stall-not-counted-canary`: a wait adds no time. Canary `stall-old-seat-canary`: the wait of a Domain that left the slot is taken off the one in it. Canary `stall-average-stalls-canary`: the average stops short of zero.

use super::stall::{Share, Stall, MIN_WINDOW_MS};

const MS: u64 = 1000;

/// A window of one second at `MS` ticks a millisecond, averaged over one window (no smoothing), told at a step of 50.
fn close(s: &Stall, now: u64, others: u32) -> Option<Share> {
    s.window(now, others, 1000 * MS, MIN_WINDOW_MS * MS, 1, 50)
}

#[test]
fn some_counts_wall_time() {
    let s = Stall::new();
    let a = s.enter(100 * MS, 3);
    let b = s.enter(200 * MS, 3);
    s.leave(300 * MS, 3, a);
    s.leave(500 * MS, 3, b);
    let (some, full) = s.totals(900 * MS);
    assert_eq!(some, 400 * MS, "two overlapping waits are one stretch of wall time, not a sum");
    assert_eq!(full, 0, "other tasks of the Domain ran all the time");
}

#[test]
fn full_needs_no_task_running() {
    let s = Stall::new();
    assert_eq!(close(&s, 1000 * MS, 2), None, "the first call only marks the start");
    let a = s.enter(1100 * MS, 1);
    let b = s.enter(1300 * MS, 0);
    s.leave(1500 * MS, 1, b);
    s.leave(1600 * MS, 1, a);
    let (some, full) = s.totals(2000 * MS);
    assert_eq!((some, full), (500 * MS, 200 * MS), "the second task stopped the other's run at 1300; the first to leave ran again");
    let told = close(&s, 2000 * MS, 2).expect("the window closed with 500 and 200 per mille");
    assert_eq!(told, Share { some: 500, full: 200 });
}

#[test]
fn window_below_minimum_refused() {
    let s = Stall::new();
    let _a = s.enter(0, 0);
    assert_eq!(s.window(10_000 * MS, 1, 100 * MS, MIN_WINDOW_MS * MS, 1, 1), None, "a 100 ms window is refused");
    assert_eq!(s.window(20_000 * MS, 1, 100 * MS, MIN_WINDOW_MS * MS, 1, 1), None, "and keeps no window open");
}

#[test]
fn small_move_not_told() {
    let s = Stall::new();
    close(&s, 1000 * MS, 1);
    let a = s.enter(1000 * MS, 0);
    s.leave(1500 * MS, 1, a);
    assert_eq!(close(&s, 2000 * MS, 1), Some(Share { some: 500, full: 500 }), "the first move is told");
    let a = s.enter(2000 * MS, 0);
    s.leave(2480 * MS, 1, a);
    assert_eq!(close(&s, 3000 * MS, 1), None, "20 per mille is below the step of 50");
    assert_eq!(close(&s, 4000 * MS, 1), Some(Share { some: 0, full: 0 }), "the return to zero is told");
}

#[test]
fn average_follows_windows() {
    let s = Stall::new();
    s.window(1000 * MS, 1, 1000 * MS, MIN_WINDOW_MS * MS, 4, 1);
    let _a = s.enter(1000 * MS, 0);
    let first = s.window(2000 * MS, 1, 1000 * MS, MIN_WINDOW_MS * MS, 4, 1).unwrap();
    assert_eq!(first.some, 250, "a window at 1000 per mille moves a four-window average a quarter of the way");
    let second = s.window(3000 * MS, 1, 1000 * MS, MIN_WINDOW_MS * MS, 4, 1).unwrap();
    assert!(second.some > first.some && second.some <= 1000);
}

#[test]
fn average_reaches_zero() {
    let s = Stall::new();
    s.window(1000 * MS, 1, 1000 * MS, MIN_WINDOW_MS * MS, 10, 1);
    let a = s.enter(1000 * MS, 0);
    s.leave(1100 * MS, 1, a);
    let busy = s.window(2000 * MS, 1, 1000 * MS, MIN_WINDOW_MS * MS, 10, 1).expect("a window");
    assert_eq!(busy.some, 10, "100 per mille, a tenth of the way");
    let mut last = busy.some;
    for k in 3..40 {
        if let Some(s2) = s.window(k * 1000 * MS, 1, 1000 * MS, MIN_WINDOW_MS * MS, 10, 1) {
            last = s2.some;
        }
    }
    assert_eq!(last, 0, "quiet windows end at zero, not at the last few per mille the division drops");
}

#[test]
fn old_seat_spares_new_domain() {
    let s = Stall::new();
    let old = s.enter(100 * MS, 0);
    s.reset();
    let new = s.enter(200 * MS, 0);
    s.leave(300 * MS, 1, old);
    assert_eq!(s.totals(400 * MS).0, 200 * MS, "the new Domain's task still waits");
    s.leave(400 * MS, 1, new);
    assert_eq!(s.totals(900 * MS).0, 200 * MS);
}
