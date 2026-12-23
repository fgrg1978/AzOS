// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use crate::runnable_count::{Point, Runnable};
use std::cell::Cell;

const NONE: u32 = 0;
const A: u32 = 1;
const B: u32 = 2;

type R = Runnable<4, 4>;

fn new() -> R {
    R::new(|key| key as usize)
}

#[test]
fn a_ready_task_counts_once() {
    let r = new();
    let state = Cell::new(A);
    r.reaccount(0, || state.get());
    r.reaccount(0, || state.get());
    assert_eq!((r.read(A), r.recorded(0)), (1, A));
    state.set(NONE);
    r.reaccount(0, || state.get());
    assert_eq!((r.read(A), r.recorded(0)), (0, NONE));
}

#[test]
fn same_domain_handoff_is_free() {
    let r = new();
    let (a, b) = (Cell::new(A), Cell::new(NONE));
    r.reaccount(0, || a.get());
    a.set(NONE);
    b.set(A);
    r.reaccount_pair(0, 1, || a.get(), || b.get());
    assert_eq!((r.read(A), r.recorded(0), r.recorded(1)), (1, NONE, A));
}

#[test]
fn cross_domain_handoff_moves_one() {
    let r = new();
    let (a, b) = (Cell::new(A), Cell::new(NONE));
    r.reaccount(0, || a.get());
    a.set(NONE);
    b.set(B);
    r.reaccount_pair(0, 1, || a.get(), || b.get());
    assert_eq!((r.read(A), r.read(B)), (0, 1));
}

#[test]
fn pair_member_rechecked() {
    let r = new();
    let looks = Cell::new(0);
    let b = Cell::new(A);
    r.reaccount_pair(
        0,
        1,
        || {
            looks.set(looks.get() + 1);
            if looks.get() == 1 { A } else { NONE }
        },
        || b.get(),
    );
    assert_eq!((r.read(A), r.recorded(0), r.recorded(1)), (1, NONE, A), "the first member left between its two looks");
}

#[test]
fn remote_stop_never_reads_wrapped() {
    let r = new();
    let state = Cell::new(A);
    let seen = Cell::new(None);
    r.reaccount_at(0, || state.get(), |at| {
        if at == Point::AfterSwap && seen.get().is_none() {
            state.set(NONE);
            r.reaccount(0, || state.get());
            seen.set(Some((r.raw(A), r.read(A))));
        }
    });
    let (raw, read) = seen.get().expect("the other CPU ran");
    assert_eq!(raw, u32::MAX, "the subtract landed before the add: the stored count is below zero");
    assert_eq!(read, 0, "and reads as zero");
    assert_eq!((r.raw(A), r.recorded(0)), (0, NONE), "the add lands and the two moves cancel");
}

#[test]
fn stop_before_swap_not_counted() {
    let r = new();
    let state = Cell::new(A);
    let ran = Cell::new(false);
    r.reaccount_at(0, || state.get(), |at| {
        if at == Point::AfterRead && !ran.get() {
            ran.set(true);
            state.set(NONE);
            r.reaccount(0, || state.get());
        }
    });
    assert!(ran.get());
    assert_eq!((r.raw(A), r.recorded(0)), (0, NONE), "the swap that came last put the record back to what the state says");
}

#[test]
fn unsettled_task_stops_looking() {
    let r = new();
    let flips = Cell::new(0u32);
    r.reaccount(0, || {
        flips.set(flips.get() + 1);
        if flips.get() % 2 == 1 { A } else { B }
    });
    assert!(flips.get() <= 8, "bounded: {} looks", flips.get());
    let left = r.raw(A) + r.raw(B);
    assert_eq!(left, 1, "one count stays, under the record's key");
    assert_eq!(r.raw(r.recorded(0)), 1);
}

/// Every place the other CPU can enter, every state it can leave, every record the task starts from: the count and the record end agreeing with the state.
#[test]
fn two_writes_always_settle() {
    let states = [NONE, A, B];
    let points = [None, Some(Point::AfterRead), Some(Point::AfterSwap)];
    let mut runs = 0;
    for start in states {
        for first in states {
            for second in states {
                for at in points {
                    let r = new();
                    let state = Cell::new(first);
                    r.swap_record(0, start);
                    r.apply(NONE, start);
                    let entered = Cell::new(false);
                    r.reaccount_at(0, || state.get(), |p| {
                        if Some(p) == at && !entered.get() {
                            entered.set(true);
                            state.set(second);
                            r.reaccount(0, || state.get());
                        }
                    });
                    if !entered.get() {
                        state.set(second);
                        r.reaccount(0, || state.get());
                    }
                    let end = state.get();
                    assert_eq!(r.recorded(0), end, "start {start} first {first} second {second} at {at:?}");
                    for key in [A, B] {
                        assert_eq!(r.raw(key), u32::from(key == end), "count of {key}: start {start} first {first} second {second} at {at:?}");
                    }
                    runs += 1;
                }
            }
        }
    }
    assert_eq!(runs, 81);
}
