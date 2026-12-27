// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `OnceObj` makes one object and gives it to one owner. `TryCell` has one holder.

use azos_common::cell::TryCell;
use azos_sync_tests::once_obj::OnceObj;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// **Canary** `once-obj-two-makers`: a caller that finds another making the object makes its own.
#[test]
fn racing_first_uses_make_one() {
    let obj: OnceObj<u32> = OnceObj::new();
    let made = AtomicUsize::new(0);
    let taken = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                assert!(obj.make(|| {
                    made.fetch_add(1, Ordering::Relaxed);
                    std::thread::sleep(Duration::from_millis(20));
                    Some(7)
                }));
                if let Some(v) = obj.take() {
                    assert_eq!(v, 7);
                    taken.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });
    assert_eq!(made.load(Ordering::Relaxed), 1, "one source ran");
    assert_eq!(taken.load(Ordering::Relaxed), 1, "one owner");
}

/// Four threads reach for each made object at the same moment.
///
/// **Canary** `once-obj-two-owners`: a taken object still counts as there to take.
#[test]
fn made_object_has_one_taker() {
    const OBJECTS: usize = 20_000;
    let objs: Vec<OnceObj<[usize; 64]>> = (0..OBJECTS).map(|_| OnceObj::new()).collect();
    for (i, o) in objs.iter().enumerate() {
        assert!(o.make(|| Some([i; 64])));
    }
    // A panic in a thread would leave the others waiting for it, so what is wrong is counted.
    let (arrived, taken, wrong) = (AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0));
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                for (i, o) in objs.iter().enumerate() {
                    arrived.fetch_add(1, Ordering::AcqRel);
                    while arrived.load(Ordering::Acquire) < 4 * (i + 1) {
                        std::hint::spin_loop();
                    }
                    if let Some(v) = o.take() {
                        wrong.fetch_add(usize::from(v.iter().any(|&w| w != i)), Ordering::Relaxed);
                        taken.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        }
    });
    assert_eq!(taken.load(Ordering::Relaxed), OBJECTS);
    assert_eq!(wrong.load(Ordering::Relaxed), 0, "not the object that was made");
}

/// **Canary** `once-obj-refusal-final`: a refusal counts as made, and the object never comes.
#[test]
fn refused_object_is_asked_again() {
    let obj: OnceObj<u32> = OnceObj::new();
    assert!(!obj.make(|| None));
    assert!(!obj.is_made());
    assert_eq!(obj.take(), None);
    assert!(obj.make(|| Some(3)));
    assert_eq!(obj.take(), Some(3));
}

#[test]
fn taken_object_is_not_remade() {
    let obj: OnceObj<u32> = OnceObj::new();
    assert!(obj.make(|| Some(1)));
    assert_eq!(obj.take(), Some(1));
    assert!(obj.is_made());
    assert!(obj.make(|| panic!("made twice")));
    assert_eq!(obj.take(), None);
}

/// **Canary** `try-cell-kept`: the cell is not given back.
#[test]
fn held_cell_turns_away() {
    let cell = TryCell::new(1);
    let mut g = cell.try_lock().expect("free");
    assert!(cell.try_lock().is_none(), "two holders");
    *g = 2;
    drop(g);
    assert_eq!(cell.try_lock().map(|g| *g), Some(2));
}

/// **Canary** `try-cell-keep-gives-back`: a kept cell is lent again, so a buffer a device scans gets a second writer.
#[test]
fn kept_cell_is_never_lent_again() {
    static CELL: TryCell<[u8; 64]> = TryCell::new([0; 64]);
    let mut g = CELL.try_lock().expect("free");
    g[0] = 5;
    let at = g.as_ptr() as usize;
    let kept = g.keep();
    assert_eq!(kept.as_ptr() as usize, at, "the value moved");
    assert!(CELL.try_lock().is_none(), "a kept cell was lent again");
}

/// **Canary** `try-cell-two-holders`: taking the cell leaves it free for another thread.
#[test]
fn holders_lose_no_update() {
    const EACH: usize = 20_000;
    let until = Instant::now() + Duration::from_secs(20);
    let cell = TryCell::new(0usize);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                let mut left = EACH;
                while left > 0 {
                    if let Some(mut n) = cell.try_lock() {
                        *n += 1;
                        left -= 1;
                    } else {
                        assert!(Instant::now() < until, "nobody gives the cell back");
                    }
                }
            });
        }
    });
    assert_eq!(cell.try_lock().map(|n| *n), Some(4 * EACH));
}
