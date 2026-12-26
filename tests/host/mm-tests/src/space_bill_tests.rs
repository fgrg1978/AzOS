// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The bill of an address space (`space_bill.rs`).

use crate::space_bill::{Left, SpaceBill};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Barrier;

#[test]
fn bill_is_taken_once() {
    let b = SpaceBill::default();
    b.add(5);
    b.add_tables(8192);
    assert!(b.sub(2));
    assert_eq!(b.take(), Left { pages: 3, table_bytes: 8192 });
    assert_eq!(b.take(), Left::default(), "a second taker finds nothing");
    assert!(!b.sub(1), "who took it gives the page back");
    assert_eq!(b.sub_tables(4096), 0, "and the tables");
    assert_eq!(b.held(), Left { pages: 3, table_bytes: 8192 }, "what it held is still known");
    b.reset();
    b.add(1);
    assert!(b.sub(4), "at most what it holds");
    assert_eq!(b.take(), Left::default());
}

#[test]
fn unbilled_table_returns_nothing() {
    let b = SpaceBill::new();
    assert_eq!(b.sub_tables(4096), 0, "built before the space had a task");
    b.add_tables(4096);
    assert_eq!((b.sub_tables(4096), b.sub_tables(4096)), (4096, 0));
}

/// A storm stores pages of a space while its last thread exits: each page goes back to the Domain once.
#[test]
fn storm_races_exit_exactly() {
    for _ in 0..500 {
        let (b, used, start) = (SpaceBill::new(), AtomicU32::new(64), Barrier::new(2));
        b.add(64);
        std::thread::scope(|s| {
            s.spawn(|| {
                start.wait();
                for _ in 0..32 {
                    if b.sub(1) {
                        used.fetch_sub(1, Ordering::Relaxed);
                    }
                }
            });
            start.wait();
            used.fetch_sub(b.take().pages, Ordering::Relaxed);
        });
        assert_eq!(used.load(Ordering::Relaxed), 0);
    }
}
