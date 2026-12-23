// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's thread-group table with a small entry: which entry a task slot finds, and when it finds none.

use crate::group_table::{Entry, GroupTable};
use std::sync::atomic::{AtomicU32, Ordering};

struct Group {
    leader: u32,
    live: u32,
}

impl Entry for Group {
    const FREE: Group = Group { leader: 0, live: 0 };
    fn leader(&self) -> u32 {
        self.leader
    }
}

/// 70 entries: the last word of the map is not full.
type Table = GroupTable<Group, 160, 70, 2>;

fn form(t: &Table, slot: usize, leader: u32) -> Option<usize> {
    let mut at = None;
    t.form(slot, Group { leader, live: 2 }, |i| at = Some(i)).then(|| at.expect("the entry's index"))
}

fn live(t: &Table, slot: usize, leader: u32) -> Option<u32> {
    t.with(slot, leader, |_, e| e.live)
}

fn end(t: &Table, slot: usize, leader: u32) {
    t.with(slot, leader, |i, e| t.free(i, e)).expect("the group");
}

#[test]
fn members_find_one_entry() {
    let t = Table::new();
    let (a, b) = (form(&t, 3, 10).unwrap(), form(&t, 4, 20).unwrap());
    assert_ne!(a, b);
    t.with(3, 10, |i, e| {
        t.enter(7, i);
        e.live += 1;
    });
    // An exec moves TID 10 from slot 3 to slot 7: the same entry through either.
    assert_eq!((live(&t, 3, 10), live(&t, 7, 10), live(&t, 4, 20)), (Some(3), Some(3), Some(2)));
    assert_eq!(live(&t, 7, 20), None, "a slot of one group found another's");
    assert_eq!((live(&t, 5, 10), live(&t, 5, 0), live(&t, 999, 10)), (None, None, None));
}

/// Canary `group-entry-unchecked-canary`.
#[test]
fn stale_slot_finds_no_group() {
    let t = Table::new();
    let i = form(&t, 3, 10).unwrap();
    end(&t, 3, 10);
    assert_eq!(live(&t, 3, 10), None, "an ended group");
    assert_eq!(live(&t, 3, 0), None, "a free entry's leader names no group");
    assert_eq!(form(&t, 4, 20), Some(i), "the entry is another process's now");
    assert_eq!(live(&t, 3, 10), None, "a slot's old index reached another process's group");
    t.reset(4);
    assert_eq!(live(&t, 4, 20), None, "the slot's next task is in no group");
}

#[test]
fn full_table_refuses_then_reuses() {
    let t = Table::new();
    let mut all: Vec<_> = (0..70).map(|s| form(&t, s, 100 + s as u32).expect("a free entry")).collect();
    all.sort();
    assert!(all.iter().copied().eq(0..70), "an entry was given twice");
    assert_eq!(form(&t, 70, 500), None);
    assert_eq!(live(&t, 70, 500), None, "a refused group left an index");
    end(&t, 41, 141);
    assert_eq!(form(&t, 70, 500), Some(41), "the freed entry, wherever it is");
}

#[test]
fn racing_groups_never_share() {
    let (t, lost) = (&Table::new(), &AtomicU32::new(0));
    std::thread::scope(|s| {
        for w in 0..4u32 {
            s.spawn(move || {
                for round in 0..5_000u32 {
                    let (slot, leader) = (w as usize, 1 + w + round * 4);
                    form(t, slot, leader).expect("four groups fit");
                    let mine = t.with(slot, leader, |_, e| {
                        e.live += 1;
                        e.live
                    });
                    lost.fetch_add((mine != Some(3)) as u32, Ordering::Relaxed);
                    end(t, slot, leader);
                }
            });
        }
    });
    assert_eq!(lost.load(Ordering::Relaxed), 0, "two groups took one entry");
}
