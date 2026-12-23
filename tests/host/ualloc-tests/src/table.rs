// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::{fill, is, LARGE_SIZE};
use crate::model::*;
use azos_ualloc::engine::{Fault, Heap, HDR, MAX_SMALL, NCLASS, SLOT};

type Small = Heap<Model, 16, 16>;

fn small(release: bool) -> Small {
    let mut model = Model::new(Some(1));
    model.release = release;
    Heap::new(model, plain())
}

#[test]
fn classes_to_32k_are_slots() {
    assert_eq!((MAX_SMALL, SLOT[NCLASS - 1]), (32 * 1024, 32 * 1024));
    for c in 0..NCLASS {
        let mut h = heap(plain(), Some(1));
        let (a, b) = (h.alloc(SLOT[c] - HDR, 8) as usize, h.alloc(SLOT[c] - HDR, 8) as usize);
        assert_eq!(b - a, SLOT[c], "class {c}: consecutive fresh slots");
        assert_eq!(h.stats().large_maps, 0, "class {c} is a slot, not a mapping");
    }
    let mut h = heap(plain(), Some(1));
    h.alloc(MAX_SMALL - HDR + 1, 8);
    assert_eq!(h.stats().large_maps, 1, "one byte past the last slot is a mapping");
}

#[test]
fn big_classes_get_whole_blocks() {
    let mut h = heap(plain(), Some(1));
    let p = h.alloc(MAX_SMALL - HDR, 8) as usize;
    let &(base, len) = h.sys().mapped.last().unwrap();
    assert!(p >= base && p < base + len);
    assert_eq!(len, 2 * MAX_SMALL, "a block holds at least two slots");
}

#[test]
fn maps_past_initial_tracked() {
    let mut h = small(true);
    let mut live = vec![];
    for i in 0..600usize {
        let p = h.alloc(LARGE_SIZE, 8);
        assert!(!p.is_null(), "mapping {i} of a 16-entry table");
        fill(p, 1, i as u8);
        live.push(p);
    }
    let s = h.stats();
    assert_eq!(s.large_maps, 600);
    assert!(s.table_maps >= 1, "the table moved to mappings of its own");
    for k in 0..600usize {
        let p = live[k * 7 % 600];
        assert!(fault_of(|| h.free(p, Some(LARGE_SIZE))).is_none(), "free {k}");
    }
    assert_eq!(h.stats().large_unmaps, 600);
}

#[test]
fn table_shrinks_back() {
    let mut h = small(true);
    for round in 0..2 {
        let live: Vec<_> = (0..400).map(|_| h.alloc(LARGE_SIZE, 8)).collect();
        assert!(live.iter().all(|p| !p.is_null()), "round {round}");
        for p in live {
            h.free(p, None);
        }
        let sys = h.sys();
        assert_eq!(sys.mapped.len(), sys.unmapped.len(), "round {round}: every table mapping was given back");
    }
}

#[test]
fn untracked_free_faults() {
    let mut h = small(false);
    let live: Vec<_> = (0..17).map(|_| h.alloc(LARGE_SIZE, 8)).collect();
    // The 17th mapping outgrew the 16 inline entries: the table's own mapping came just before it.
    let (table, table_len) = h.sys().mapped[16];
    for (at, what) in [(table + 64, "inside the table"), (table, "table start"), (table + table_len, "table guard")] {
        assert!(is(fault_of(|| h.free(at as *mut u8, None)), Fault::InvalidFree), "{what}");
    }
    for &p in &live {
        assert!(fault_of(|| h.free(p, Some(LARGE_SIZE))).is_none());
    }
    assert!(is(fault_of(|| h.free(live[3], None)), Fault::InvalidFree), "a freed mapping is untracked");
}

#[test]
fn growth_refused_fails_alloc() {
    let mut h: Heap<Model, 2, 4> = Heap::new(Model::new(Some(1)), plain());
    let (a, b) = (h.alloc(8, 8), h.alloc(100, 8));
    assert!(!a.is_null() && !b.is_null());
    h.sys().map_budget = 0;
    assert!(h.alloc(500, 8).is_null(), "no room in the table and no way to grow it");
    assert_eq!(h.sys().mapped.len(), 2);
    h.sys().map_budget = 1;
    assert!(h.alloc(500, 8).is_null(), "the table grew, the block could not be mapped");
    assert_eq!(h.sys().mapped.len(), 3);
    h.sys().map_budget = usize::MAX;
    assert!(!h.alloc(500, 8).is_null());
    h.free(a, None);
    h.free(b, None);
}
