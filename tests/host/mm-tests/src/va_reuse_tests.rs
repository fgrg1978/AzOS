// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The addresses a space gave back (`va_reuse.rs`): what waits, what comes out, and that no page is handed out twice.
// Mutants in tools/test/mutants.tsv (`va-*`).

use super::va_reuse::Returned;
use azos_arch::mmu::PAGE_SIZE as P;

const TOP: usize = 1 << 20;

fn at(page: usize) -> usize {
    page * P
}

/// `n` pages from page `p` given back with a quarantine of `limit` pages, as `handlers::mmap_unmapped` does it.
fn give<const W: usize, const R: usize>(r: &mut Returned<W, R>, p: usize, n: usize, limit: usize) {
    let mut va = at(p);
    while va < at(p + n) {
        va = r.give_back(va, at(p + n), at(limit));
        while r.trim(at(limit)) {}
    }
}

fn release_all<const W: usize, const R: usize>(r: &mut Returned<W, R>) {
    while r.release_one() {}
}

fn pick<const W: usize, const R: usize>(r: &Returned<W, R>, n: usize) -> Option<usize> {
    r.pick(at(n), 0, at(TOP)).map(|va| va / P)
}

#[test]
fn oldest_range_leaves_first() {
    let mut r = Returned::<8, 8>::new();
    give(&mut r, 100, 4, 10);
    give(&mut r, 200, 4, 10);
    assert_eq!(pick(&r, 1), None, "8 of 10 pages wait");
    give(&mut r, 300, 4, 10);
    assert_eq!(pick(&r, 4), Some(100));
    r.take(at(100), at(104));
    assert_eq!(pick(&r, 1), None, "the other two still wait");
}

#[test]
fn no_quarantine_hands_out_now() {
    let mut r = Returned::<8, 8>::new();
    give(&mut r, 100, 4, 0);
    assert_eq!(pick(&r, 4), Some(100));
}

#[test]
fn long_range_waits_for_next() {
    let mut r = Returned::<8, 8>::new();
    give(&mut r, 100, 50, 10);
    assert_eq!(pick(&r, 1), None, "longer than the quarantine, and the last given back");
    give(&mut r, 300, 1, 10);
    assert_eq!(pick(&r, 50), Some(100));
}

/// A range given back again, or over a part of one that waits or is ready, adds only what is new: no page is in two ranges.
#[test]
fn page_given_twice_comes_once() {
    let mut r = Returned::<8, 8>::new();
    give(&mut r, 100, 4, 100);
    give(&mut r, 98, 8, 100);
    give(&mut r, 98, 8, 100);
    release_all(&mut r);
    assert_eq!(pick(&r, 8), Some(98));
    r.take(at(98), at(106));
    assert_eq!(pick(&r, 1), None, "a page came out twice");
    give(&mut r, 98, 2, 0);
    give(&mut r, 96, 6, 0);
    assert_eq!(r.join_below(at(102)), Some(at(96)));
    assert_eq!(pick(&r, 1), None, "the break came down over a page that is still in a range");
}

/// Pages freed one by one next to each other share slots, but none longer than an eighth of the quarantine: what was freed first
/// does not wait for the last of the run.
#[test]
fn neighbours_share_a_slot() {
    let mut r = Returned::<16, 8>::new();
    for p in 0..64 {
        give(&mut r, 1000 + p, 1, 64);
    }
    assert_eq!(pick(&r, 1), None, "64 ranges in 16 slots, none out early");
    give(&mut r, 1064, 1, 64);
    assert_eq!(pick(&r, 8), Some(1000), "the first eighth");
    assert_eq!(pick(&r, 9), None, "and no more");
}

#[test]
fn full_table_releases_oldest() {
    let mut r = Returned::<4, 8>::new();
    for p in 0..5 {
        give(&mut r, 100 * (p + 1), 1, 1000);
    }
    assert_eq!(pick(&r, 1), Some(100));
    r.take(at(100), at(101));
    assert_eq!(pick(&r, 1), None);
}

#[test]
fn ready_neighbours_join() {
    let mut r = Returned::<4, 8>::new();
    for p in [100, 108, 104] {
        give(&mut r, p, 4, 0);
    }
    assert_eq!(pick(&r, 12), Some(100));
    assert_eq!(r.join_below(at(113)), None, "the range ends a page below");
    assert_eq!(r.join_below(at(111)), Some(at(100)));
    assert_eq!((pick(&r, 1), pick(&r, 2)), (Some(111), None), "only what lies above the break stays");
    give(&mut r, 100, 11, 0);
    assert_eq!(r.join_below(at(112)), Some(at(100)));
    assert_eq!(pick(&r, 1), None, "the whole range came back");
    give(&mut r, 50, 2, 0);
    assert_eq!(r.join_above(at(50)), Some(at(52)));
}

#[test]
fn shortest_fit_inside_bounds() {
    let mut r = Returned::<4, 8>::new();
    for (p, n) in [(100, 9), (200, 5), (300, 5), (400, 3)] {
        give(&mut r, p, n, 0);
    }
    assert_eq!(pick(&r, 4), Some(200));
    assert_eq!(r.pick(at(4), at(201), at(TOP)), Some(at(300)), "whole ranges inside the bounds only");
    assert_eq!(r.pick(at(4), 0, at(204)), Some(at(100)));
    assert_eq!(pick(&r, 10), None);
}

/// With every ready slot taken the shortest range is the one lost: a program with many holes keeps the ones that serve most.
#[test]
fn shortest_range_is_lost() {
    let mut r = Returned::<4, 2>::new();
    for (p, n) in [(100, 3), (200, 5), (300, 4), (400, 1)] {
        give(&mut r, p, n, 0);
    }
    assert!(r.holds(at(200), at(205)) && r.holds(at(300), at(304)));
    assert!(!r.holds(at(100), at(101)) && !r.holds(at(400), at(401)));
}

/// A program takes part of a range by name, from one that waits and one that is ready.
#[test]
fn named_part_leaves_the_rest() {
    let mut r = Returned::<4, 4>::new();
    give(&mut r, 100, 10, 0);
    give(&mut r, 110, 10, 100);
    assert!(r.holds(at(104), at(116)));
    assert!(!r.holds(at(104), at(121)) && !r.holds(at(99), at(101)));
    r.take(at(104), at(116));
    assert!(r.holds(at(100), at(104)) && r.holds(at(116), at(120)));
    assert!(!r.holds(at(104), at(105)) && !r.holds(at(115), at(116)));
    r.take(at(101), at(102));
    assert!(r.holds(at(100), at(101)) && r.holds(at(102), at(104)), "cut in two");
}

/// The break has met the cursor of the mmap area at page 100 and a map was given back on each side: one range, of which each join takes
/// its side and leaves the other's.
#[test]
fn joins_split_range_at_boundary() {
    for below_first in [true, false] {
        let mut r = Returned::<8, 8>::new();
        give(&mut r, 90, 20, 0);
        if below_first {
            assert_eq!(r.join_below(at(100)), Some(at(90)));
            assert!(r.holds(at(100), at(110)) && !r.holds(at(99), at(100)));
            assert_eq!(r.join_above(at(100)), Some(at(110)));
        } else {
            assert_eq!(r.join_above(at(100)), Some(at(110)));
            assert!(r.holds(at(90), at(100)) && !r.holds(at(100), at(101)));
            assert_eq!(r.join_below(at(100)), Some(at(90)));
        }
        assert_eq!(pick(&r, 1), None, "both sides went back");
        assert_eq!((r.join_below(at(100)), r.join_above(at(100))), (None, None));
    }
}

/// One call moves one range, however many the unmap covers: the caller lets go of the space's lock between two.
#[test]
fn one_call_moves_one_range() {
    let mut r = Returned::<4, 8>::new();
    for p in [100, 102, 104] {
        give(&mut r, p, 1, 100);
    }
    let mut va = at(99);
    for next in [100, 101, 102, 103, 104, 105, 107] {
        va = r.give_back(va, at(107), at(100));
        assert_eq!(va, at(next));
    }
    let mut r = Returned::<8, 8>::new();
    for p in [100, 200, 300] {
        assert_eq!(r.give_back(at(p), at(p + 4), at(4)), at(p + 4));
    }
    assert!(r.trim(at(4)));
    assert_eq!((pick(&r, 1), r.holds(at(200), at(204))), (Some(100), true));
    r.take(at(100), at(104));
    assert_eq!(pick(&r, 1), None, "the second waits for a call of its own");
    assert!(r.trim(at(4)) && !r.trim(at(4)));
}

/// Maps and unmaps of random length over an area of 4096 pages with at most 512 mapped, far past the area's size: always placed, never
/// over a live map, and never short of the quarantine.
#[test]
fn random_loop_never_overlaps() {
    const AREA: usize = 4096;
    let mut r = Returned::<16, 64>::new();
    let (mut fresh, mut live, mut held, mut freed, mut word) = (0usize, Vec::<(usize, usize)>::new(), 0usize, 0usize, 1u64);
    for step in 0..60_000 {
        word = word.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let draw = (word >> 33) as usize;
        let n = 1 + draw % 32;
        if held + n <= 512 {
            let p = pick(&r, n).or((fresh + n <= AREA).then_some(fresh));
            let p = p.unwrap_or_else(|| panic!("step {step}: no room for {n} pages with {held} mapped"));
            assert!(live.iter().all(|&(q, m)| p + n <= q || q + m <= p), "step {step}: over a live map");
            fresh = fresh.max(p + n);
            r.take(at(p), at(p + n));
            live.push((p, n));
            held += n;
        } else {
            let (p, n) = live.swap_remove((draw >> 8) % live.len());
            give(&mut r, p, n, 256);
            freed += n;
            held -= n;
        }
    }
    assert!(freed > 20 * AREA, "the loop passed the area many times: {freed}");
}

/// What a fork's child gets is what its parent has, in the same order.
#[test]
fn copied_entries_keep_order() {
    let mut a = Returned::<8, 8>::new();
    for p in [100, 200, 300, 400] {
        give(&mut a, p, 4, 10);
    }
    let mut b = Returned::<8, 8>::new();
    for i in 0.. {
        let Some(e) = a.entry(i) else { break };
        b.copy_entry(e);
    }
    for r in [&mut a, &mut b] {
        assert_eq!(pick(r, 4), Some(100));
        r.take(at(100), at(208));
        assert_eq!(pick(r, 1), None, "300 and 400 wait");
        give(r, 500, 4, 10);
        assert_eq!(pick(r, 4), Some(300));
    }
}
