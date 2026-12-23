// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The trace ring's `push`, `pop` and `release`, the shipped source, in the explorer of
//! [`model`](crate::model): one producer and one reader, under both policies.

#[path = "../../../../crates/core/rings/src/region/trace_slot.rs"]
mod trace_slot;

use crate::model::{explore, Body, Steps};
use crate::word::Word;
use std::collections::HashSet;
use trace_slot::{pop, push, release, Put, Ring, Take};

const TAIL: usize = 0;
const DROPS: usize = 1;
const SEQS: usize = 2;

/// A ring of `n` entries: the tail, the drops, each `seq`, then two payload words an entry. The first
/// record has index `first`.
struct Model<'a> {
    m: &'a Steps<'a>,
    n: u32,
    first: u32,
}

impl Ring for Model<'_> {
    fn mask(&self) -> u32 {
        self.n - 1
    }
    fn seq(&self, i: u32) -> impl Word<V = u32> {
        self.m.word::<u32>(SEQS + (i & self.mask()) as usize)
    }
    fn tail(&self) -> impl Word<V = u32> {
        self.m.word::<u32>(TAIL)
    }
    fn drops(&self) -> impl Word<V = u32> {
        self.m.word::<u32>(DROPS)
    }
}

impl Model<'_> {
    fn data(&self, i: u32) -> [usize; 2] {
        let at = SEQS + self.n as usize + 2 * (i & self.mask()) as usize;
        [at, at + 1]
    }
    /// How many records were stored before `i`.
    fn nth(&self, i: u32) -> u32 {
        i.wrapping_sub(self.first)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Saw {
    /// The `n`-th record stored, and its words: `n + 1` in both.
    Rec(u32, [u64; 2]),
    Empty,
    /// The first record lost, and how many.
    Lost(u32, u32),
    /// The producer's end: records stored, and its count of drops.
    Put(u32, u32),
}

/// Every way a reader sees `pushes` records in `pops` tries, each followed by a release.
fn ring<const OVERWRITE: bool>(n: u32, first: u32, pushes: u32, pops: usize) -> HashSet<Vec<Vec<Saw>>> {
    let producer = |m: &Steps<'_>| {
        let (r, mut p) = (Model { m, n, first }, Put::new(first));
        for _ in 0..pushes {
            push::<OVERWRITE>(&r, &mut p, |h| {
                let val = u64::from(r.nth(h)) + 1;
                if OVERWRITE { m.fill(r.data(h), val) } else { m.fill_own(r.data(h), val) }
            });
        }
        vec![Saw::Put(r.nth(p.head), p.drops)]
    };
    let reader = |m: &Steps<'_>| {
        let (r, mut tail) = (Model { m, n, first }, first);
        (0..pops)
            .map(|_| {
                let k = r.nth(tail);
                let saw = match pop(&r, &mut tail, OVERWRITE, |t| if OVERWRITE { m.copy(r.data(t)) } else { m.copy_own(r.data(t)) }) {
                    Take::Rec(got) => Saw::Rec(k, got),
                    Take::Empty => Saw::Empty,
                    Take::Lost(lost) => Saw::Lost(k, lost),
                };
                release(&r, tail);
                saw
            })
            .collect()
    };
    let bodies: [Body<'_, Vec<Saw>>; 2] = [&producer, &reader];
    // Every slot one lap behind, as `region_init` leaves it.
    let mut words = vec![0; SEQS + 3 * n as usize];
    words[TAIL] = u64::from(first);
    for back in 1..=n {
        let i = first.wrapping_sub(back);
        words[SEQS + (i & (n - 1)) as usize] = u64::from(i);
    }
    explore(&words, &bodies, &|last, done| {
        let Saw::Put(stored, drops) = done[0][0] else { panic!("the producer ends with its counts") };
        assert_eq!(last[DROPS], u64::from(drops));
        assert!(stored + if OVERWRITE { 0 } else { drops } == pushes, "a record is stored or counted, {done:?}");
        for saw in &done[1] {
            match *saw {
                Saw::Rec(k, got) => assert!(k < stored && got == [u64::from(k) + 1; 2], "record {k} is another's or a mix, {done:?}"),
                Saw::Lost(k, lost) => {
                    let end = u64::from(k) + u64::from(lost) + u64::from(n);
                    assert!(OVERWRITE && lost > 0 && end <= u64::from(pushes), "a record still kept was counted lost, {done:?}");
                }
                Saw::Empty | Saw::Put(..) => {}
            }
        }
    })
}

fn any(ends: &HashSet<Vec<Vec<Saw>>>, f: impl Fn(&Saw) -> bool) -> bool {
    ends.iter().flatten().flatten().any(f)
}

/// The overwrite policy, also with the index wrapping during the run. **Mutants** `trace-*` of
/// `tools/test/mutants.tsv` (one ordering, fence or step of the index arithmetic each).
#[test]
fn trace_holds_under_every_order() {
    for first in [0, u32::MAX - 1] {
        let ends = ring::<true>(2, first, 4, 3);
        assert!(any(&ends, |s| matches!(s, Saw::Rec(..))) && any(&ends, |s| matches!(s, Saw::Lost(..))) && any(&ends, |s| *s == Saw::Empty));
    }
}

/// The drop policy: a slot has one owner at a time, handed over by `seq` and by the tail.
#[test]
fn trace_drop_hands_slots_over() {
    for (n, first, pushes) in [(2, 0, 4), (2, u32::MAX - 1, 4), (4, u32::MAX - 1, 6)] {
        let ends = ring::<false>(n, first, pushes, 3);
        assert!(any(&ends, |s| *s == Saw::Put(pushes, 0)) && any(&ends, |s| matches!(s, Saw::Put(_, 1..))));
        assert!(any(&ends, |s| matches!(s, Saw::Rec(2, _))) && any(&ends, |s| *s == Saw::Empty));
    }
}
