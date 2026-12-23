// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The record rings, the shipped source, in the explorer of [`model`](crate::model): the slot functions
//! with producers of one slot, `publish` and `read` of a whole ring, and the merge of two.

#[path = "../../../../crates/core/rings/src/region/slot.rs"]
mod slot;
#[path = "../../../../crates/core/rings/src/region/merge.rs"]
mod merge;

use crate::model::{explore, Body, Steps};
use crate::word::Word;
use merge::Sources;
use slot::{claim, dropped, finish, look, publish, unchanged, whole, Got, Look};
use std::collections::HashSet;

const STAMP: usize = 0;
/// Two payload words, to see a mix of two records.
const DATA: [usize; 2] = [1, 2];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum End {
    /// Whether the record became whole.
    Stored(bool),
    /// What was handed on as the record.
    Read(Option<[u64; 2]>),
}

/// What `Writer::store` does with one slot. Record `s` has `s + 1` in every word.
fn produce(m: &Steps<'_>, s: u64) -> End {
    let stamp = m.word::<u64>(STAMP);
    if !claim(&stamp, s) {
        return End::Stored(false);
    }
    m.fill_own(DATA, s + 1);
    End::Stored(finish(&stamp, s))
}

/// What `Ring::read` does with one slot.
fn read(m: &Steps<'_>, c: u64) -> End {
    let stamp = m.word::<u64>(STAMP);
    if look(&stamp, c) != Look::Whole {
        return End::Read(None);
    }
    let got = m.copy(DATA);
    End::Read(unchanged(&stamp, c).then_some(got))
}

/// Producers of records 0.., then a reader of each of `read_at`.
fn slot(producers: u64, read_at: &[u64]) -> HashSet<Vec<End>> {
    let mut threads: Vec<Box<dyn Fn(&Steps<'_>) -> End>> = Vec::new();
    for s in 0..producers {
        threads.push(Box::new(move |m: &Steps<'_>| produce(m, s)));
    }
    for &c in read_at {
        threads.push(Box::new(move |m: &Steps<'_>| read(m, c)));
    }
    let bodies: Vec<Body<'_, End>> = threads.iter().map(|b| &**b).collect();
    let newest = producers - 1;
    explore(&[0; 3], &bodies, &|last, done| {
        let kept = done[newest as usize] == End::Stored(true);
        let want = if kept { whole(newest) } else { dropped(newest) };
        assert_eq!(last[STAMP], want, "the slot ends free and names its newest index, {done:?}");
        for (c, end) in read_at.iter().zip(&done[producers as usize..]) {
            if let End::Read(Some(got)) = end {
                assert_eq!(*got, [c + 1; 2], "record {c} is another's or a mix, {done:?}");
            }
        }
    })
}

/// Three producers of one slot and a reader of each record in turn. **Canaries**
/// `canary-record-steal`, `canary-record-void-unmarked`, `canary-no-fence` and `canary-no-recheck`,
/// and the mutants `record-*` of `tools/test/mutants.tsv` (one ordering or fence each).
#[test]
fn slot_holds_under_every_order() {
    for c in 0..3 {
        let ends = slot(3, &[c]);
        assert!(ends.iter().any(|e| e[3] == End::Read(Some([c + 1; 2]))), "record {c} can be read");
        for kept in [true, false] {
            assert!(ends.iter().any(|e| e[2] == End::Stored(kept)), "the newest record kept: {kept}");
        }
    }
}

/// Two readers of the two records of a slot, so one's copy meets the other's lap.
#[test]
fn two_readers_never_mix() {
    let ends = slot(2, &[0, 1]);
    assert!(ends.iter().any(|e| e[2] == End::Read(Some([1; 2])) && e[3] == End::Read(Some([2; 2]))), "both can be read");
}

const LAPPED: usize = 2;

/// A ring of `n` slots whose words start at `at`: head, base, lapped, the stamps, then two payload
/// words a slot.
struct Model<'a> {
    m: &'a Steps<'a>,
    at: usize,
    n: u64,
}

const fn words(n: u64) -> usize {
    3 + 3 * n as usize
}

impl slot::Ring for Model<'_> {
    fn entries(&self) -> u64 {
        self.n
    }
    fn head(&self) -> impl Word<V = u64> {
        self.m.word::<u64>(self.at)
    }
    fn base(&self) -> impl Word<V = u64> {
        self.m.word::<u64>(self.at + 1)
    }
    fn lapped(&self) -> impl Word<V = u64> {
        self.m.word::<u64>(self.at + LAPPED)
    }
    fn stamp(&self, i: u64) -> impl Word<V = u64> {
        self.m.word::<u64>(self.at + 3 + (i % self.n) as usize)
    }
}

impl Model<'_> {
    fn data(&self, i: u64) -> [usize; 2] {
        let at = self.at + 3 + self.n as usize + 2 * (i % self.n) as usize;
        [at, at + 1]
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Did {
    /// Each index a producer took, and whether its record became whole.
    Put(Vec<(u64, bool)>),
    Saw(Vec<Saw>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Saw {
    Record(u64, [u64; 2]),
    Empty,
    Pending,
    /// The first index lost, and the one the reader goes on with.
    Lost(u64, u64),
}

/// Every way a reader sees, in `reads` tries, `producers` that publish `each` records. Record `s`
/// has `s + 1` in both words.
fn ring(n: u64, producers: usize, each: usize, reads: usize) -> HashSet<Vec<Did>> {
    let producer = |m: &Steps<'_>| {
        let r = Model { m, at: 0, n };
        let one = |_| match publish(&r, |s| m.fill_own(r.data(s), s + 1)) {
            Ok(s) => (s, true),
            Err(s) => (s, false),
        };
        Did::Put((0..each).map(one).collect())
    };
    let reader = |m: &Steps<'_>| {
        let (r, mut cursor) = (Model { m, at: 0, n }, 0);
        let one = |_| {
            let c = cursor;
            match slot::read(&r, &mut cursor, |s| m.copy(r.data(s))) {
                Got::Record(got) => Saw::Record(c, got),
                Got::Empty => Saw::Empty,
                Got::Pending => Saw::Pending,
                Got::Lost(lost) => {
                    assert_eq!(cursor, c + lost);
                    Saw::Lost(c, cursor)
                }
            }
        };
        Did::Saw((0..reads).map(one).collect())
    };
    let mut bodies: Vec<Body<'_, Did>> = vec![&producer; producers];
    bodies.push(&reader);
    explore(&vec![0; words(n)], &bodies, &|last, done| {
        let mut kept = vec![None; producers * each];
        for did in done {
            if let Did::Put(put) = did {
                put.iter().for_each(|&(s, k)| assert!(kept[s as usize].replace(k).is_none(), "index {s} taken twice"));
            }
        }
        let kept: Vec<bool> = kept.into_iter().map(|k| k.expect("every index taken")).collect();
        assert_eq!(last[LAPPED], kept.iter().filter(|&&k| !k).count() as u64, "each dropped record counted, {done:?}");
        let Some(Did::Saw(saws)) = done.last() else { panic!("the reader is last") };
        for saw in saws {
            match *saw {
                Saw::Record(s, got) => assert!(kept[s as usize] && got == [s + 1; 2], "record {s} is another's or a mix, {done:?}"),
                Saw::Lost(from, to) => {
                    assert!(from < to && to <= kept.len() as u64, "{done:?}");
                    let gone = |s: u64| s + n < kept.len() as u64 || !kept[s as usize];
                    assert!((from..to).all(gone), "a record still there was counted lost, {done:?}");
                }
                Saw::Empty | Saw::Pending => {}
            }
        }
    })
}

/// `publish` and `read`: two producers, and one that laps the reader, in rings of one and two slots.
#[test]
fn ring_holds_under_every_order() {
    for (n, producers, each, reads) in [(1, 2, 1, 2), (2, 2, 1, 3), (1, 1, 3, 3), (2, 1, 3, 3)] {
        let ends = ring(n, producers, each, reads);
        let any = |f: &dyn Fn(&Saw) -> bool| ends.iter().any(|e| matches!(e.last(), Some(Did::Saw(s)) if s.iter().any(f)));
        assert!(any(&|s| matches!(s, Saw::Record(1, _))) && any(&|s| *s == Saw::Pending) && any(&|s| *s == Saw::Empty));
        assert_eq!(any(&|s| matches!(s, Saw::Lost(..))), producers * each > n as usize, "{n} slots");
    }
}

/// Two rings of one slot, and the record of each that waits to go out.
struct Two<'a> {
    rings: [Model<'a>; 2],
    cursor: [u64; 2],
    here: [Option<[u64; 2]>; 2],
}

impl Sources for Two<'_> {
    type Stop = ();
    fn rings(&self) -> usize {
        2
    }
    fn has(&self, ring: usize) -> bool {
        self.here[ring].is_some()
    }
    fn ts(&self, ring: usize) -> u64 {
        self.here[ring].map_or(0, |r| r[0])
    }
    fn load(&mut self, ring: usize) -> Result<bool, ()> {
        let r = &self.rings[ring];
        match slot::read(r, &mut self.cursor[ring], |s| r.m.copy(r.data(s))) {
            Got::Record(got) => {
                self.here[ring] = Some(got);
                Ok(true)
            }
            Got::Empty => Ok(false),
            Got::Pending | Got::Lost(_) => Err(()),
        }
    }
}

fn two<'a>(m: &'a Steps<'a>) -> [Model<'a>; 2] {
    [Model { m, at: 0, n: 1 }, Model { m, at: words(1), n: 1 }]
}

/// One producer publishes times 1, 2, .. on the rings of `order`. The merge never hands on one
/// before an older one, whatever ring it reads first.
#[test]
fn merge_keeps_the_order_published() {
    for order in [&[0, 1][..], &[1, 0], &[0, 1, 0]] {
        let producer = |m: &Steps<'_>| {
            let rings = two(m);
            for (ts, &ring) in (1..).zip(order) {
                let r = &rings[ring];
                let _ = publish(r, |s| m.fill_own(r.data(s), ts));
            }
            Vec::new()
        };
        let reader = |m: &Steps<'_>| {
            let mut t = Two { rings: two(m), cursor: [0; 2], here: [None; 2] };
            let mut out = Vec::new();
            for _ in 0..3 {
                if let Ok(Some(ring)) = merge::oldest(&mut t) {
                    out.extend(t.here[ring].take());
                }
            }
            out
        };
        let bodies: [Body<'_, Vec<[u64; 2]>>; 2] = [&producer, &reader];
        let ends = explore(&vec![0; 2 * words(1)], &bodies, &|_, done| {
            assert!(done[1].iter().all(|r| r[0] == r[1]) && done[1].is_sorted(), "out of order, {:?}", done[1]);
        });
        assert!(ends.iter().any(|e| e[1].len() == order.len().min(3)), "every record can come out");
    }
}
