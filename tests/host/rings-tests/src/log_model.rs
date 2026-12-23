// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`Log`](azos_rings::Log)'s `publish`, `latest` and `next`, the shipped source, in the explorer of
//! [`model`](crate::model): one writer and one reader. A reader stores nothing, so one is enough.

#[path = "../../../../crates/core/rings/src/log_slot.rs"]
mod log_slot;

use crate::model::{explore, Body, Steps};
use crate::word::Word;
use log_slot::{latest, next, publish, Next, Slots};

/// A log of `n` slots: the head, the stamps, then two payload words a slot. Item `s` has `s` in both.
struct Model<'a> {
    m: &'a Steps<'a>,
    n: u64,
}

impl Slots for Model<'_> {
    fn slots(&self) -> u64 {
        self.n
    }
    fn head_word(&self) -> impl Word<V = u64> {
        self.m.word::<u64>(0)
    }
    fn stamp_word(&self, slot: usize) -> impl Word<V = u64> {
        self.m.word::<u64>(1 + slot)
    }
    fn pause(&self) {
        self.m.again()
    }
}

impl Model<'_> {
    fn data(&self, slot: usize) -> [usize; 2] {
        let at = 1 + self.n as usize + 2 * slot;
        [at, at + 1]
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Saw {
    Item(u64, [u64; 2]),
    Empty,
    /// The first item lost, and the one the reader goes on with.
    Lost(u64, u64),
}

/// Every way `reader` sees `items` items published.
fn log(n: u64, items: u64, reader: &dyn Fn(&Model<'_>) -> Vec<Saw>) -> Vec<Vec<Saw>> {
    let writer = |m: &Steps<'_>| {
        let l = Model { m, n };
        for s in 1..=items {
            publish(&l, |slot| m.fill(l.data(slot), s));
        }
        Vec::new()
    };
    let reads = |m: &Steps<'_>| reader(&Model { m, n });
    let bodies: [Body<'_, Vec<Saw>>; 2] = [&writer, &reads];
    let ends = explore(&vec![0; 1 + 3 * n as usize], &bodies, &|_, done| {
        for saw in &done[1] {
            match saw {
                Saw::Item(s, got) => assert_eq!(*got, [*s; 2], "item {s} is another's or a mix, {done:?}"),
                Saw::Lost(from, to) => assert!(from < to && to + n <= items + 1, "an item still kept was counted lost, {done:?}"),
                Saw::Empty => {}
            }
        }
    });
    ends.into_iter().map(|mut e| e.pop().unwrap()).collect()
}

/// `next` three times from item 1. **Canaries** `canary-no-fence` and `canary-no-recheck`, and the
/// mutants `log-*` of `tools/test/mutants.tsv` (one ordering, fence or bound each).
#[test]
fn log_holds_under_every_order() {
    for (n, items) in [(1, 3), (2, 4)] {
        let ends = log(n, items, &|l| {
            let mut cursor = 1;
            (0..3)
                .map(|_| {
                    let c = cursor;
                    match next(l, &mut cursor, |slot| l.m.copy(l.data(slot))) {
                        Next::Item(got) => Saw::Item(c, got),
                        Next::Empty => Saw::Empty,
                        Next::Overrun(lost) => {
                            assert_eq!(cursor, c + lost);
                            Saw::Lost(c, cursor)
                        }
                    }
                })
                .collect()
        });
        assert!(ends.iter().any(|e| matches!(e[..], [Saw::Item(1, _), Saw::Item(2, _), Saw::Item(3, _)])));
        assert!(ends.iter().any(|e| e[0] == Saw::Lost(1, 2) && matches!(e[1], Saw::Item(2, _))));
        assert!(ends.iter().any(|e| e[0] == Saw::Empty));
    }
}

/// `latest` twice: a whole item each time, and never an older one the second time.
#[test]
fn latest_holds_under_every_order() {
    for (n, items) in [(1, 3), (2, 4)] {
        let ends = log(n, items, &|l| {
            let one = || {
                l.m.turn();
                let (s, got) = latest(l, |slot| l.m.copy(l.data(slot)));
                Saw::Item(s, got)
            };
            vec![one(), one()]
        });
        for e in &ends {
            let [Saw::Item(a, _), Saw::Item(b, _)] = e[..] else { panic!("latest hands on items only, {e:?}") };
            assert!(a <= b, "the latest went backwards, {e:?}");
        }
        assert!(ends.iter().any(|e| matches!(e[..], [Saw::Item(0, _), Saw::Item(s, _)] if s == items)));
    }
}
