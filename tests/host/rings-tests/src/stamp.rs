// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's stamp on a published sample: `StampBook`, `GenCounter` and
//! `BytesProducer::push_stamped` (Kconfig `EFFECT_FRESHNESS`).
//!
//! **Canaries.** `canary-stamp-no-seq-check`: the book hands back the entry of
//! whichever sample shares the slot (`a_lapped_sample_has_no_stamp` goes red).
//! `canary-stamp-dropped`: the producer stamps what it dropped
//! (`a_dropped_sample_has_no_stamp` goes red).

use azos_rings::region::{BytesProducer, Publish, RingStep, SpscBytes};
use azos_rings::{GenCounter, Stamp, StampBook};

const CAP: u32 = 4;
const SLOT: u32 = 64;

#[repr(C, align(64))]
struct Buf([u8; 4096]);

fn producer(b: &mut Buf) -> BytesProducer {
    BytesProducer::new(SpscBytes { base: b.0.as_mut_ptr() as usize, cap: CAP, slot_bytes: SLOT })
}

#[test]
fn a_published_sample_carries_the_kernels_generation_sequence_and_time() {
    let mut b = Buf([0; 4096]);
    let mut p = producer(&mut b);
    let book = StampBook::<4>::new();
    assert_eq!(p.push_stamped(&book, 3, 1_000, 7, b"a"), Publish::Done);
    assert_eq!(p.push_stamped(&book, 3, 2_500, 8, b"b"), Publish::Done);
    assert_eq!(book.lookup(0), Some(Stamp { gen: 3, seq: 0, ts_ns: 1_000 }));
    assert_eq!(book.lookup(1), Some(Stamp { gen: 3, seq: 1, ts_ns: 2_500 }));
    assert_eq!(book.lookup(2), None, "not published yet");
}

#[test]
fn the_stamp_is_not_the_producers_acquisition_time() {
    let mut b = Buf([0; 4096]);
    let mut p = producer(&mut b);
    let r = *p.ring();
    let book = StampBook::<4>::new();
    p.push_stamped(&book, 1, 9_000, 42, b"x");
    let mut out = [0u8; 64];
    let (st, info) = r.try_pop(&mut out);
    assert_eq!((st, info.acq_ns), (RingStep::Done, 42), "the slot keeps what the producer said");
    assert_eq!(book.lookup(info.seq).unwrap().ts_ns, 9_000, "the stamp is the kernel's clock");
}

#[test]
fn a_dropped_sample_has_no_stamp() {
    let mut b = Buf([0; 4096]);
    let mut p = producer(&mut b);
    let book = StampBook::<4>::new();
    for _ in 0..CAP {
        assert_eq!(p.push_stamped(&book, 1, 10, 0, b"x"), Publish::Done);
    }
    assert_eq!(p.push_stamped(&book, 1, 99, 0, b"y"), Publish::Dropped);
    assert_eq!(book.lookup(4), None, "the dropped sample (seq 4) was never stamped");
    assert_eq!(book.lookup(0).map(|s| s.ts_ns), Some(10), "and it overwrote nothing");
}

#[test]
fn a_lapped_sample_has_no_stamp() {
    let book = StampBook::<4>::new();
    for seq in 0..6u32 {
        book.record(Stamp { gen: 1, seq, ts_ns: 100 + seq as u64 });
    }
    assert_eq!(book.lookup(1), None, "seq 5 took its entry");
    assert_eq!(book.lookup(5).map(|s| s.ts_ns), Some(105));
    assert_eq!(book.lookup(2).map(|s| s.ts_ns), Some(102));
}

#[test]
fn an_unstamped_stream_resolves_nothing() {
    let book = StampBook::<8>::new();
    for seq in 0..20 {
        assert_eq!(book.lookup(seq), None);
    }
}

#[test]
fn the_sequence_wraps_with_the_u32() {
    let book = StampBook::<4>::new();
    book.record(Stamp { gen: 2, seq: u32::MAX, ts_ns: 5 });
    book.record(Stamp { gen: 2, seq: 0, ts_ns: 6 });
    assert_eq!(book.lookup(u32::MAX).map(|s| s.ts_ns), Some(5));
    assert_eq!(book.lookup(0).map(|s| s.ts_ns), Some(6));
}

#[test]
fn a_generation_is_never_zero_and_moves_on_every_reinit() {
    let g = GenCounter::new();
    assert_eq!(g.current(), 1);
    assert_eq!(g.bump(), 2);
    assert_eq!(g.current(), 2);
    let w = GenCounter::at(u32::MAX);
    assert_eq!(w.bump(), 1, "the wrap skips 0");
    assert_eq!(GenCounter::at(0).current(), 1);
}
