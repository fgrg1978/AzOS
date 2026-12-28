// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Losses told to the end: the sealer's own, whose record the ring may drop or overwrite, and those of a sink's refused batch.

use super::*;
use azos_seclog::ack::CLAIMS;
use azos_seclog::lost::Lost;
use std::cell::RefCell;
use std::sync::atomic::Ordering;

type Log = Vec<(Envelope, [u8; PAYLOAD])>;

fn tpm() -> FakeTpm {
    FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: false, unreadable: false }
}

fn slow_event() -> (Head, Vec<u8>) {
    let e = Event::of(0, 7, 1, azos_seclog::VERDICT_ADMIT, Class::CapDenial, [0; 3]).encode();
    (Head { ts: 0, clock: 0, kind: kind::EVENT, len: e.len() as u16, cpu: 0, flags: 0 }, e.to_vec())
}

fn told(log: &[(Envelope, [u8; PAYLOAD])]) -> Vec<Loss> {
    kinds(log, kind::LOSS).iter().map(|r| Loss::decode(&r.1).unwrap()).collect()
}

fn assert_true_log(log: &[(Envelope, [u8; PAYLOAD])]) {
    let f = verify(log);
    assert!(f.iter().all(|x| !x.is_evidence()), "{f:?}");
}

/// The ring laps the sealer, and not the sink. Returns what the sink wrote, where it goes on, and the first record the sealer lost.
fn sealer_lapped(rig: &Rig, host: &mut FakeHost<'_>, tpm: &mut FakeTpm) -> (Pass<LOG>, u64, Log, u64) {
    let mut p = new_boot(rig, host, tpm);
    let (mut at, mut log) = (0, Vec::new());
    host.event(Class::Login, 1);
    assert!(pass(&mut p, rig, host, Some(&mut *tpm), None).is_some());
    let first = p.sealer().next();
    for i in 0..ENTRIES + 8 {
        rig.collect(&mut at, &mut log);
        host.event(Class::CapDenial, 200 + i);
    }
    rig.collect(&mut at, &mut log);
    (p, at, log, first)
}

/// A loss the ring drops on every try is told on a later pass, whole and with its classes, and no seal goes out before it: the sink
/// has the records it names. **Mutants** `seclog-dropped-loss-forgotten`, `seclog-untold-loss-sealed`: red.
#[test]
fn dropped_loss_is_told_later() {
    let rig = Rig::new();
    let mut host = FakeHost::new(&rig);
    let mut tpm = tpm();
    let (mut p, mut at, mut log, first) = sealer_lapped(&rig, &mut host, &mut tpm);
    let count = rig.region.ring(0).unwrap().oldest() - first;
    host.dropped = Some(kind::LOSS);
    host.now += 61 * HZ;
    assert_eq!(pass(&mut p, &rig, &mut host, Some(&mut tpm), None), None, "a seal of what the log cannot say");
    assert!(host.notes.contains(&Note::Unrecorded));
    host.dropped = None;
    host.now += HZ;
    assert!(pass(&mut p, &rig, &mut host, Some(&mut tpm), None).is_some());
    rig.collect(&mut at, &mut log);
    let l = told(&log);
    assert_eq!(l.iter().map(|l| (l.first, l.count)).collect::<Vec<_>>(), [(first, count)]);
    assert_eq!(u64::from(l[0].by_class[Class::CapDenial as usize]), count - 1, "all but the first seal's own record");
    assert_true_log(&log);
}

/// The record of a loss lands behind a slow producer, and the ring overwrites it before the sealer or the sink reads it. The loss is
/// told again, and the seal waits for it. **Mutants** `seclog-lapped-loss-forgotten`, `seclog-unread-loss-sealed`: red.
#[test]
fn lapped_loss_is_told_again() {
    let rig = Rig::new();
    let mut host = FakeHost::new(&rig);
    let mut tpm = tpm();
    let page = Page::default();
    let ring = rig.region.ring(0).unwrap();
    let (mut p, mut at, mut log, first) = sealer_lapped(&rig, &mut host, &mut tpm);
    let (head, slow) = slow_event();
    host.copied[Class::CapDenial as usize] += 1;
    rig.w.publish(&head, |x| {
        host.now += 61 * HZ;
        assert_eq!(pass(&mut p, &rig, &mut host, Some(&mut tpm), Some(&page)), None, "the sealer has not read its own record");
        x.bytes(0, &slow);
    });
    for i in 0..ENTRIES + 4 {
        host.event(Class::CapDenial, 300 + i);
    }
    page.claim(at, ring.oldest() - at);
    at = ring.oldest();
    rig.collect(&mut at, &mut log);
    for _ in 0..3 {
        host.now += 61 * HZ;
        pass(&mut p, &rig, &mut host, Some(&mut tpm), Some(&page));
        rig.collect(&mut at, &mut log);
    }
    assert!(host.seals.len() >= 2);
    assert_eq!(told(&log).iter().filter(|l| l.first == first).count(), 1, "the sink has the second telling only");
    assert_true_log(&log);
}

/// Two producers are slow, and the sealer's sink-loss record lands behind them. The sink writes it. While the pass tells that it lost
/// the first slot, the ring laps it over the second and over that record, which its seals then do not count. The seal waits until the
/// log says so. **Mutant** `seclog-seal-ahead-of-loss`: red.
#[test]
fn no_seal_ahead_of_loss() {
    let rig = Rig::new();
    let ring = rig.region.ring(0).unwrap();
    let sink: RefCell<(u64, Log)> = RefCell::new((0, Vec::new()));
    let read = || {
        let mut s = sink.borrow_mut();
        let (at, log) = &mut *s;
        rig.collect(at, log);
    };
    let (rig, ring, read) = (&rig, &ring, &read);
    let mut host = FakeHost::new(rig);
    let mut tpm = tpm();
    let page = Page::default();
    let (mut p, at, log) = sink_lost_one(rig, &mut host, &mut tpm, &page);
    *sink.borrow_mut() = (at, log);
    let (head, slow) = slow_event();
    host.copied[Class::CapDenial as usize] += 2;
    rig.w.publish(&head, |x| {
        rig.w.publish(&head, |y| {
            let second = ring.head() - 1;
            host.on = Some((kind::SINK_LOSS, Box::new(move || {
                while ring.oldest() < second {
                    rig.event(0, Class::CapDenial, 300, azos_seclog::VERDICT_ADMIT);
                }
                read();
            })));
            host.now += 61 * HZ;
            pass(&mut p, rig, &mut host, Some(&mut tpm), Some(&page));
            read();
            y.bytes(0, &slow);
        });
        x.bytes(0, &slow);
    });
    assert!(host.on.is_none(), "the declaration went out in that pass");
    for _ in 0..2 {
        host.now += 61 * HZ;
        pass(&mut p, rig, &mut host, Some(&mut tpm), Some(&page));
        read();
    }
    let written = sink.borrow();
    let log = &written.1;
    assert_eq!(kinds(log, kind::SINK_LOSS).len(), 2, "the sink wrote the lapped declaration and the one told again");
    assert_eq!(host.seals.last().unwrap().0.sink_lost, 1);
    assert_true_log(log);
}

/// A batch the volume refuses claims nothing, and its losses are found again: each is claimed once, when a batch with them is written.
/// Ranges with a written record between them stay two. **Mutant** `seclog-lost-joined-over-gap`: red.
#[test]
fn losses_wait_for_their_batch() {
    let page = Page::default();
    let mut lost = Lost::<CLAIMS>::EMPTY;
    assert!(lost.add(3, 2) && lost.add(5, 1));
    lost.clear();
    assert!(lost.add(3, 2) && lost.add(5, 1) && lost.add(9, 1));
    assert_eq!(page.read_claims(0, |c| panic!("claimed before its batch: {c:?}")), 0);
    page.commit(&mut lost, 12);
    page.commit(&mut lost, 14);
    let mut claims = Vec::new();
    page.read_claims(0, |c| claims.push(c.unwrap()));
    assert_eq!((claims, page.next.load(Ordering::Relaxed)), (vec![(3, 3), (9, 1)], 14));
    for i in 0..CLAIMS as u64 {
        assert!(!lost.is_full() && lost.add(20 + 2 * i, 1));
    }
    assert!(lost.is_full() && !lost.add(100, 1) && lost.add(20 + 2 * CLAIMS as u64 - 1, 1), "only what follows the last still fits");
}

/// `logd` says what it lost when the volume takes the batch, forgets it when the volume refuses, and writes before its list is full.
/// What was gone before it started no batch finds again: that is claimed at once, and `next` moves past it for the next start.
/// **Mutants** `logd-refused-loss-kept`, `logd-start-loss-told-twice`, `logd-lost-list-overflows`: red.
#[test]
fn logd_claims_with_its_batch() {
    let logd = include_str!("../../../../userspace/services/logd/src/main.rs");
    let body = |head: &str| logd.split(head).nth(1).and_then(|f| f.split("\n    }\n").next()).unwrap_or_else(|| panic!("no {head}"));
    let flush = body("    fn flush(&mut self, output: &mut Output) -> bool {\n");
    let (taken, refused) = flush.split_once("        } else {\n").unwrap();
    assert!(taken.contains("p.commit(&mut self.lost, self.rd.cursor(i))"));
    assert!(refused.contains("self.rd = self.committed;") && refused.contains("self.lost.clear();"));
    assert!(body("    fn drain(&mut self, output: &mut Output) {\n")
        .contains("if (self.n + LINE_MAX > BATCH || self.lost.is_full()) && !self.flush(output) {"));
    assert_eq!(logd.matches(".claim(").count(), 1, "one claim outside a batch");
    let start = logd.split("            p.claim(before, start - before);\n").nth(1).unwrap();
    assert!(start.starts_with("            p.next.store(start, "));
}

#[test]
fn logd_claims_sink_before_open() {
    let logd = include_str!("../../../../userspace/services/logd/src/main.rs");
    assert!(logd.contains("static SINK: sys::Claim<Sink> = sys::Claim::new(Sink {"));
    let run = logd.split_once("fn run() -> i32 {").unwrap().1;
    let (before_open, _) = run.split_once("let (mut output, resumed) = open(sink, region, root);").unwrap();
    assert!(before_open.contains("let Some(sink) = SINK.take() else {\n        return 1;\n    };"));
    assert!(!logd.contains("UnsafeCell"));
}
