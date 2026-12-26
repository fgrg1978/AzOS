// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Tests of the sealer against an in-memory security ring.

use azos_rings::region::record::{self as rec, Envelope, Head, Read, Region, RingSpec, Writer};
use azos_seclog::ack::Page;
use azos_seclog::chain::Sealer;
use azos_seclog::pass::{Config, Hw, Host, Note, Pass};
use azos_seclog::verify::{Finding, Verifier};
use azos_seclog::{kind, Backend, Class, Event, Hash, Held, Loss, Seal, CLASSES, PAYLOAD};

#[path = "losses.rs"]
mod losses;

const ENTRIES: u32 = 32;
const LOG: usize = 64;
const HZ: u64 = 1000;

struct Rig {
    _mem: Vec<u64>,
    region: Region,
    w: Writer,
}

impl Rig {
    fn new() -> Rig {
        let specs = [RingSpec { source: rec::SOURCE_SECURITY, format: azos_seclog::VERSION, slot_bytes: (rec::ENV_BYTES + PAYLOAD) as u32, entries: ENTRIES }];
        let bytes = rec::region_bytes(&specs);
        let mut mem = vec![0u64; bytes.div_ceil(8) + 8];
        let base = mem.as_mut_ptr() as *mut u8;
        // SAFETY: a zeroed, 8-aligned buffer of the region's size this rig owns.
        let region = unsafe {
            rec::format(base, &specs, HZ);
            Region::open(base, bytes).unwrap()
        };
        // SAFETY: the rig is the ring's one producer.
        let w = unsafe { region.writer(0).unwrap() };
        Rig { _mem: mem, region, w }
    }

    fn publish(&self, ts: u64, k: u16, p: &[u8]) -> u64 {
        let h = Head { ts, clock: 0, kind: k, len: p.len() as u16, cpu: 0, flags: 0 };
        self.w.publish(&h, |x| x.bytes(0, p))
    }

    fn try_publish(&self, ts: u64, k: u16, p: &[u8]) -> Option<u64> {
        let h = Head { ts, clock: 0, kind: k, len: p.len() as u16, cpu: 0, flags: 0 };
        self.w.try_publish(&h, |x| x.bytes(0, p)).ok()
    }

    /// What a sink that keeps up has from `cursor` on. It gives up on a record not finished.
    fn collect(&self, cursor: &mut u64, log: &mut Vec<(Envelope, [u8; PAYLOAD])>) {
        let ring = self.region.ring(0).unwrap();
        let (mut env, mut p) = (Envelope::default(), [0u8; PAYLOAD]);
        loop {
            match ring.read(cursor, &mut env, &mut p) {
                Read::Record => log.push((env, p)),
                Read::Pending => ring.skip(cursor),
                Read::Lost(_) | Read::Stale => {}
                Read::Empty => return,
            }
        }
    }

    fn event(&self, ts: u64, class: Class, subject: u32, verdict: u8) -> u64 {
        let e = Event::of(0, subject, 1, verdict, class, [0; 3]);
        self.publish(ts, kind::EVENT, &e.encode())
    }

    fn records(&self) -> Vec<(Envelope, [u8; PAYLOAD])> {
        let ring = self.region.ring(0).unwrap();
        let mut c = ring.oldest();
        let (mut env, mut p) = (Envelope::default(), [0u8; PAYLOAD]);
        let mut v = Vec::new();
        while ring.read(&mut c, &mut env, &mut p) == Read::Record {
            v.push((env, p));
        }
        v
    }
}

struct FakeHost<'a> {
    rig: &'a Rig,
    now: u64,
    slept: u64,
    copied: [u32; CLASSES],
    held: [u32; CLASSES],
    seals: Vec<(Seal, bool)>,
    notes: Vec<Note>,
    /// The ring drops every record of this kind.
    dropped: Option<u16>,
    /// Runs once, right after a record of this kind is published.
    on: Option<(u16, Box<dyn FnOnce() + 'a>)>,
}

impl<'a> FakeHost<'a> {
    fn new(rig: &'a Rig) -> Self {
        FakeHost { rig, now: 0, slept: 0, copied: [0; CLASSES], held: [0; CLASSES], seals: Vec::new(), notes: Vec::new(), dropped: None, on: None }
    }

    fn event(&mut self, class: Class, subject: u32) -> u64 {
        self.copied[class as usize] += 1;
        self.rig.event(self.now, class, subject, azos_seclog::VERDICT_ADMIT)
    }

    fn refused(&mut self, class: Class) -> u64 {
        self.copied[class as usize] += 1;
        self.rig.event(self.now, class, 1, azos_seclog::VERDICT_ADMIT + 1)
    }

    fn failed_login(&mut self) -> u64 {
        self.refused(Class::Login)
    }
}

impl Host for FakeHost<'_> {
    fn now(&self) -> u64 {
        self.now
    }
    fn awake_now(&self) -> u64 {
        self.now - self.slept
    }
    fn tally(&self) -> ([u32; CLASSES], [u32; CLASSES], [(u32, u32); Held::SUBJECTS]) {
        (self.copied, self.held, [(0, 0); Held::SUBJECTS])
    }
    fn publish(&mut self, k: u16, p: &[u8]) -> Option<u64> {
        if self.dropped == Some(k) {
            return None;
        }
        let seq = self.rig.try_publish(self.now, k, p);
        if self.on.as_ref().is_some_and(|o| o.0 == k) {
            (self.on.take().unwrap().1)();
        }
        seq
    }
    fn sealed(&mut self, s: &Seal, hardware: bool) {
        self.seals.push((*s, hardware));
    }
    fn note(&mut self, n: Note) {
        self.notes.push(n);
    }
}

struct FakeTpm {
    anchor: Hash,
    counter: u64,
    refuse: bool,
    foreign: bool,
    /// When set, the TPM commits the extend but loses its reply.
    lose: bool,
    unreadable: bool,
}

impl Hw for FakeTpm {
    fn increment(&mut self) -> Option<u64> {
        self.counter += 1;
        Some(self.counter)
    }
    fn extend(&mut self, data: &Hash) -> bool {
        if self.refuse {
            return false;
        }
        if self.foreign {
            self.anchor = azos_seclog::chain::extend(&self.anchor, &[0x66; 32]);
        }
        self.anchor = azos_seclog::chain::extend(&self.anchor, data);
        !self.lose
    }
    fn read(&mut self) -> Option<Hash> {
        (!self.unreadable).then_some(self.anchor)
    }
}

const CFG: Config = Config { hz: HZ, seal_s: 60, urgent_s: 5, waiting_s: 300, urgent_per_day: 3, declaration_per_day: 2 };

fn pass(p: &mut Pass<LOG>, rig: &Rig, host: &mut FakeHost<'_>, tpm: Option<&mut FakeTpm>, page: Option<&Page>) -> Option<u64> {
    let ring = rig.region.ring(0).unwrap();
    p.run(&ring, page, tpm.map(|t| t as &mut dyn Hw), host, &CFG, false)
}

fn verify(recs: &[(Envelope, [u8; PAYLOAD])]) -> Vec<Finding> {
    let mut v = Verifier::new();
    let mut f = Vec::new();
    for (env, p) in recs {
        v.record(env, p, &mut |x| f.push(x));
    }
    v.finish(&mut |x| f.push(x));
    f
}

fn kinds(recs: &[(Envelope, [u8; PAYLOAD])], k: u16) -> Vec<(u64, [u8; PAYLOAD])> {
    recs.iter().filter(|r| r.0.kind == k).map(|r| (r.0.seq, r.1)).collect()
}

fn new_boot(_rig: &Rig, host: &mut FakeHost<'_>, tpm: &FakeTpm) -> Pass<LOG> {
    let a = azos_seclog::Anchor {
        backend: Backend::TpmNv,
        flags: azos_seclog::FLAG_HARDWARE,
        reason: azos_seclog::Reason::Hardware,
        nonce: 5,
        counter: tpm.counter,
        value: tpm.anchor,
    };
    host.publish(kind::ANCHOR, &a.encode());
    Pass::new(Sealer::new(Backend::TpmNv, tpm.anchor, 5), 0, &*host)
}

#[test]
fn pass_the_first_pass_seals_and_the_ring_verifies() {
    let rig = Rig::new();
    let mut host = FakeHost::new(&rig);
    let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: false, unreadable: false };
    let mut p = new_boot(&rig, &mut host, &tpm);
    host.event(Class::ImageLoad, 1);
    assert!(pass(&mut p, &rig, &mut host, Some(&mut tpm), None).is_some(), "the first pass seals");
    assert_eq!((host.seals.len(), host.seals[0].1, tpm.counter), (1, true, 1));
    assert_eq!(host.seals[0].0.anchor, tpm.anchor);
    assert_eq!(pass(&mut p, &rig, &mut host, Some(&mut tpm), None), None, "nothing new, nothing sealed");
    let f = verify(&rig.records());
    assert!(f.iter().all(|x| !x.is_evidence()), "{f:?}");
}

/// Urgent seal spacing must not leave a loss declaration uncovered longer than `urgent_s`.
#[test]
fn pass_a_loss_is_declared_by_class_and_sealed_at_once() {
    let rig = Rig::new();
    let mut host = FakeHost::new(&rig);
    let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: false, unreadable: false };
    let mut p = new_boot(&rig, &mut host, &tpm);
    host.event(Class::Login, 1);
    pass(&mut p, &rig, &mut host, Some(&mut tpm), None);
    host.now += 1000;
    for i in 0..(ENTRIES + 8) {
        host.event(Class::Microphone, 100 + i);
    }
    assert_eq!(pass(&mut p, &rig, &mut host, Some(&mut tpm), None), None, "1 s after a seal: not yet");
    host.now += 4000;
    assert!(pass(&mut p, &rig, &mut host, Some(&mut tpm), None).is_some(), "urgent_s after the last seal");
    let recs = rig.records();
    let loss = kinds(&recs, kind::LOSS);
    assert_eq!(loss.len(), 1);
    let l = Loss::decode(&loss[0].1).unwrap();
    assert!(l.count >= 8 && l.by_class[Class::Microphone as usize] >= 8, "{l:?}");
    let last = host.seals.last().unwrap().0;
    assert!(last.through > loss[0].0, "the seal covers the declaration");
}

/// Wait for the ring to drop records before declaring logd's claimed losses from an unfinished slot.
#[test]
fn pass_a_claim_of_records_still_in_the_ring_waits_for_the_ring() {
    let rig = Rig::new();
    let mut host = FakeHost::new(&rig);
    let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: false, unreadable: false };
    let page: Page = unsafe { core::mem::zeroed() };
    let mut p = new_boot(&rig, &mut host, &tpm);
    let lost = host.event(Class::Camera, 9);
    pass(&mut p, &rig, &mut host, Some(&mut tpm), Some(&page));
    page.claim(lost, 1);
    host.now += 1000;
    pass(&mut p, &rig, &mut host, Some(&mut tpm), Some(&page));
    assert!(kinds(&rig.records(), kind::SINK_LOSS).is_empty(), "the record is still in the ring");
    for i in 0..ENTRIES {
        host.event(Class::CapDenial, 200 + i);
        if i % 8 == 0 {
            host.now += 1000;
            pass(&mut p, &rig, &mut host, Some(&mut tpm), Some(&page));
        }
    }
    host.now += 1000;
    pass(&mut p, &rig, &mut host, Some(&mut tpm), Some(&page));
    let sl: Vec<Loss> = kinds(&rig.records(), kind::SINK_LOSS).iter().map(|r| Loss::decode(&r.1).unwrap()).collect();
    assert_eq!(sl.len(), 1, "declared once the ring dropped it");
    assert_eq!((sl[0].first, sl[0].count, sl[0].by_class[Class::Camera as usize]), (lost, 1, 1));
    let s = host.seals.last().unwrap().0;
    assert_eq!(s.sink_lost, 1, "the seal counts it");
}

/// A boot whose sink lost its record 1, which the ring has just dropped and no pass has declared. Returns what the sink wrote, and where it goes on.
fn sink_lost_one(rig: &Rig, host: &mut FakeHost<'_>, tpm: &mut FakeTpm, page: &Page) -> (Pass<LOG>, u64, Vec<(Envelope, [u8; PAYLOAD])>) {
    let mut p = new_boot(rig, host, tpm);
    let (mut at, mut log) = (0, Vec::new());
    rig.collect(&mut at, &mut log);
    let lost = host.event(Class::Camera, 9);
    at = lost + 1;
    pass(&mut p, rig, host, Some(&mut *tpm), Some(page));
    page.claim(lost, 1);
    let ring = rig.region.ring(0).unwrap();
    let mut i = 0;
    while ring.oldest() <= lost {
        if i % 8 == 0 {
            pass(&mut p, rig, host, Some(&mut *tpm), Some(page));
            rig.collect(&mut at, &mut log);
        }
        host.event(Class::CapDenial, 200 + i);
        i += 1;
    }
    rig.collect(&mut at, &mut log);
    assert!(kinds(&log, kind::SINK_LOSS).is_empty());
    (p, at, log)
}

/// A slow producer holds a slot before the sink-loss record. The seal that ends at that slot does not count the loss, the next one
/// covers and counts it, and it comes as soon as the declaration is folded. The slot is waited for as many passes as without a declaration.
/// **Mutants** `seclog-loss-counted-untold`, `seclog-loss-uncovered-forgotten`, `seclog-pending-by-read`: red.
#[test]
fn seal_counts_only_covered_losses() {
    let rig = Rig::new();
    let mut host = FakeHost::new(&rig);
    let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: false, unreadable: false };
    let page = Page::default();
    let (mut p, mut at, mut log) = sink_lost_one(&rig, &mut host, &mut tpm, &page);
    let slow = Event::of(0, 7, 1, azos_seclog::VERDICT_ADMIT, Class::CapDenial, [0; 3]).encode();
    host.copied[Class::CapDenial as usize] += 1;
    let head = Head { ts: host.now, clock: 0, kind: kind::EVENT, len: slow.len() as u16, cpu: 0, flags: 0 };
    let held = rig.w.publish(&head, |x| {
        host.now += 61 * HZ;
        assert!(pass(&mut p, &rig, &mut host, Some(&mut tpm), Some(&page)).is_some(), "the period's seal");
        host.now += HZ;
        pass(&mut p, &rig, &mut host, Some(&mut tpm), Some(&page));
        x.bytes(0, &slow);
    });
    let before = host.seals.last().unwrap().0;
    assert_eq!((before.through, before.sink_lost), (held, 0), "it ends before the declaration");
    host.now += 5 * HZ;
    assert!(pass(&mut p, &rig, &mut host, Some(&mut tpm), Some(&page)).is_some(), "the declaration is sealed urgent_s after the last seal");
    assert_eq!(host.seals.last().unwrap().0.sink_lost, 1);
    rig.collect(&mut at, &mut log);
    assert!(kinds(&log, kind::LOSS).is_empty(), "the slot was given up too early");
    assert_eq!(kinds(&log, kind::SINK_LOSS).len(), 1);
    let f = verify(&log);
    assert!(f.iter().all(|x| !x.is_evidence()), "{f:?}");
}

/// A declaration the ring drops on every try is made on a later pass, and no seal counts it before.
/// **Mutant** `seclog-dropped-claim-forgotten`: red.
#[test]
fn dropped_declaration_is_told_later() {
    let rig = Rig::new();
    let mut host = FakeHost::new(&rig);
    let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: false, unreadable: false };
    let page = Page::default();
    let (mut p, mut at, mut log) = sink_lost_one(&rig, &mut host, &mut tpm, &page);
    host.dropped = Some(kind::SINK_LOSS);
    host.now += 61 * HZ;
    assert!(pass(&mut p, &rig, &mut host, Some(&mut tpm), Some(&page)).is_some());
    assert!(host.notes.contains(&Note::Unrecorded));
    assert_eq!(host.seals.last().unwrap().0.sink_lost, 0);
    host.dropped = None;
    host.now += 5 * HZ;
    assert!(pass(&mut p, &rig, &mut host, Some(&mut tpm), Some(&page)).is_some());
    assert_eq!(host.seals.last().unwrap().0.sink_lost, 1);
    rig.collect(&mut at, &mut log);
    let f = verify(&log);
    assert!(f.iter().all(|x| !x.is_evidence()), "{f:?}");
}

/// The ring laps the sealer over its own sink-loss record, which the sink did write. The loss is told again, and neither the seal nor
/// the verifier counts the first telling. **Mutants** `seclog-lapped-claim-forgotten`, `seclog-lapped-declaration-counted`: red.
#[test]
fn lapped_declaration_is_told_again() {
    let rig = Rig::new();
    let mut host = FakeHost::new(&rig);
    let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: false, unreadable: false };
    let page = Page::default();
    let (mut p, mut at, mut log) = sink_lost_one(&rig, &mut host, &mut tpm, &page);
    let slow = Event::of(0, 7, 1, azos_seclog::VERDICT_ADMIT, Class::CapDenial, [0; 3]).encode();
    host.copied[Class::CapDenial as usize] += 1;
    let head = Head { ts: host.now, clock: 0, kind: kind::EVENT, len: slow.len() as u16, cpu: 0, flags: 0 };
    rig.w.publish(&head, |x| {
        pass(&mut p, &rig, &mut host, Some(&mut tpm), Some(&page));
        x.bytes(0, &slow);
    });
    for i in 0..ENTRIES + 4 {
        rig.collect(&mut at, &mut log);
        host.event(Class::CapDenial, 300 + i);
    }
    for _ in 0..2 {
        host.now += 61 * HZ;
        pass(&mut p, &rig, &mut host, Some(&mut tpm), Some(&page));
        rig.collect(&mut at, &mut log);
    }
    assert_eq!(kinds(&log, kind::SINK_LOSS).len(), 2);
    assert_eq!(host.seals.last().unwrap().0.sink_lost, 1);
    let f = verify(&log);
    assert!(f.iter().all(|x| !x.is_evidence()), "{f:?}");
}

/// Mark a running sink's loss claim as self-reported; the seal commits that mark.
/// Canary `canary-sink-claim-unmarked` suppresses the mark.
#[test]
fn pass_a_sink_loss_says_whether_the_sink_was_running() {
    let run = |beating: bool| {
        let rig = Rig::new();
        let mut host = FakeHost::new(&rig);
        let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: false, unreadable: false };
        let page: Page = unsafe { core::mem::zeroed() };
        let mut p = new_boot(&rig, &mut host, &tpm);
        let lost = host.event(Class::Camera, 9);
        pass(&mut p, &rig, &mut host, Some(&mut tpm), Some(&page));
        page.claim(lost, 1);
        for i in 0..(ENTRIES + 8) {
            host.event(Class::CapDenial, 200 + i);
            if i % 8 == 0 {
                host.now += 3000;
                if beating {
                    page.beat.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                }
                pass(&mut p, &rig, &mut host, Some(&mut tpm), Some(&page));
            }
        }
        host.now += 6000;
        if beating {
            page.beat.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        pass(&mut p, &rig, &mut host, Some(&mut tpm), Some(&page));
        let recs = rig.records();
        let sl = kinds(&recs, kind::SINK_LOSS);
        assert_eq!(sl.len(), 1, "declared once");
        let found = verify(&recs);
        assert!(found.iter().all(|f| !f.is_evidence()), "{found:?}");
        let marked = found.iter().any(|f| matches!(f, Finding::ClassLost { sink: true, claimed: true, .. }));
        (Loss::decode(&sl[0].1).unwrap().sink_alive, marked)
    };
    assert_eq!(run(true), (true, true), "a running sink's claim is marked");
    assert_eq!(run(false), (false, false), "a stopped sink's is not");
}

/// Nobody beats while the machine is suspended: a sleep does not make the sink a stopped one.
///
/// Mutant `sink-silent-in-sleep`.
#[test]
fn sleep_does_not_silence_sink() {
    for (awake, slept, alive) in [(1000, 1_000_000, true), (6000, 0, false)] {
        let rig = Rig::new();
        let mut host = FakeHost::new(&rig);
        let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: false, unreadable: false };
        let page: Page = unsafe { core::mem::zeroed() };
        let mut p = new_boot(&rig, &mut host, &tpm);
        let lost = host.event(Class::Camera, 9);
        for i in 0..(ENTRIES + 8) {
            host.event(Class::CapDenial, 200 + i);
            if i % 8 == 0 {
                host.now += 1000;
                page.beat.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                pass(&mut p, &rig, &mut host, Some(&mut tpm), Some(&page));
            }
        }
        host.now += awake + slept;
        host.slept += slept;
        page.claim(lost, 1);
        pass(&mut p, &rig, &mut host, Some(&mut tpm), Some(&page));
        let sl = kinds(&rig.records(), kind::SINK_LOSS);
        assert_eq!(sl.len(), 1);
        assert_eq!(Loss::decode(&sl[0].1).unwrap().sink_alive, alive, "{awake} awake, {slept} asleep");
    }
}

/// The log starts after a sleep. A sink that has not beaten yet has `urgent_s` of awake time from there before it counts as
/// stopped.
///
/// **Mutant** `sink-silent-from-start`: red.
#[test]
fn start_after_sleep_keeps_clocks() {
    for (waited, alive) in [(1000, true), (6000, false)] {
        let rig = Rig::new();
        let mut host = FakeHost::new(&rig);
        (host.now, host.slept) = (5_000_000, 4_000_000);
        let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: false, unreadable: false };
        let page: Page = unsafe { core::mem::zeroed() };
        let mut p = new_boot(&rig, &mut host, &tpm);
        assert_eq!(p.sink_alive_at(), host.awake_now());
        let lost = host.event(Class::Camera, 9);
        assert!(pass(&mut p, &rig, &mut host, Some(&mut tpm), Some(&page)).is_some(), "the first pass seals");
        for i in 0..(ENTRIES + 8) {
            host.event(Class::CapDenial, 200 + i);
            if i % 8 == 0 {
                pass(&mut p, &rig, &mut host, Some(&mut tpm), Some(&page));
            }
        }
        host.now += waited;
        page.claim(lost, 1);
        pass(&mut p, &rig, &mut host, Some(&mut tpm), Some(&page));
        let sl = kinds(&rig.records(), kind::SINK_LOSS);
        assert_eq!(sl.len(), 1);
        assert_eq!(Loss::decode(&sl[0].1).unwrap().sink_alive, alive, "{waited} ms after the start");
    }
}

/// Read at most one page of claims and report a lap if the sink's count is farther ahead.
#[test]
fn pass_a_claim_count_from_the_sink_bounds_nothing() {
    let rig = Rig::new();
    let mut host = FakeHost::new(&rig);
    let page: Page = unsafe { core::mem::zeroed() };
    page.claims.store(1 << 40, core::sync::atomic::Ordering::Relaxed);
    let mut p = Pass::<LOG>::new(Sealer::new(Backend::Forward, [0; 32], 1), 0, &host);
    host.event(Class::Usb, 1);
    let mut calls = 0;
    page.read_claims(0, |_| calls += 1);
    assert!(calls <= azos_seclog::ack::CLAIMS + 1);
    pass(&mut p, &rig, &mut host, None, Some(&page));
    assert!(host.notes.contains(&Note::ClaimsLapped));
}

/// Urgent seals must respect the daily budget without blocking periodic seals.
#[test]
fn pass_urgent_seals_keep_to_the_days_budget() {
    let rig = Rig::new();
    let mut host = FakeHost::new(&rig);
    let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: false, unreadable: false };
    let mut p = new_boot(&rig, &mut host, &tpm);
    host.event(Class::Login, 1);
    pass(&mut p, &rig, &mut host, Some(&mut tpm), None);
    for _ in 0..120 {
        host.now += 1000;
        host.event(Class::Login, 2);
        pass(&mut p, &rig, &mut host, Some(&mut tpm), None);
    }
    // 120 s: the first seal, at most 3 urgent ones and the two periodic ones.
    assert!(host.seals.len() <= 1 + 3 + 2, "{} seals", host.seals.len());
    assert!(host.notes.contains(&Note::UrgentBudget));
    assert_eq!(tpm.counter as usize, host.seals.len(), "one increment per seal");
}

/// `SEC_LOG_SEAL_S` of a server or desktop and the default budgets (crates/core/trace/Kconfig.trace), with a wait shorter than the period.
const LONG: Config = Config { hz: HZ, seal_s: 900, urgent_s: 5, waiting_s: 300, urgent_per_day: 288, declaration_per_day: 96 };
/// The defaults of a server or desktop: what waits is sealed with the period.
const SHIPPED: Config = Config { waiting_s: 900, ..LONG };

fn pass_with(p: &mut Pass<LOG>, rig: &Rig, host: &mut FakeHost<'_>, tpm: &mut FakeTpm, cfg: &Config) -> Option<u64> {
    let ring = rig.region.ring(0).unwrap();
    p.run(&ring, None, Some(tpm as &mut dyn Hw), host, cfg, false)
}

/// With the long period a denial waits for it, and a high-value record is still sealed `urgent_s` after it came.
#[test]
fn pass_a_long_period_still_seals_a_high_value_record_within_urgent_s() {
    let rig = Rig::new();
    let mut host = FakeHost::new(&rig);
    let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: false, unreadable: false };
    let mut p = new_boot(&rig, &mut host, &tpm);
    host.event(Class::Login, 1);
    assert!(pass_with(&mut p, &rig, &mut host, &mut tpm, &LONG).is_some(), "the first pass seals");
    host.now += 60_000;
    host.event(Class::CapDenial, 2);
    assert_eq!(pass_with(&mut p, &rig, &mut host, &mut tpm, &LONG), None, "a denial waits for the period");
    let login = host.event(Class::Login, 3);
    assert_eq!(pass_with(&mut p, &rig, &mut host, &mut tpm, &LONG), None);
    host.now += LONG.urgent_s * HZ;
    assert!(pass_with(&mut p, &rig, &mut host, &mut tpm, &LONG).is_some(), "urgent_s after the login, not the period");
    assert!(host.seals.last().unwrap().0.through >= login, "the seal covers the login");
    host.now += 300_000;
    host.event(Class::CapDenial, 4);
    assert_eq!(pass_with(&mut p, &rig, &mut host, &mut tpm, &LONG), None, "300 s: the period has not passed");
    host.now += 600_000;
    assert!(pass_with(&mut p, &rig, &mut host, &mut tpm, &LONG).is_some(), "the period seals the denial");
}

/// The longest a record of `at` waited for the seal that covers it, in seconds. `seals` is `(through, when)`.
fn longest_wait(at: &[(u64, u64)], seals: &[(u64, u64)]) -> u64 {
    at.iter().map(|&(seq, t)| seals.iter().find(|s| s.0 > seq).map_or(u64::MAX, |s| (s.1 - t) / HZ)).max().unwrap()
}

/// A remote client fails logins for 7300 s, one every 5 s: more than the day's urgent seals. Each failure is sealed within `waiting_s`, none
/// spends an urgent seal, and a microphone opened afterwards is sealed within `urgent_s`.
///
/// **Mutants** `seclog-failed-login-is-urgent`, `seclog-failed-login-waits-period`.
#[test]
fn failed_logins_never_seal_urgently() {
    let rig = Rig::new();
    let mut host = FakeHost::new(&rig);
    let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: false, unreadable: false };
    let mut p = new_boot(&rig, &mut host, &tpm);
    let (mut failed, mut seals) = (Vec::new(), Vec::new());
    let mut step = |host: &mut FakeHost<'_>, tpm: &mut FakeTpm| {
        let sealed = pass_with(&mut p, &rig, host, tpm, &LONG).is_some();
        if sealed { seals.push((host.seals.last().unwrap().0.through, host.now)); }
        sealed
    };
    // Not a multiple of `waiting_s`: no seal is due when the microphone opens.
    let span = 7300;
    for _ in 0..span / 5 {
        failed.push((host.failed_login(), host.now));
        step(&mut host, &mut tpm);
        host.now += 5 * HZ;
    }
    assert!(tpm.counter <= 1 + span / LONG.waiting_s, "{} seals for failed logins", tpm.counter);
    host.event(Class::Microphone, 7);
    step(&mut host, &mut tpm);
    host.now += LONG.urgent_s * HZ;
    assert!(step(&mut host, &mut tpm), "the microphone is sealed urgent_s after it opened");
    assert!(!host.notes.contains(&Note::UrgentBudget), "the urgent budget is whole");
    let wait = longest_wait(&failed, &seals);
    assert!(wait <= LONG.waiting_s, "a failed login waited {wait} s");
}

/// A program is refused egress and the microphone for 7300 s, one of the two every 5 s. The first refusals are sealed within
/// `urgent_s`, the later ones within `waiting_s`, and a quarter of the day's urgent seals is all they take: a safety refusal
/// and a microphone that opens afterwards are sealed within `urgent_s`.
///
/// **Mutants** `seclog-refusal-spends-all`, `seclog-refusal-share-endless`, `seclog-safety-shares-refusals`: red.
#[test]
fn refusals_leave_urgent_seals() {
    let rig = Rig::new();
    let mut host = FakeHost::new(&rig);
    let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: false, unreadable: false };
    let mut p = new_boot(&rig, &mut host, &tpm);
    let (mut refused, mut seals) = (Vec::new(), Vec::new());
    let mut step = |host: &mut FakeHost<'_>, tpm: &mut FakeTpm| {
        let sealed = pass_with(&mut p, &rig, host, tpm, &LONG).is_some();
        if sealed {
            seals.push((host.seals.last().unwrap().0.through, host.now));
        }
        sealed
    };
    let span = 7300;
    for i in 0..span / 5 {
        let class = if i % 2 == 0 { Class::Egress } else { Class::Microphone };
        refused.push((host.refused(class), host.now));
        step(&mut host, &mut tpm);
        host.now += 5 * HZ;
    }
    let share = u64::from(LONG.urgent_per_day) / 4;
    assert!(tpm.counter > share && tpm.counter <= 1 + share + span / LONG.waiting_s, "{} seals for refusals", tpm.counter);
    for (what, late) in [("a safety refusal", Class::Safety), ("an open microphone", Class::Microphone)] {
        if late == Class::Safety { host.refused(late) } else { host.event(late, 7) };
        assert!(!step(&mut host, &mut tpm), "{what}: precondition: no seal is due when it comes");
        host.now += LONG.urgent_s * HZ;
        assert!(step(&mut host, &mut tpm), "{what} waits longer than urgent_s");
    }
    assert!(!host.notes.contains(&Note::UrgentBudget), "the day's budget is not spent");
    assert!(longest_wait(&refused[..100], &seals) <= LONG.urgent_s, "the first refusals wait");
    let wait = longest_wait(&refused, &seals);
    assert!(wait <= LONG.waiting_s, "a refusal waited {wait} s");
}

/// A seal the TPM did not take costs the refusals' share nothing, and the try that takes it costs one.
///
/// **Mutants** `seclog-refusal-retry-free`, `seclog-refusal-failure-charged`: red.
#[test]
fn refusal_retry_costs_one_seal() {
    let rig = Rig::new();
    let mut host = FakeHost::new(&rig);
    let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: false, unreadable: false };
    let mut p = new_boot(&rig, &mut host, &tpm);
    // A share of two.
    let cfg = Config { urgent_per_day: 8, ..LONG };
    host.event(Class::Login, 1);
    assert!(pass_with(&mut p, &rig, &mut host, &mut tpm, &cfg).is_some(), "the first pass seals");
    let sealed = [true, false, false].map(|fails| {
        host.now += 10 * HZ;
        host.refused(Class::Microphone);
        assert_eq!(pass_with(&mut p, &rig, &mut host, &mut tpm, &cfg), None);
        host.now += cfg.urgent_s * HZ;
        if fails {
            tpm.refuse = true;
            assert_eq!(pass_with(&mut p, &rig, &mut host, &mut tpm, &cfg), None);
            tpm.refuse = false;
            host.now += HZ;
        }
        pass_with(&mut p, &rig, &mut host, &mut tpm, &cfg).is_some()
    });
    assert_eq!(sealed, [true, true, false], "two seals, and the failed try is none of them");
}

/// What each record draws on. A placement is no refusal, and a missing defence is what the kernel says of itself. So is a device that
/// missed its deadline, whatever the verdict. An output that went stale is not: a program can let it go again and again.
///
/// **Mutants** `seclog-place-is-refusal`, `seclog-hardening-shares-refusals`, `seclog-own-stop-is-refusal`, `seclog-stale-spends-part`: red.
#[test]
fn urgent_draws_by_class() {
    use azos_seclog::{Draw, CAUSE_DEADLINE, CAUSE_STALE, RULE_SAFE_STATE, VERDICT_ADMIT, VERDICT_PLACE};
    for verdict in 0..4 {
        let draw = |class, rule, cause| Event::of(0, 1, rule, verdict, class, [0, 0, 7 << 8 | cause]).draw();
        let refusal = verdict != VERDICT_ADMIT && verdict != VERDICT_PLACE;
        for class in [Class::Microphone, Class::Camera, Class::Egress, Class::ImageLoad, Class::Update, Class::Usb] {
            assert_eq!(draw(class, 1, 1), if refusal { Draw::Refused } else { Draw::Common }, "{class:?} {verdict}");
        }
        assert_eq!(draw(Class::Hardening, 1, 1), Draw::Common, "{verdict}");
        let asked = if refusal { Draw::RepeatedSafety } else { Draw::Safety };
        assert_eq!((draw(Class::Safety, 1, 1), draw(Class::Safety, RULE_SAFE_STATE, 2)), (asked, asked), "{verdict}");
        let of = |cause: u8| draw(Class::Safety, RULE_SAFE_STATE, u64::from(cause));
        assert_eq!((of(CAUSE_DEADLINE), of(CAUSE_STALE)), (Draw::Safety, Draw::RepeatedSafety), "{verdict}");
        assert_eq!(draw(Class::Safety, 1, u64::from(CAUSE_STALE)), asked, "{verdict}: the cause is of that rule alone");
    }
}

/// A program opens the microphone in a loop, and lets an output go stale and drives a held device in a loop, until none triggers a seal.
/// The kernel then finds a device that missed its deadline: that record is sealed `urgent_s` after it came.
///
/// **Mutants** `seclog-safety-part-spent`, `seclog-held-drive-spends-part`, `seclog-stale-spends-part`: red.
#[test]
fn safety_keeps_its_seals() {
    let rig = Rig::new();
    let mut host = FakeHost::new(&rig);
    let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: false, unreadable: false };
    let mut p = new_boot(&rig, &mut host, &tpm);
    let cfg = Config { urgent_per_day: 8, ..LONG };
    host.event(Class::Login, 1);
    assert!(pass_with(&mut p, &rig, &mut host, &mut tpm, &cfg).is_some(), "the first pass seals");
    let mut sealed = |host: &mut FakeHost<'_>, record: &dyn Fn(&mut FakeHost<'_>)| {
        host.now += cfg.urgent_s * HZ;
        record(host);
        assert_eq!(pass_with(&mut p, &rig, host, &mut tpm, &cfg), None, "precondition: no seal is due when it comes");
        host.now += cfg.urgent_s * HZ;
        pass_with(&mut p, &rig, host, &mut tpm, &cfg).is_some()
    };
    let mut opened = 0;
    while sealed(&mut host, &|h| { h.event(Class::Microphone, 7); }) {
        opened += 1;
        assert!(opened <= 8, "the budget has no end");
    }
    assert_eq!(opened, 6, "a quarter is kept");
    let safe_state = |h: &mut FakeHost<'_>, verdict, cause: u8| {
        h.copied[Class::Safety as usize] += 1;
        let e = Event::of(0, 1, azos_seclog::RULE_SAFE_STATE, verdict, Class::Safety, [1, 2, 7 << 8 | u64::from(cause)]);
        h.rig.publish(h.now, kind::EVENT, &e.encode());
    };
    let (admitted, refused) = (azos_seclog::VERDICT_ADMIT, azos_seclog::VERDICT_ADMIT + 1);
    assert!(sealed(&mut host, &|h| safe_state(h, admitted, azos_seclog::CAUSE_STALE)), "a stale output has a seal of it");
    assert!(!sealed(&mut host, &|h| safe_state(h, admitted, azos_seclog::CAUSE_STALE)), "and only one");
    assert!(!sealed(&mut host, &|h| safe_state(h, refused, azos_seclog::CAUSE_STALE)), "whether the stop worked or not");
    assert!(!sealed(&mut host, &|h| { h.refused(Class::Safety); }), "a refused drive shares it");
    assert!(sealed(&mut host, &|h| safe_state(h, refused, azos_seclog::CAUSE_DEADLINE)), "a missed deadline waits for the period");
}

/// With three seals a day a refusal triggers none, and what was admitted has all three. A fourth there is for nobody.
///
/// **Mutants** `seclog-part-rounds-up`, `seclog-safety-has-no-end`: red.
#[test]
fn small_budgets_skip_refusals() {
    let rig = Rig::new();
    let mut host = FakeHost::new(&rig);
    let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: false, unreadable: false };
    let mut p = new_boot(&rig, &mut host, &tpm);
    let cfg = Config { urgent_per_day: 3, ..LONG };
    host.event(Class::Login, 1);
    assert!(pass_with(&mut p, &rig, &mut host, &mut tpm, &cfg).is_some(), "the first pass seals");
    host.refused(Class::Egress);
    pass_with(&mut p, &rig, &mut host, &mut tpm, &cfg);
    host.now += 2 * cfg.urgent_s * HZ;
    assert_eq!(pass_with(&mut p, &rig, &mut host, &mut tpm, &cfg), None, "a refusal takes one of three");
    let sealed = [Class::Microphone, Class::Microphone, Class::Microphone, Class::Safety].map(|class| {
        host.event(class, 7);
        pass_with(&mut p, &rig, &mut host, &mut tpm, &cfg);
        host.now += 2 * cfg.urgent_s * HZ;
        pass_with(&mut p, &rig, &mut host, &mut tpm, &cfg).is_some()
    });
    assert_eq!(sealed, [true, true, true, false]);
}

/// The day's urgent seals are spent. A high-value record then waits `waiting_s` at most, not the period.
///
/// **Mutant** `seclog-spent-budget-waits-period`.
#[test]
fn spent_budget_shortens_the_period() {
    let rig = Rig::new();
    let mut host = FakeHost::new(&rig);
    let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: false, unreadable: false };
    let mut p = new_boot(&rig, &mut host, &tpm);
    let cfg = Config { urgent_per_day: 2, ..LONG };
    let (mut opened, mut seals) = (Vec::new(), Vec::new());
    for _ in 0..3600 / 5 {
        opened.push((host.event(Class::Microphone, 7), host.now));
        if pass_with(&mut p, &rig, &mut host, &mut tpm, &cfg).is_some() {
            seals.push((host.seals.last().unwrap().0.through, host.now));
        }
        host.now += 5 * HZ;
    }
    assert!(host.notes.contains(&Note::UrgentBudget), "precondition: the budget is spent");
    // The last ones still wait when the hour ends.
    let covered = seals.last().unwrap().0;
    opened.retain(|r| r.0 < covered);
    let wait = longest_wait(&opened, &seals);
    assert!(wait <= cfg.waiting_s, "a high-value record waited {wait} s");
    assert!(seals.len() as u64 <= 1 + 2 + 3600 / cfg.waiting_s, "{} seals in an hour", seals.len());
}

/// TPM writes in a day of records that never stop: one increment and one extend per seal, at most
/// `86400 / min(seal_s, waiting_s) + urgent_per_day + declaration_per_day` of each (480 as a server or a desktop ships, 672 with a wait of 300 s,
/// 1824 with a period of 60 s).
#[test]
fn pass_a_day_of_records_writes_each_index_at_most_its_budget() {
    let day = |cfg: &Config| {
        let rig = Rig::new();
        let mut host = FakeHost::new(&rig);
        let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: false, unreadable: false };
        let mut p = new_boot(&rig, &mut host, &tpm);
        for i in 0..86_400 / 5 {
            host.event(Class::Login, i);
            host.event(Class::CapDenial, i);
            pass_with(&mut p, &rig, &mut host, &mut tpm, cfg);
            host.now += 5 * HZ;
        }
        assert_eq!(tpm.counter as usize, host.seals.len(), "one increment and one extend per seal");
        tpm.counter
    };
    let budget = |cfg: &Config| 86_400 / cfg.seal_s.min(cfg.waiting_s) + u64::from(cfg.urgent_per_day) + u64::from(cfg.declaration_per_day);
    let shipped = day(&SHIPPED);
    assert_eq!(budget(&SHIPPED), 480);
    assert!(shipped <= budget(&SHIPPED) && shipped >= u64::from(SHIPPED.urgent_per_day), "{shipped} writes a day as shipped");
    let long = day(&LONG);
    assert_eq!(budget(&LONG), 672);
    assert!(long <= budget(&LONG) && long >= u64::from(LONG.urgent_per_day), "{long} writes a day with seal_s 900");
    let short_cfg = Config { seal_s: 60, ..SHIPPED };
    let short = day(&short_cfg);
    assert!(short <= budget(&short_cfg) && short > 86_400 / 60, "{short} writes a day with seal_s 60");
    assert!(100_000 / budget(&SHIPPED) == 208, "index life in days as shipped: {}", 100_000 / shipped);
    assert!(100_000 / budget(&LONG) == 148 && 100_000 / budget(&short_cfg) == 54, "index life in days: {} and {}", 100_000 / long, 100_000 / short);
}

/// Retry a failed extend with the same counter; repeated refusals switch to advisory.
/// Canary `canary-hw-latch` switches the entire boot to advisory on the first refusal.
#[test]
fn pass_a_transient_tpm_refusal_is_retried_and_a_persistent_one_goes_advisory() {
    let rig = Rig::new();
    let mut host = FakeHost::new(&rig);
    let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: false, unreadable: false };
    let mut p = new_boot(&rig, &mut host, &tpm);
    host.event(Class::Update, 1);
    pass(&mut p, &rig, &mut host, Some(&mut tpm), None);
    tpm.refuse = true;
    host.now += 61_000;
    host.event(Class::Update, 2);
    assert_eq!(pass(&mut p, &rig, &mut host, Some(&mut tpm), None), None, "refused: nothing is sealed yet");
    assert!(host.notes.contains(&Note::Retrying));
    assert_eq!(host.seals.len(), 1);
    // The retry wait must make no TPM calls.
    let asked = tpm.counter;
    host.now += 500;
    assert_eq!(pass(&mut p, &rig, &mut host, Some(&mut tpm), None), None);
    assert_eq!(tpm.counter, asked);
    tpm.refuse = false;
    host.now += 1_000;
    assert!(pass(&mut p, &rig, &mut host, Some(&mut tpm), None).is_some(), "the retry seals");
    host.now += 61_000;
    host.event(Class::Update, 3);
    pass(&mut p, &rig, &mut host, Some(&mut tpm), None);
    let hw: Vec<bool> = host.seals.iter().map(|s| s.1).collect();
    assert_eq!(hw, vec![true, true, true]);
    assert_eq!(tpm.counter as usize, host.seals.len(), "the retry took no second increment");
    assert!(!host.notes.contains(&Note::Refused));
    let f = verify(&rig.records());
    assert!(f.iter().all(|x| !x.is_evidence()) && !f.iter().any(|x| matches!(x, Finding::Advisory { .. })), "{f:?}");
    tpm.refuse = true;
    host.now += 61_000;
    host.event(Class::Update, 4);
    for _ in 0..40 {
        host.now += 4_000;
        pass(&mut p, &rig, &mut host, Some(&mut tpm), None);
    }
    assert!(host.notes.contains(&Note::Refused));
    assert_eq!(host.seals.last().map(|s| s.1), Some(false));
}

/// Use TPM readback to record a completed extend as hardware after its reply is lost.
/// Canary `canary-extend-readback` repeats the extend and reports divergence.
#[test]
fn pass_an_extend_the_tpm_took_with_its_answer_lost_is_not_taken_again() {
    let rig = Rig::new();
    let mut host = FakeHost::new(&rig);
    let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: false, unreadable: false };
    let mut p = new_boot(&rig, &mut host, &tpm);
    host.event(Class::Update, 1);
    pass(&mut p, &rig, &mut host, Some(&mut tpm), None);
    tpm.lose = true;
    host.now += 61_000;
    host.event(Class::Update, 2);
    assert!(pass(&mut p, &rig, &mut host, Some(&mut tpm), None).is_some(), "the TPM holds it: sealed");
    tpm.lose = false;
    host.now += 61_000;
    host.event(Class::Update, 3);
    pass(&mut p, &rig, &mut host, Some(&mut tpm), None);
    let hw: Vec<bool> = host.seals.iter().map(|s| s.1).collect();
    assert_eq!(hw, vec![true, true, true]);
    assert!(!host.notes.contains(&Note::Diverged) && !host.notes.contains(&Note::Retrying));
    assert_eq!(tpm.counter as usize, host.seals.len());
    let f = verify(&rig.records());
    assert!(f.iter().all(|x| !x.is_evidence()), "{f:?}");
}

#[test]
fn pass_a_foreign_extend_is_said() {
    let rig = Rig::new();
    let mut host = FakeHost::new(&rig);
    let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: true, lose: false, unreadable: false };
    let mut p = new_boot(&rig, &mut host, &tpm);
    host.event(Class::Update, 1);
    pass(&mut p, &rig, &mut host, Some(&mut tpm), None);
    assert!(host.seals[0].0.flags & azos_seclog::FLAG_DIVERGED != 0);
    assert!(host.notes.contains(&Note::Diverged));
}

/// Declared losses have a separate seal budget from urgent triggers.
#[test]
fn pass_a_declaration_has_its_own_seal_budget() {
    let rig = Rig::new();
    let mut host = FakeHost::new(&rig);
    let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: false, unreadable: false };
    let mut p = new_boot(&rig, &mut host, &tpm);
    host.event(Class::Login, 1);
    pass(&mut p, &rig, &mut host, Some(&mut tpm), None);
    for _ in 0..8 {
        host.now += 5000;
        host.event(Class::Microphone, 2);
        pass(&mut p, &rig, &mut host, Some(&mut tpm), None);
    }
    assert!(host.notes.contains(&Note::UrgentBudget), "the trigger spent the urgent seals");
    let before = host.seals.len();
    host.now += 5000;
    for i in 0..(ENTRIES + 4) {
        host.event(Class::CapDenial, 300 + i);
    }
    pass(&mut p, &rig, &mut host, Some(&mut tpm), None);
    assert_eq!(host.seals.len(), before + 1, "the loss is sealed all the same");
    assert!(!kinds(&rig.records(), kind::LOSS).is_empty());
}

/// A slow producer holds the slot the seal's record needs. The seal is in the log all the same, on
/// the next index; the one it could not use is declared, a later seal covers that, and the log
/// verifies. With one try only, the log lacks a seal the TPM took, which reads as edited.
#[test]
fn dropped_seal_is_published_again() {
    let rig = Rig::new();
    let mut host = FakeHost::new(&rig);
    let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: false, unreadable: false };
    let mut p = new_boot(&rig, &mut host, &tpm);
    host.event(Class::Login, 1);
    pass(&mut p, &rig, &mut host, Some(&mut tpm), None);
    let (mut at, mut log) = (0, Vec::new());
    rig.collect(&mut at, &mut log);
    let ring = rig.region.ring(0).unwrap();
    rig.w.publish(&Head::default(), |_| {
        let held = ring.head() - 1;
        // The sealer gives up on the unfinished record and declares it.
        for _ in 0..4 {
            pass(&mut p, &rig, &mut host, Some(&mut tpm), None);
        }
        while ring.head() < held + ENTRIES as u64 {
            host.event(Class::Login, 2);
        }
        rig.collect(&mut at, &mut log);
        host.now += 61 * HZ;
        let seal = pass(&mut p, &rig, &mut host, Some(&mut tpm), None);
        assert_eq!(seal, Some(held + ENTRIES as u64 + 1), "the index after the held slot");
    });
    assert!(!host.notes.contains(&Note::Unrecorded));
    host.now += 61 * HZ;
    assert!(pass(&mut p, &rig, &mut host, Some(&mut tpm), None).is_some(), "the declaration is sealed");
    rig.collect(&mut at, &mut log);
    let lost: Vec<_> = kinds(&log, kind::LOSS).iter().map(|r| Loss::decode(&r.1).unwrap()).map(|l| (l.first, l.count)).collect();
    let held = lost[0].0;
    assert_eq!(lost, [(held, 1), (held + ENTRIES as u64, 1)], "the unfinished record and the index the seal could not use");
    assert_eq!(kinds(&log, kind::SEAL).len(), host.seals.len());
    let f = verify(&log);
    assert!(f.iter().all(|x| !x.is_evidence()), "{f:?}");
}

#[test]
fn ambiguous_extend_keeps_coverage() {
    let rig = Rig::new();
    let mut host = FakeHost::new(&rig);
    let mut tpm = FakeTpm { anchor: [0; 32], counter: 0, refuse: false, foreign: false, lose: true, unreadable: true };
    let mut p = new_boot(&rig, &mut host, &tpm);
    host.event(Class::Login, 1);
    assert_eq!(pass(&mut p, &rig, &mut host, Some(&mut tpm), None), None);
    let landed = tpm.anchor;
    let later = host.event(Class::Login, 2);
    host.now += HZ;
    tpm.lose = false;
    tpm.unreadable = false;
    assert!(pass(&mut p, &rig, &mut host, Some(&mut tpm), None).is_some());
    let seal = host.seals[0].0;
    assert_eq!((seal.anchor, seal.through, seal.flags & azos_seclog::FLAG_DIVERGED), (landed, later, 0));
    host.now += 61 * HZ;
    assert!(pass(&mut p, &rig, &mut host, Some(&mut tpm), None).is_some());
    assert!(host.seals[1].0.through > later);
    let lines: Vec<_> = rig.records().into_iter().map(|(env, payload)| super::line(&super::Rec { env, payload })).collect();
    let opts = seclog_verify::Options { tpm_anchor: Some(tpm.anchor), tpm_counter: Some(tpm.counter), witness: vec![] };
    let report = seclog_verify::verify(&[super::tool::file(1, &lines)], &opts);
    assert_eq!(report.verdict, seclog_verify::Verdict::Intact, "{}", seclog_verify::render(&report));
}

#[test]
fn reused_claim_slots_report_lapped() {
    use azos_seclog::ack::CLAIMS;
    let page = Page::default();
    for i in 0..CLAIMS as u64 {
        page.claim(i, i + 1);
    }
    let mut results = Vec::new();
    page.read_claims(0, |claim| {
        if results.is_empty() {
            std::thread::scope(|s| s.spawn(|| {
                for i in CLAIMS as u64..2 * CLAIMS as u64 {
                    page.claim(i, i + 1);
                }
            }).join().unwrap());
        }
        results.push(claim);
    });
    assert_eq!(results[0], Some((0, 1)));
    assert!(results[1..].iter().all(Option::is_none));
}

#[test]
fn concurrent_claims_only_whole_pairs() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let page = Page::default();
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for i in 1..=50_000 {
                page.claim(i, !i);
            }
            done.store(true, Ordering::Release);
        });
        let mut seen = 0;
        loop {
            seen = page.read_claims(seen, |claim| {
                if let Some((first, count)) = claim {
                    assert_eq!(count, !first);
                }
            });
            if seen == 50_000 && done.load(Ordering::Acquire) { break; }
        }
    });
}
