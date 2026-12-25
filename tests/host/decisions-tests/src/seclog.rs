// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Copies into the sealed security log (`SEC_LOG`): what `record` writes, what
//! the per-Domain bucket and the rate cap hold back, and that both are counted.
//! `canary-no-security-copy` suppresses decision events. Image records have a
//! separate producer. `canary-global-security-bucket` exercises the rate limits.

use crate::tests::guard;
use azos_decision::{Rule, SecClass, Verdict};
use azos_records::record::{Envelope, Read};
use azos_seclog::{kind, Event};
use std::sync::atomic::{AtomicU64, Ordering};

fn head() -> u64 {
    azos_records::reader(azos_records::SOURCE_SECURITY).map_or(0, |r| r.head())
}

/// Every event written since it was made. It reads the ring after each record, so a flood
/// longer than the ring (`SEC_LOG_ENTRIES`) at the highest `SEC_LOG_PER_S` loses none; a lap panics.
struct Tap {
    at: u64,
    seen: Vec<Event>,
}

impl Tap {
    fn new() -> Self {
        Self { at: head(), seen: Vec::new() }
    }

    fn drain(&mut self) {
        let ring = azos_records::reader(azos_records::SOURCE_SECURITY).expect("a security ring: SEC_LOG on");
        let (mut env, mut p) = (Envelope::default(), [0u8; azos_seclog::PAYLOAD]);
        loop {
            match ring.read(&mut self.at, &mut env, &mut p) {
                Read::Record if env.kind == kind::EVENT => self.seen.push(Event::decode(&p).unwrap()),
                Read::Record => {}
                Read::Empty => return,
                r => panic!("the ring lapped the tap at {}: {r:?}", self.at),
            }
        }
    }

    fn record(&mut self, rule: Rule, verdict: Verdict, subject: u32, n: [u64; 3]) {
        azos_decision::record(rule, verdict, subject, n);
        self.drain();
    }

    fn record_keyed(&mut self, rule: Rule, verdict: Verdict, subject: u32, key: u32, n: [u64; 3]) {
        azos_decision::record_keyed(rule, verdict, subject, key, n);
        self.drain();
    }

    /// `(class, rule, verdict, subject)` of each event, oldest first.
    fn events(&self) -> Vec<(u8, u8, u8, u32)> {
        self.seen.iter().map(|e| (e.class.code(), e.rule, e.verdict, e.subject)).collect()
    }
}

/// A record that cannot have the rate cap is held and counted, and the call returns.
#[test]
fn seclog_busy_cap_holds() {
    let _g = guard();
    clock();
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let mic = SecClass::Microphone as usize;
    let before = azos_decision::security_tally().1[mic];
    let mut t = Tap::new();
    azos_decision::set_irqs_off(|_| {});
    t.record(Rule::AudioCapture, Verdict::Admit, 91, [1, 2, 3]);
    azos_decision::set_irqs_off(|f| f());
    assert_eq!(t.events(), vec![]);
    assert_eq!(azos_decision::security_tally().1[mic], before + 1);
    t.record(Rule::AudioCapture, Verdict::Admit, 91, [1, 2, 3]);
    assert_eq!(t.events().len(), 1);
}

/// Test clock in milliseconds, moved by hand.
static TIME: AtomicU64 = AtomicU64::new(1);

fn clock() {
    azos_decision::set_clock(|| TIME.load(Ordering::Relaxed), 1000);
}

#[test]
fn seclog_a_security_rules_record_is_copied_with_its_class() {
    let _g = guard();
    clock();
    assert!(azos_records::SECURITY, "run with SEC_LOG on");
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let mut t = Tap::new();
    t.record(Rule::AudioCapture, Verdict::Admit, 7, [1, 2, 3]);
    t.record(Rule::Placement, Verdict::Place, 8, [0, 0, 0]);
    assert_eq!(t.events(), vec![(SecClass::Microphone as u8, Rule::AudioCapture as u8, Verdict::Admit as u8, 7)], "the placement is not a security record");
}

/// Denials from many subjects exhaust the class share. A camera admission still reaches the ring.
#[test]
fn seclog_the_rate_cap_holds_a_flood_back_and_counts_it() {
    let _g = guard();
    clock();
    let mut t = Tap::new();
    let (_, held0, _) = azos_decision::security_tally();
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    // Neverallow is not paced by the durable bucket.
    for i in 0..(azos_limits::SEC_LOG_PER_S as u32) {
        t.record(Rule::Neverallow, Verdict::Refuse, 100 + i, [0, 0, 0]);
    }
    t.record(Rule::CamCapture, Verdict::Admit, 9, [0, 0, 0]);
    let ev = t.events();
    let denials = ev.iter().filter(|e| e.0 == SecClass::CapDenial as u8).count() as u32;
    assert!(denials <= azos_limits::SEC_LOG_PER_S as u32 / 4, "{denials} denials copied");
    assert!(ev.contains(&(SecClass::Camera as u8, Rule::CamCapture as u8, Verdict::Admit as u8, 9)), "{ev:?}");
    let (copied, held, top) = azos_decision::security_tally();
    assert!(top.iter().any(|t| t.1 > 0), "the subjects held back: {top:?}");
    assert!(held[SecClass::CapDenial as usize] > held0[SecClass::CapDenial as usize]);
    assert!(copied[SecClass::Camera as usize] >= 1);
    // A second later every share has refilled, even if another class is asked first.
    TIME.store(TIME.load(Ordering::Relaxed) + 1000, Ordering::Relaxed);
    let mut t = Tap::new();
    t.record(Rule::EnvelopeEgress, Verdict::Admit, 10, [1, 3, 0]);
    t.record(Rule::Neverallow, Verdict::Refuse, 300, [0, 0, 0]);
    let ev = t.events();
    assert!(ev.contains(&(SecClass::Egress as u8, Rule::EnvelopeEgress as u8, Verdict::Admit as u8, 10)), "{ev:?}");
    assert!(ev.contains(&(SecClass::CapDenial as u8, Rule::Neverallow as u8, Verdict::Refuse as u8, 300)), "the denials' share refilled: {ev:?}");
}

/// Copies its burst and the `RefusalLimited` report, not what the bucket held back.
#[test]
fn seclog_what_the_durable_bucket_holds_back_is_its_report() {
    let _g = guard();
    clock();
    azos_decision::set_durable_sink(|_| {});
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let mut t = Tap::new();
    for _ in 0..(azos_limits::DECISION_DENY_DURABLE_BURST as u32 + 4) {
        t.record(Rule::CapDenial, Verdict::Refuse, 4242, [0, 0, 0]);
    }
    let ev = t.events();
    let denials = ev.iter().filter(|e| e.0 == SecClass::CapDenial as u8 && e.3 == 4242).count() as u64;
    assert!(denials <= azos_limits::DECISION_DENY_DURABLE_BURST as u64, "{denials} copied: the held ones too");
    assert!(
        ev.iter().any(|e| e.0 == SecClass::Limited as u8 && e.1 == Rule::RefusalLimited as u8 && e.3 == 4242),
        "the bucket's report of what it held back: {ev:?}"
    );
}

/// Refill must not drop a remainder from integer division. A 1 GHz clock; egress
/// every 1 ms, 100 us and 20 us for one second, then a microphone record.
#[test]
fn seclog_the_cap_refills_at_its_rate_whatever_the_spacing() {
    let _g = guard();
    static NS: AtomicU64 = AtomicU64::new(0);
    azos_decision::set_clock(|| NS.load(Ordering::Relaxed), 1_000_000_000);
    let share = azos_limits::SEC_LOG_PER_S as usize / 4;
    for (spacing, subject) in [(1_000_000u64, 7001u32), (100_000, 7002), (20_000, 7003)] {
        // A quiet second first: every bucket full again.
        NS.fetch_add(2_000_000_000, Ordering::Relaxed);
        let mut t = Tap::new();
        let calls = 1_000_000_000 / spacing;
        for i in 0..calls {
            NS.fetch_add(spacing, Ordering::Relaxed);
            t.record(Rule::EnvelopeEgress, Verdict::Admit, subject, [i, 3, 0]);
        }
        t.record(Rule::AudioCapture, Verdict::Admit, subject, [0, 0, 0]);
        let ev = t.events();
        let egress = ev.iter().filter(|e| e.0 == SecClass::Egress as u8 && e.3 == subject).count();
        // The share it starts with and a second's refill of it.
        assert!(egress >= 2 * share - 1, "{spacing} ns apart: {egress} egress copied, want about {}", 2 * share);
        assert!(ev.contains(&(SecClass::Microphone as u8, Rule::AudioCapture as u8, Verdict::Admit as u8, subject)), "{spacing} ns apart: the microphone record was held");
    }
}

/// One task cannot spend another's share; two destinations alternated are two records.
#[test]
fn seclog_each_task_has_its_own_egress_share() {
    let _g = guard();
    clock();
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let mut t = Tap::new();
    for i in 0..64u64 {
        t.record(Rule::EnvelopeEgress, Verdict::Admit, 8001, [1000 + i, 3, 0]);
    }
    t.record(Rule::EnvelopeEgress, Verdict::Admit, 8002, [42, 3, 0]);
    for _ in 0..64 {
        TIME.fetch_add(1000, Ordering::Relaxed);
        t.record(Rule::EnvelopeEgress, Verdict::Admit, 8003, [7, 3, 0]);
        TIME.fetch_add(1000, Ordering::Relaxed);
        t.record(Rule::EnvelopeEgress, Verdict::Admit, 8003, [8, 3, 0]);
    }
    let ev = t.events();
    let of = |s: u32| ev.iter().filter(|e| e.0 == SecClass::Egress as u8 && e.3 == s).count();
    assert!(of(8001) <= azos_limits::SEC_LOG_PER_S as usize / 4, "{} copied for the flooding task", of(8001));
    assert_eq!(of(8002), 1, "the other task's destination");
    assert_eq!(of(8003), 2, "two destinations, alternated");
}

/// The share is the Domain's, across its tasks. A held destination is copied later, not as a repeat.
#[test]
fn seclog_the_egress_share_is_the_domains() {
    let _g = guard();
    clock();
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let mut t = Tap::new();
    for i in 0..400u64 {
        t.record_keyed(Rule::EnvelopeEgress, Verdict::Admit, 9000 + (i % 40) as u32, 77, [5000 + i, 3, 0]);
    }
    t.record_keyed(Rule::EnvelopeEgress, Verdict::Admit, 9100, 78, [42, 3, 0]);
    let ev = t.events();
    let flood = ev.iter().filter(|e| e.0 == SecClass::Egress as u8 && (9000..9040).contains(&e.3)).count();
    assert!(flood <= azos_limits::SEC_LOG_PER_S as usize / 4, "{flood} copied for one Domain's 40 tasks");
    assert!(ev.iter().any(|e| e.0 == SecClass::Egress as u8 && e.3 == 9100), "the other Domain's destination: {ev:?}");
    TIME.store(TIME.load(Ordering::Relaxed) + 1_000, Ordering::Relaxed);
    let mut t = Tap::new();
    t.record_keyed(Rule::EnvelopeEgress, Verdict::Admit, 9039, 77, [5399, 3, 0]);
    let ev = t.events();
    assert!(ev.iter().any(|e| e.0 == SecClass::Egress as u8 && e.3 == 9039), "a held destination is no repeat: {ev:?}");
}

const RESERVED: [(Rule, SecClass); 5] = [
    (Rule::CamCapture, SecClass::Camera),
    (Rule::ExecGrant, SecClass::ImageLoad),
    (Rule::PackageInstall, SecClass::Update),
    (Rule::UsbAuthorize, SecClass::Usb),
    (Rule::HardeningFallback, SecClass::Hardening),
];

/// One subject's refusals spend only its share; the held count names that subject.
#[test]
fn seclog_one_subjects_refusals_do_not_hold_back_other_tasks_records() {
    let _g = guard();
    clock();
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let mut t = Tap::new();
    for _ in 0..(4 * azos_limits::SEC_LOG_PER_S as u32) {
        t.record(Rule::AudioCapture, Verdict::Refuse, 6001, [0, 0, 0]);
    }
    for (i, (rule, _)) in RESERVED.iter().enumerate() {
        t.record(*rule, Verdict::Admit, 6100 + i as u32, [0, 0, 0]);
    }
    let ev = t.events();
    for (i, (rule, class)) in RESERVED.iter().enumerate() {
        assert!(ev.contains(&(*class as u8, *rule as u8, Verdict::Admit as u8, 6100 + i as u32)), "{class:?} held back by one task's flood: {ev:?}");
    }
    let mine = ev.iter().filter(|e| e.0 == SecClass::Microphone as u8 && e.3 == 6001).count();
    assert!(mine <= azos_limits::SEC_LOG_PER_S as usize / 4, "{mine} microphone records copied for one task");
    let (_, _, top) = azos_decision::security_tally();
    assert!(top.iter().any(|t| t.0 == 6001 && t.1 > 0), "the flooding task is named: {top:?}");
}

/// Reserved classes keep a share under a flood of every loopable class.
#[test]
fn seclog_the_reserve_outlasts_a_flood_of_every_loopable_class() {
    let _g = guard();
    clock();
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let mut t = Tap::new();
    for i in 0..(8 * azos_limits::SEC_LOG_PER_S as u32) {
        let s = 100_000 + i;
        t.record(Rule::AudioCapture, Verdict::Refuse, s, [0, 0, 0]);
        t.record(Rule::Neverallow, Verdict::Refuse, s, [0, 0, 0]);
        t.record(Rule::EnvelopeEgress, Verdict::Admit, s, [u64::from(i), 3, 0]);
        t.record(Rule::Login, Verdict::Refuse, s, [0, 0, 0]);
    }
    for (i, (rule, _)) in RESERVED.iter().enumerate() {
        t.record(*rule, Verdict::Admit, 30_000 + i as u32, [0, 0, 0]);
    }
    let ev = t.events();
    for (i, (rule, class)) in RESERVED.iter().enumerate() {
        assert!(ev.contains(&(*class as u8, *rule as u8, Verdict::Admit as u8, 30_000 + i as u32)), "{class:?} lost its reserve: {ev:?}");
    }
}

/// An exec or camera-attach loop has its own share.
/// **Canary** `canary-global-security-bucket`: the loop spends the whole bucket.
#[test]
fn seclog_an_exec_or_camera_attach_loop_does_not_hold_back_other_classes() {
    let _g = guard();
    clock();
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let mut t = Tap::new();
    for i in 0..(8 * azos_limits::SEC_LOG_PER_S as u32) {
        t.record_keyed(Rule::ExecGrant, Verdict::Admit, 100_000 + i, 41_000 + i % 8, [0, 0, 0]);
        t.record(Rule::CamCapture, Verdict::Admit, 42_000 + i % 4, [0, 0, 0]);
    }
    for (rule, class, s) in [(Rule::PackageInstall, SecClass::Update, 43_001u32), (Rule::UsbAuthorize, SecClass::Usb, 43_002), (Rule::HardeningFallback, SecClass::Hardening, 43_003)] {
        t.record(rule, Verdict::Admit, s, [0, 0, 0]);
        let ev = t.events();
        assert!(ev.contains(&(class as u8, rule as u8, Verdict::Admit as u8, s)), "{class:?} held back by the loops: {ev:?}");
    }
    let loads = t.events().iter().filter(|e| e.0 == SecClass::ImageLoad as u8).count();
    assert!(loads <= 2 * azos_limits::SEC_LOG_PER_S as usize / 4, "{loads} image loads copied");
}

/// The heaviest subjects, in whatever order they arrived.
#[test]
fn seclog_the_held_table_names_the_heaviest_subjects() {
    let mut top = [(0u32, 0u32); azos_seclog::Held::SUBJECTS];
    for s in 1..=4u32 {
        azos_decision::hold_noted(&mut top, s);
    }
    for _ in 0..50 {
        azos_decision::hold_noted(&mut top, 99);
        azos_decision::hold_noted(&mut top, 99);
        for s in 10..14u32 {
            azos_decision::hold_noted(&mut top, s);
        }
    }
    assert!(top.iter().any(|t| t.0 == 99 && t.1 >= 100), "{top:?}");
}

/// Saturation stays at the top of the range, including the count handed to a newcomer.
#[test]
fn seclog_a_held_count_saturates() {
    let mut top = [(7u32, u32::MAX); azos_seclog::Held::SUBJECTS];
    azos_decision::hold_noted(&mut top, 7);
    azos_decision::hold_noted(&mut top, 8);
    assert!(top.iter().all(|t| t.1 == u32::MAX), "{top:?}");
    assert!(top.iter().any(|t| t.0 == 8), "{top:?}");
}

/// Refused e-stop, safe-state, deadline and safety-line copies use the safety class.
/// **Canary** `canary-no-security-copy`: nothing is copied.
#[test]
fn seclog_the_safety_refusals_are_copied_in_the_safety_class() {
    let _g = guard();
    clock();
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let mut t = Tap::new();
    for (i, rule) in [Rule::EstopRelease, Rule::SafeState, Rule::EffectDeadline, Rule::SafetyLine].into_iter().enumerate() {
        TIME.fetch_add(1000, Ordering::Relaxed);
        t.record(rule, Verdict::Refuse, 50_000 + i as u32, [1, 2, 3]);
        assert_eq!(rule.security_class(0), Some(SecClass::Safety));
    }
    let ev = t.events();
    for (i, rule) in [Rule::EstopRelease, Rule::SafeState, Rule::EffectDeadline, Rule::SafetyLine].into_iter().enumerate() {
        assert!(ev.contains(&(SecClass::Safety as u8, rule as u8, Verdict::Refuse as u8, 50_000 + i as u32)), "{rule:?} not sealed: {ev:?}");
    }
}

/// Safety refusals share one class: other reserves hold, and one task cannot take it.
/// **Canary** `canary-global-security-bucket`: the flood spends the whole bucket.
#[test]
fn seclog_a_flood_of_safety_refusals_leaves_the_other_classes_their_reserve() {
    let _g = guard();
    clock();
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let mut t = Tap::new();
    for i in 0..(8 * azos_limits::SEC_LOG_PER_S as u32) {
        t.record(Rule::SafetyLine, Verdict::Refuse, 100_000 + i, [0, 0, 0]);
    }
    for _ in 0..(4 * azos_limits::SEC_LOG_PER_S as u32) {
        t.record(Rule::EstopRelease, Verdict::Refuse, 52_000, [0, 0, 0]);
    }
    t.record(Rule::UsbAuthorize, Verdict::Admit, 52_001, [0, 0, 0]);
    let ev = t.events();
    assert!(ev.contains(&(SecClass::Usb as u8, Rule::UsbAuthorize as u8, Verdict::Admit as u8, 52_001)), "the reserve was spent: {ev:?}");
    let mine = ev.iter().filter(|e| e.0 == SecClass::Safety as u8 && e.3 == 52_000).count();
    assert!(mine <= azos_limits::SEC_LOG_PER_S as usize / 4, "{mine} records copied for one task");
}

/// The substrate's security ring as the decision server reads it.
struct SecRing;

impl azos_decisions::SecRing for SecRing {
    fn each(&self, f: &mut dyn FnMut(u64, u16, &[u8])) {
        let ring = azos_records::reader(azos_records::SOURCE_SECURITY).expect("a security ring: SEC_LOG on");
        let (mut c, mut env, mut p) = (ring.oldest(), Envelope::default(), [0u8; azos_seclog::PAYLOAD]);
        while ring.read(&mut c, &mut env, &mut p) == Read::Record {
            f(env.seq, env.kind, &p[..env.len as usize]);
        }
    }
}

/// A seal as the kernel sealer publishes it, covering events through `through`.
fn publish_seal(count: u32, through: u64) {
    let s = azos_seclog::Seal {
        backend: azos_seclog::Backend::Forward,
        flags: 0,
        count,
        through,
        counter: 0,
        nonce: 1,
        head: [0; 32],
        anchor: [0; 32],
        prev: [0; 32],
        boot_anchor: [0; 32],
        sink_lost: 0,
        sink_start: 0,
        sink_digest: [0; 32],
    };
    let w = azos_records::writer(azos_records::SOURCE_SECURITY).expect("a security ring");
    let h = azos_records::Head { ts: 0, clock: azos_records::CLOCK_TIMEBASE, kind: kind::SEAL, len: azos_seclog::Seal::LEN as u16, cpu: 0, flags: 0 };
    w.publish(&h, |p| p.bytes(0, &s.encode()));
}

/// Not sealed until a seal past it; a placement beside it is never carried.
#[test]
fn sealmark_ring_a_refused_capture_is_sealed_by_the_next_seal() {
    use azos_decisions::{mark, Mark};
    let _g = guard();
    clock();
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let t0 = azos_decision::total();
    azos_decision::record(Rule::AudioCapture, Verdict::Refuse, 7, [1, 2, 3]);
    azos_decision::record(Rule::Placement, Verdict::Place, 8, [0, 0, 0]);
    let mut ids = [0u64; 4];
    let n = azos_decision::query(&azos_decision::Filter { after: t0, ..azos_decision::Filter::ANY }, &mut ids);
    let p = azos_decision::lookup(ids[0]).expect("the refusal is held");
    assert_eq!((n, p.rule), (2, Rule::AudioCapture as u8), "the refusal and the placement are stored");
    let at = match mark(&SecRing, &p) {
        Mark::Pending { at } => at,
        m => panic!("before any seal: {m:?}"),
    };
    publish_seal(1, at);
    assert_eq!(mark(&SecRing, &p), Mark::Pending { at }, "a seal through the record does not cover it");
    publish_seal(2, head());
    assert_eq!(mark(&SecRing, &p), Mark::Sealed { at, seal: 2, backend: azos_seclog::Backend::Forward as u8, hardware: false });
    let q = azos_decision::lookup(ids[1]).expect("the placement is held");
    assert_eq!(mark(&SecRing, &q), Mark::NotCarried);
}

/// Page-aligned record region, attached once, as the kernel's object is.
fn attached() -> (usize, usize) {
    static REGION: std::sync::OnceLock<(usize, usize)> = std::sync::OnceLock::new();
    *REGION.get_or_init(|| {
        let page = azos_records::PAGE_BYTES;
        let bytes = azos_records::REGION_BYTES.next_multiple_of(page);
        let mem: &'static mut [u8] = Box::leak(vec![0u8; bytes + page].into_boxed_slice());
        let base = (mem.as_mut_ptr() as usize).next_multiple_of(page) as *mut u8;
        // SAFETY: zeroed, page-aligned, `bytes` long inside a leaked buffer
        // used by nothing else; the caller holds the shared test guard, so no record is being
        // stored meanwhile.
        assert!(unsafe { azos_records::attach(base, bytes, 1000) }.is_some(), "the build keeps a record region");
        (base as usize, bytes)
    })
}

/// Mapped security ring, read through the auditor contract.
fn mapped(r: azos_records::record::Region) -> azos_audit::Reader {
    azos_audit::Reader::open(&r).expect("the region's security ring, of this format")
}

/// The security ring alone (`DECISD_SEAL_MARK` or `AUDIT`, granted by `klog.sec`):
/// the region's last pages, so a refused capture can be marked sealed. Off: packed
/// layout, no segment. `SEC_LOG` on, the option either way.
/// **Canary** `canary-record-segment-unheaded`: no header of its own, and does not open.
#[test]
fn segment_the_security_ring_alone_marks_a_sealed_decision() {
    use azos_decisions::{mark, Mark};
    let _g = guard();
    clock();
    assert!(azos_records::SECURITY, "run with SEC_LOG on");
    let page = azos_records::PAGE_BYTES;
    assert_eq!(azos_records::SECURITY_SEGMENT, azos_limits::DECISD_SEAL_MARK || azos_limits::AUDIT, "a segment for each reader of it");
    let (base, bytes) = attached();
    // SAFETY: the region `attached` leaked, readable for `bytes`.
    let whole = unsafe { azos_records::record::Region::open(base as *const u8, bytes) }.expect("the whole region");
    assert_eq!(whole.rings(), azos_records::RINGS.len(), "klog.ring still holds every ring");
    if !azos_records::SECURITY_SEGMENT {
        assert_eq!(azos_records::SECURITY_SEGMENT_PAGES, 0);
        assert_eq!(azos_records::REGION_BYTES, packed_bytes(), "off, the packed layout");
        return;
    }
    let (at, pages) = (azos_records::SECURITY_SEGMENT_AT, azos_records::SECURITY_SEGMENT_PAGES);
    assert_eq!(at % page, 0, "the segment starts on a page");
    assert_eq!(at + pages * page, azos_records::REGION_BYTES.next_multiple_of(page), "and is the region's last pages");
    // SAFETY: inside the attached region.
    let seg = unsafe { azos_records::record::Region::open((base + at) as *const u8, pages * page) }.expect("the segment alone is a region");
    assert_eq!(seg.rings(), 1, "of the one ring");
    assert!(seg.ring_of(azos_records::SOURCE_KLOG).is_none() && seg.ring_of(azos_records::SOURCE_TELEMETRY).is_none());
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let t0 = azos_decision::total();
    azos_decision::record(Rule::CamCapture, Verdict::Refuse, 77, [0, 0, 0]);
    let mut ids = [0u64; 2];
    let n = azos_decision::query(&azos_decision::Filter { after: t0, ..azos_decision::Filter::ANY }, &mut ids);
    let p = azos_decision::lookup(ids[0]).expect("the refusal is held");
    assert_eq!((n, p.rule), (1, Rule::CamCapture as u8));
    let at_seq = match mark(&mapped(seg), &p) {
        Mark::Pending { at } => at,
        m => panic!("before its seal: {m:?}"),
    };
    publish_seal(9, head());
    assert_eq!(mark(&mapped(seg), &p), Mark::Sealed { at: at_seq, seal: 9, backend: azos_seclog::Backend::Forward as u8, hardware: false });
    assert_eq!(mark(&mapped(whole), &p), mark(&mapped(seg), &p), "the same ring through either object");
}

/// Rings packed back to back: the size when the segment is off.
fn packed_bytes() -> usize {
    azos_records::record::Layout::flat(azos_records::RINGS).bytes()
}

/// Fake kernel lineage: task `t` has parent `t + 1000` and Domain `t | 0x0003_0000`.
fn lineage(tid: u32) -> (u32, u32) {
    (tid + 1000, tid | 0x0003_0000)
}

/// A task event carries parent, Domain and whether the class is high value.
/// **Canaries** `canary-no-security-copy`: nothing is copied; `canary-lineage-unwritten`: the lineage is 0.
#[test]
fn seclog_a_tasks_event_names_its_parent_and_domain() {
    let _g = guard();
    clock();
    azos_decision::set_lineage(lineage);
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let mut t = Tap::new();
    t.record(Rule::CamCapture, Verdict::Admit, 61, [0, 0, 0]);
    t.record(Rule::CapDenial, Verdict::Refuse, 62, [0, 0, 0]);
    let ev = t.seen;
    let of = |s: u32| ev.iter().find(|e| e.subject == s).copied().unwrap_or_else(|| panic!("no event of {s}: {ev:?}"));
    let (cam, denial) = (of(61), of(62));
    assert_eq!((cam.parent, cam.domain), (1061, 0x0003_003d));
    assert_eq!((denial.parent, denial.domain), (1062, 0x0003_003e));
    assert_eq!((cam.flags, denial.flags), (azos_seclog::EVENT_HIGH_VALUE, 0));
}

/// A non-task subject (a USB port, a boot stage) carries no lineage.
/// **Canaries** `canary-no-security-copy`: nothing is copied;
/// `canary-lineage-any-subject`: the port is looked up as a task.
#[test]
fn seclog_an_event_about_no_task_has_no_lineage() {
    let _g = guard();
    clock();
    azos_decision::set_lineage(lineage);
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let mut t = Tap::new();
    t.record(Rule::UsbAuthorize, Verdict::Admit, 3, [0, 0, 0]);
    let ev = t.seen;
    let usb = ev.iter().find(|e| e.subject == 3).copied().unwrap_or_else(|| panic!("no usb event: {ev:?}"));
    assert_eq!((usb.parent, usb.domain), (0, 0));
}

/// `IMAGE` records from `from`.
fn images(from: u64) -> Vec<azos_seclog::Image> {
    let ring = azos_records::reader(azos_records::SOURCE_SECURITY).expect("a security ring: SEC_LOG on");
    let (mut c, mut env, mut p) = (from, Envelope::default(), [0u8; azos_seclog::PAYLOAD]);
    let mut v = Vec::new();
    while ring.read(&mut c, &mut env, &mut p) == Read::Record {
        if env.kind == kind::IMAGE {
            v.push(azos_seclog::Image::decode(&p[..env.len as usize]).unwrap());
        }
    }
    v
}

/// Full digest once a boot (`SEC_LOG_IMAGE`); again only after the boot forgets it.
/// **Canary** `canary-image-every-exec`: a record at every exec.
#[test]
fn seclog_an_image_is_recorded_once_a_boot() {
    let _g = guard();
    clock();
    assert!(azos_limits::SEC_LOG_IMAGE, "run with SEC_LOG_IMAGE on");
    let from = head();
    let (digest, package) = ([0xa5u8; 32], [0x5au8; 32]);
    for _ in 0..3 {
        azos_decision::image_admitted(&digest, 2, || (package, 7));
    }
    let want = azos_seclog::Image { digest, package, basis: 2, topology_row_id: 7 };
    assert_eq!(images(from), vec![want]);
    let seen = azos_limits::SEC_LOG_IMAGE_SEEN as usize;
    for i in 0..seen {
        if i + 1 == seen {
            let at = head();
            azos_decision::image_admitted(&digest, 2, || (package, 7));
            assert!(images(at).is_empty(), "the oldest digest still fits before the final insertion");
        }
        let mut other = [0; 32];
        other[28..].copy_from_slice(&(i as u32).to_le_bytes());
        let at = head();
        azos_decision::image_admitted(&other, 1, || ([0; 32], 0));
        assert_eq!(images(at), vec![azos_seclog::Image { digest: other, package: [0; 32], basis: 1, topology_row_id: 0 }]);
    }
    let after_fill = head();
    azos_decision::image_admitted(&digest, 2, || (package, 7));
    assert_eq!(images(after_fill), vec![want], "a digest that fell out is written again");
}

/// `SEC_LOG_IMAGE` off: no image record (the event still keeps the digest prefix).
/// **Canary** `canary-image-ignores-option`: the record is written anyway.
#[test]
fn imageoff_no_image_is_recorded_without_its_option() {
    let _g = guard();
    clock();
    assert!(azos_records::SECURITY && !azos_limits::SEC_LOG_IMAGE, "run with SEC_LOG on and SEC_LOG_IMAGE off");
    let from = head();
    azos_decision::image_admitted(&[0xc3; 32], 1, || ([0; 32], 0));
    assert_eq!(images(from), vec![]);
}

/// The region is zero in the image: the boot's first step writes the header a debugger finds the rings by.
#[test]
fn early_header_names_the_rings() {
    let want = azos_records::record::header(azos_records::EARLY_RINGS, 0);
    let words = azos_records::open_early();
    let got: Vec<u8> = words.iter().take(want.len() / 8).flat_map(|w| w.load(std::sync::atomic::Ordering::Relaxed).to_ne_bytes()).collect();
    assert_eq!(got, want);
}
