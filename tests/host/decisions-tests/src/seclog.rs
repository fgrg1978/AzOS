// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The decision layer's copies to the sealed security log's ring (Kconfig
//! `SEC_LOG`): what `record` writes there, what the per-Domain bucket and the
//! rate cap hold back, and that they are counted. Run with a configuration
//! with `SEC_LOG` on (the gate row `decisions(seclog)`).
//!
//! **Canaries.** `canary-no-security-copy` (nothing is copied): every test
//! that reads the ring red; `canary-global-security-bucket` (no subject share,
//! own shares): the tests of the shared bucket red.

use azos_decision::{Rule, SecClass, Verdict};
use azos_seclog::{kind, Event};
use std::sync::atomic::{AtomicU64, Ordering};

/// The events in the security ring from sequence number `from`: `(class,
/// rule, verdict, subject)`, and the ring's head.
fn events(from: u64) -> (Vec<(u8, u8, u8, u32)>, u64) {
    let ring = azos_records::reader(azos_records::SOURCE_SECURITY).expect("a security ring: SEC_LOG on");
    let (mut c, mut env, mut p) = (from, azos_records::record::Envelope::default(), [0u8; azos_seclog::PAYLOAD]);
    let mut v = Vec::new();
    while ring.read(&mut c, &mut env, &mut p) == azos_records::record::Read::Record {
        if env.kind == kind::EVENT {
            let e = Event::decode(&p).unwrap();
            v.push((e.class.code(), e.rule, e.verdict, e.subject));
        }
    }
    (v, ring.head())
}

fn head() -> u64 {
    azos_records::reader(azos_records::SOURCE_SECURITY).map_or(0, |r| r.head())
}

static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The decision clock of these tests: milliseconds, moved by hand.
static TIME: AtomicU64 = AtomicU64::new(1);

fn clock() {
    azos_decision::set_clock(|| TIME.load(Ordering::Relaxed), 1000);
}

#[test]
fn seclog_a_security_rules_record_is_copied_with_its_class() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    clock();
    assert!(azos_records::SECURITY, "run with SEC_LOG on");
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let from = head();
    azos_decision::record(Rule::AudioCapture, Verdict::Admit, 7, [1, 2, 3]);
    azos_decision::record(Rule::Placement, Verdict::Place, 8, [0, 0, 0]);
    let (ev, _) = events(from);
    assert_eq!(ev, vec![(SecClass::Microphone as u8, Rule::AudioCapture as u8, Verdict::Admit as u8, 7)], "the placement is not a security record");
}

/// More copies of one class a task can raise in a loop than its share of the
/// cap: the rest are held back and counted, and a microphone's record still
/// goes in.
#[test]
fn seclog_the_rate_cap_holds_a_flood_back_and_counts_it() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    clock();
    let from = head();
    let (_, held0, _) = azos_decision::security_tally();
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    // A denial of a rule that is not paced by the durable bucket: Neverallow.
    for i in 0..(azos_limits::SEC_LOG_PER_S as u32) {
        azos_decision::record(Rule::Neverallow, Verdict::Refuse, 100 + i, [0, 0, 0]);
    }
    azos_decision::record(Rule::CamCapture, Verdict::Admit, 9, [0, 0, 0]);
    let (ev, _) = events(from);
    let denials = ev.iter().filter(|e| e.0 == SecClass::CapDenial as u8).count() as u32;
    assert!(denials <= azos_limits::SEC_LOG_PER_S as u32 / 4, "{denials} denials copied");
    assert!(ev.contains(&(SecClass::Camera as u8, Rule::CamCapture as u8, Verdict::Admit as u8, 9)), "{ev:?}");
    let (copied, held, top) = azos_decision::security_tally();
    assert!(top.iter().any(|t| t.1 > 0), "the subjects held back: {top:?}");
    assert!(held[SecClass::CapDenial as usize] > held0[SecClass::CapDenial as usize]);
    assert!(copied[SecClass::Camera as usize] >= 1);
    // A second later every class's share has refilled, the drained one's
    // too, even when another class is asked first.
    TIME.store(TIME.load(Ordering::Relaxed) + 1000, Ordering::Relaxed);
    let from = head();
    azos_decision::record(Rule::EnvelopeEgress, Verdict::Admit, 10, [1, 3, 0]);
    azos_decision::record(Rule::Neverallow, Verdict::Refuse, 300, [0, 0, 0]);
    let (ev, _) = events(from);
    assert!(ev.contains(&(SecClass::Egress as u8, Rule::EnvelopeEgress as u8, Verdict::Admit as u8, 10)), "{ev:?}");
    assert!(ev.contains(&(SecClass::CapDenial as u8, Rule::Neverallow as u8, Verdict::Refuse as u8, 300)), "the denials' share refilled: {ev:?}");
}

/// A flood of one Domain's capability denials: the per-Domain bucket of the
/// durable receipts admits its burst and holds the rest back; what it holds
/// back is not copied, and its `RefusalLimited` report is (class `limited`).
#[test]
fn seclog_what_the_durable_bucket_holds_back_is_its_report() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    clock();
    azos_decision::set_durable_sink(|_| {});
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let from = head();
    for _ in 0..(azos_limits::DECISION_DENY_DURABLE_BURST as u32 + 4) {
        azos_decision::record(Rule::CapDenial, Verdict::Refuse, 4242, [0, 0, 0]);
    }
    let (ev, _) = events(from);
    let denials = ev.iter().filter(|e| e.0 == SecClass::CapDenial as u8 && e.3 == 4242).count() as u64;
    assert!(denials <= azos_limits::DECISION_DENY_DURABLE_BURST as u64, "{denials} copied: the held ones too");
    assert!(
        ev.iter().any(|e| e.0 == SecClass::Limited as u8 && e.1 == Rule::RefusalLimited as u8 && e.3 == 4242),
        "the bucket's report of what it held back: {ev:?}"
    );
}

/// The refill keeps what an integer division would drop: at any spacing of
/// the calls, a second refills a second's worth. A 1 GHz clock, the
/// timebase of a fast core; one task's egress admits every 1 ms, 100 us and
/// 20 us for a second each, then a microphone record.
#[test]
fn seclog_the_cap_refills_at_its_rate_whatever_the_spacing() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    static NS: AtomicU64 = AtomicU64::new(0);
    azos_decision::set_clock(|| NS.load(Ordering::Relaxed), 1_000_000_000);
    let share = azos_limits::SEC_LOG_PER_S as usize / 4;
    for (spacing, subject) in [(1_000_000u64, 7001u32), (100_000, 7002), (20_000, 7003)] {
        // A quiet second first: every bucket full again.
        NS.fetch_add(2_000_000_000, Ordering::Relaxed);
        let from = head();
        let calls = 1_000_000_000 / spacing;
        for i in 0..calls {
            NS.fetch_add(spacing, Ordering::Relaxed);
            azos_decision::record(Rule::EnvelopeEgress, Verdict::Admit, subject, [i, 3, 0]);
        }
        azos_decision::record(Rule::AudioCapture, Verdict::Admit, subject, [0, 0, 0]);
        let (ev, _) = events(from);
        let egress = ev.iter().filter(|e| e.0 == SecClass::Egress as u8 && e.3 == subject).count();
        // The share it starts with and a second's refill of it.
        assert!(egress >= 2 * share - 1, "{spacing} ns apart: {egress} egress copied, want about {}", 2 * share);
        assert!(ev.contains(&(SecClass::Microphone as u8, Rule::AudioCapture as u8, Verdict::Admit as u8, subject)), "{spacing} ns apart: the microphone record was held");
    }
}

/// One task's egress cannot spend another's: a task that floods its own
/// share leaves a second task's first destination recorded; and a socket
/// alternating two destinations is two records, not a flood.
#[test]
fn seclog_each_task_has_its_own_egress_share() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    clock();
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let from = head();
    for i in 0..64u64 {
        azos_decision::record(Rule::EnvelopeEgress, Verdict::Admit, 8001, [1000 + i, 3, 0]);
    }
    azos_decision::record(Rule::EnvelopeEgress, Verdict::Admit, 8002, [42, 3, 0]);
    for _ in 0..64 {
        azos_decision::record(Rule::EnvelopeEgress, Verdict::Admit, 8003, [7, 3, 0]);
        azos_decision::record(Rule::EnvelopeEgress, Verdict::Admit, 8003, [8, 3, 0]);
    }
    let (ev, _) = events(from);
    let of = |s: u32| ev.iter().filter(|e| e.0 == SecClass::Egress as u8 && e.3 == s).count();
    assert!(of(8001) <= azos_limits::SEC_LOG_PER_S as usize / 4, "{} copied for the flooding task", of(8001));
    assert_eq!(of(8002), 1, "the other task's destination");
    assert_eq!(of(8003), 2, "two destinations, alternated");
}

/// The share is the Domain's, whatever tasks it runs: 40 tasks of one Domain
/// flooding together get one share, and another Domain's first destination
/// is recorded. A destination the cap held back is recorded once there is
/// room: it is no repeat.
#[test]
fn seclog_the_egress_share_is_the_domains() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    clock();
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let from = head();
    for i in 0..400u64 {
        azos_decision::record_keyed(Rule::EnvelopeEgress, Verdict::Admit, 9000 + (i % 40) as u32, 77, [5000 + i, 3, 0]);
    }
    azos_decision::record_keyed(Rule::EnvelopeEgress, Verdict::Admit, 9100, 78, [42, 3, 0]);
    let (ev, _) = events(from);
    let flood = ev.iter().filter(|e| e.0 == SecClass::Egress as u8 && (9000..9040).contains(&e.3)).count();
    assert!(flood <= azos_limits::SEC_LOG_PER_S as usize / 4, "{flood} copied for one Domain's 40 tasks");
    assert!(ev.iter().any(|e| e.0 == SecClass::Egress as u8 && e.3 == 9100), "the other Domain's destination: {ev:?}");
    // The last destination the flood asked for was held; a second later it is copied.
    TIME.store(TIME.load(Ordering::Relaxed) + 1_000, Ordering::Relaxed);
    let from = head();
    azos_decision::record_keyed(Rule::EnvelopeEgress, Verdict::Admit, 9039, 77, [5399, 3, 0]);
    let (ev, _) = events(from);
    assert!(ev.iter().any(|e| e.0 == SecClass::Egress as u8 && e.3 == 9039), "a held destination is no repeat: {ev:?}");
}

const RESERVED: [(Rule, SecClass); 5] = [
    (Rule::CamCapture, SecClass::Camera),
    (Rule::ExecGrant, SecClass::ImageLoad),
    (Rule::PackageInstall, SecClass::Update),
    (Rule::UsbAuthorize, SecClass::Usb),
    (Rule::HardeningFallback, SecClass::Hardening),
];

/// One task's refused microphone opens spend its own share: the records of
/// every other task, whatever their class, are still copied, and the flood's
/// subject is the one the held count names.
#[test]
fn seclog_one_subjects_refusals_do_not_hold_back_other_tasks_records() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    clock();
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let from = head();
    for _ in 0..(4 * azos_limits::SEC_LOG_PER_S as u32) {
        azos_decision::record(Rule::AudioCapture, Verdict::Refuse, 6001, [0, 0, 0]);
    }
    for (i, (rule, _)) in RESERVED.iter().enumerate() {
        azos_decision::record(*rule, Verdict::Admit, 6100 + i as u32, [0, 0, 0]);
    }
    let (ev, _) = events(from);
    for (i, (rule, class)) in RESERVED.iter().enumerate() {
        assert!(ev.contains(&(*class as u8, *rule as u8, Verdict::Admit as u8, 6100 + i as u32)), "{class:?} held back by one task's flood: {ev:?}");
    }
    let mine = ev.iter().filter(|e| e.0 == SecClass::Microphone as u8 && e.3 == 6001).count();
    assert!(mine <= azos_limits::SEC_LOG_PER_S as usize / 4, "{mine} microphone records copied for one task");
    let (_, _, top) = azos_decision::security_tally();
    assert!(top.iter().any(|t| t.0 == 6001 && t.1 > 0), "the flooding task is named: {top:?}");
}

/// Floods of every class a task can raise, from many tasks at once, leave
/// the classes it cannot raise in a loop their reserved share.
#[test]
fn seclog_the_reserve_outlasts_a_flood_of_every_loopable_class() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    clock();
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let from = head();
    for i in 0..200u32 {
        let s = 20_000 + i;
        azos_decision::record(Rule::AudioCapture, Verdict::Refuse, s, [0, 0, 0]);
        azos_decision::record(Rule::Neverallow, Verdict::Refuse, s, [0, 0, 0]);
        azos_decision::record(Rule::EnvelopeEgress, Verdict::Admit, s, [u64::from(i), 3, 0]);
        azos_decision::record(Rule::Login, Verdict::Refuse, s, [0, 0, 0]);
    }
    for (i, (rule, _)) in RESERVED.iter().enumerate() {
        azos_decision::record(*rule, Verdict::Admit, 30_000 + i as u32, [0, 0, 0]);
    }
    let (ev, _) = events(from);
    for (i, (rule, class)) in RESERVED.iter().enumerate() {
        assert!(ev.contains(&(*class as u8, *rule as u8, Verdict::Admit as u8, 30_000 + i as u32)), "{class:?} lost its reserve: {ev:?}");
    }
}

/// A task that execs or attaches the camera in a loop has a share of its own:
/// the other kernel-driven classes still get their records, from every subject.
///
/// **Canary.** `canary-global-security-bucket`: the loop spends the whole bucket.
#[test]
fn seclog_an_exec_or_camera_attach_loop_does_not_hold_back_other_classes() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    clock();
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let from = head();
    for i in 0..(8 * azos_limits::SEC_LOG_PER_S as u32) {
        azos_decision::record_keyed(Rule::ExecGrant, Verdict::Admit, 40_000 + i, 41_000 + i % 8, [0, 0, 0]);
        azos_decision::record(Rule::CamCapture, Verdict::Admit, 42_000 + i % 4, [0, 0, 0]);
    }
    for (rule, class, s) in [(Rule::PackageInstall, SecClass::Update, 43_001u32), (Rule::UsbAuthorize, SecClass::Usb, 43_002), (Rule::HardeningFallback, SecClass::Hardening, 43_003)] {
        azos_decision::record(rule, Verdict::Admit, s, [0, 0, 0]);
        let (ev, _) = events(from);
        assert!(ev.contains(&(class as u8, rule as u8, Verdict::Admit as u8, s)), "{class:?} held back by the loops: {ev:?}");
    }
    let (ev, _) = events(from);
    let loads = ev.iter().filter(|e| e.0 == SecClass::ImageLoad as u8).count();
    assert!(loads <= 2 * azos_limits::SEC_LOG_PER_S as usize / 4, "{loads} image loads copied");
}

/// The subjects held back are the heaviest ones, whatever order they came
/// in.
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

/// A subject held back more often than a count holds stays at the top of
/// its range, and so does the count it hands on to a newcomer.
#[test]
fn seclog_a_held_count_saturates() {
    let mut top = [(7u32, u32::MAX); azos_seclog::Held::SUBJECTS];
    azos_decision::hold_noted(&mut top, 7);
    azos_decision::hold_noted(&mut top, 8);
    assert!(top.iter().all(|t| t.1 == u32::MAX), "{top:?}");
    assert!(top.iter().any(|t| t.0 == 8), "{top:?}");
}

/// The refused e-stop clear, the device held in its safe state, the missed
/// effect deadline and the safety-line operation are copied, in the safety
/// class, whatever their verdict.
///
/// **Canary.** `canary-no-security-copy`: nothing is copied.
#[test]
fn seclog_the_safety_refusals_are_copied_in_the_safety_class() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    clock();
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let from = head();
    for (i, rule) in [Rule::EstopRelease, Rule::SafeState, Rule::EffectDeadline, Rule::SafetyLine].into_iter().enumerate() {
        azos_decision::record(rule, Verdict::Refuse, 50_000 + i as u32, [1, 2, 3]);
        assert_eq!(rule.security_class(0), Some(SecClass::Safety));
    }
    let (ev, _) = events(from);
    for (i, rule) in [Rule::EstopRelease, Rule::SafeState, Rule::EffectDeadline, Rule::SafetyLine].into_iter().enumerate() {
        assert!(ev.contains(&(SecClass::Safety as u8, rule as u8, Verdict::Refuse as u8, 50_000 + i as u32)), "{rule:?} not sealed: {ev:?}");
    }
}

/// Safety refusals from many tasks share a class of their own: they neither
/// spend the whole's tokens (the other classes keep their reserve) nor let one
/// task take the class.
///
/// **Canary.** `canary-global-security-bucket`: the flood spends the whole's tokens.
#[test]
fn seclog_a_flood_of_safety_refusals_leaves_the_other_classes_their_reserve() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    clock();
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let from = head();
    for i in 0..200u32 {
        azos_decision::record(Rule::SafetyLine, Verdict::Refuse, 51_000 + i, [0, 0, 0]);
    }
    for _ in 0..(4 * azos_limits::SEC_LOG_PER_S as u32) {
        azos_decision::record(Rule::EstopRelease, Verdict::Refuse, 52_000, [0, 0, 0]);
    }
    azos_decision::record(Rule::UsbAuthorize, Verdict::Admit, 52_001, [0, 0, 0]);
    let (ev, _) = events(from);
    assert!(ev.contains(&(SecClass::Usb as u8, Rule::UsbAuthorize as u8, Verdict::Admit as u8, 52_001)), "the reserve was spent: {ev:?}");
    let mine = ev.iter().filter(|e| e.0 == SecClass::Safety as u8 && e.3 == 52_000).count();
    assert!(mine <= azos_limits::SEC_LOG_PER_S as usize / 4, "{mine} records copied for one task");
}

/// The substrate's security ring as the decision server reads it.
struct SecRing;

impl azos_decisions::SecRing for SecRing {
    fn each(&self, f: &mut dyn FnMut(u64, u16, &[u8])) {
        let ring = azos_records::reader(azos_records::SOURCE_SECURITY).expect("a security ring: SEC_LOG on");
        let (mut c, mut env, mut p) = (ring.oldest(), azos_records::record::Envelope::default(), [0u8; azos_seclog::PAYLOAD]);
        while ring.read(&mut c, &mut env, &mut p) == azos_records::record::Read::Record {
            f(env.seq, env.kind, &p[..env.len as usize]);
        }
    }
}

/// What the kernel's sealer publishes after a pass: a seal through `through`.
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

/// A refused capture's copy in the substrate's own ring: not sealed until a
/// seal past it is published, then sealed by that seal; a placement next to
/// it is never carried.
#[test]
fn sealmark_ring_a_refused_capture_is_sealed_by_the_next_seal() {
    use azos_decisions::{mark, Mark};
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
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

/// A region of the build's own layout, attached once for the process: the
/// kernel's handover, at a page boundary as the kernel's object is. Its base
/// and length.
fn attached() -> (usize, usize) {
    static REGION: std::sync::OnceLock<(usize, usize)> = std::sync::OnceLock::new();
    *REGION.get_or_init(|| {
        let page = azos_records::PAGE_BYTES;
        let bytes = azos_records::REGION_BYTES.next_multiple_of(page);
        let mem: &'static mut [u8] = Box::leak(vec![0u8; bytes + page].into_boxed_slice());
        let base = (mem.as_mut_ptr() as usize).next_multiple_of(page) as *mut u8;
        // SAFETY: zeroed, page-aligned, `bytes` long inside a leaked buffer
        // used by nothing else; the caller holds `ONE`, so no record is being
        // stored meanwhile.
        assert!(unsafe { azos_records::attach(base, bytes, 1000) }.is_some(), "the build keeps a record region");
        (base as usize, bytes)
    })
}

/// The security ring of a region a reader mapped, read the way the decision
/// server reads it.
struct Mapped(azos_records::record::Region);

impl azos_decisions::SecRing for Mapped {
    fn each(&self, f: &mut dyn FnMut(u64, u16, &[u8])) {
        let ring = self.0.ring_of(azos_records::SOURCE_SECURITY).expect("the region's security ring");
        let (mut c, mut env, mut p) = (ring.oldest(), azos_records::record::Envelope::default(), [0u8; azos_seclog::PAYLOAD]);
        while ring.read(&mut c, &mut env, &mut p) == azos_records::record::Read::Record {
            f(env.seq, env.kind, &p[..env.len as usize]);
        }
    }
}

/// **The security ring alone** (Kconfig `DECISD_SEAL_MARK`, what `klog.sec`
/// grants): the region's last pages, page-aligned, open as a region of that
/// one ring, and what the producers write into the whole region shows there,
/// enough to mark a refused capture sealed. Off: the region keeps its packed
/// layout and has no segment. Run with SEC_LOG on, the option either way
/// (gate row `decisions(security segment)`).
///
/// **Canary** `canary-record-segment-unheaded`: the segment has no header of
/// its own, and does not open.
#[test]
fn segment_the_security_ring_alone_marks_a_sealed_decision() {
    use azos_decisions::{mark, Mark};
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    clock();
    assert!(azos_records::SECURITY, "run with SEC_LOG on");
    let page = azos_records::PAGE_BYTES;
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
    let at_seq = match mark(&Mapped(seg), &p) {
        Mark::Pending { at } => at,
        m => panic!("before its seal: {m:?}"),
    };
    publish_seal(9, head());
    assert_eq!(mark(&Mapped(seg), &p), Mark::Sealed { at: at_seq, seal: 9, backend: azos_seclog::Backend::Forward as u8, hardware: false });
    assert_eq!(mark(&Mapped(whole), &p), mark(&Mapped(seg), &p), "the same ring through either object");
}

/// The bytes of the shared region's rings packed back to back.
fn packed_bytes() -> usize {
    azos_records::record::Layout::flat(azos_records::RINGS).bytes()
}

/// The lineage these tests' kernel answers: task `t` was created by task
/// `t + 1000` and is in the Domain of key `t | 0x0003_0000`.
fn lineage(tid: u32) -> (u32, u32) {
    (tid + 1000, tid | 0x0003_0000)
}

/// The events from `from`, whole.
fn whole(from: u64) -> Vec<Event> {
    let ring = azos_records::reader(azos_records::SOURCE_SECURITY).expect("a security ring: SEC_LOG on");
    let (mut c, mut env, mut p) = (from, azos_records::record::Envelope::default(), [0u8; azos_seclog::PAYLOAD]);
    let mut v = Vec::new();
    while ring.read(&mut c, &mut env, &mut p) == azos_records::record::Read::Record {
        if env.kind == kind::EVENT {
            v.push(Event::decode(&p).unwrap());
        }
    }
    v
}

/// An event about a task carries the task that created it and its Domain
/// key, and says whether its class is high value.
///
/// **Canaries.** `canary-no-security-copy`: nothing is copied;
/// `canary-lineage-unwritten`: the lineage is 0.
#[test]
fn seclog_a_tasks_event_names_its_parent_and_domain() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    clock();
    azos_decision::set_lineage(lineage);
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let from = head();
    azos_decision::record(Rule::CamCapture, Verdict::Admit, 61, [0, 0, 0]);
    azos_decision::record(Rule::CapDenial, Verdict::Refuse, 62, [0, 0, 0]);
    let ev = whole(from);
    let of = |s: u32| ev.iter().find(|e| e.subject == s).copied().unwrap_or_else(|| panic!("no event of {s}: {ev:?}"));
    let (cam, denial) = (of(61), of(62));
    assert_eq!((cam.parent, cam.domain), (1061, 0x0003_003d));
    assert_eq!((denial.parent, denial.domain), (1062, 0x0003_003e));
    assert_eq!((cam.flags, denial.flags), (azos_seclog::EVENT_HIGH_VALUE, 0));
}

/// An event whose subject is not a task (a USB port, a boot stage) carries
/// no lineage, whatever task has that number.
///
/// **Canaries.** `canary-no-security-copy`: nothing is copied;
/// `canary-lineage-any-subject`: the port is looked up as a task.
#[test]
fn seclog_an_event_about_no_task_has_no_lineage() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    clock();
    azos_decision::set_lineage(lineage);
    TIME.store(TIME.load(Ordering::Relaxed) + 10_000, Ordering::Relaxed);
    let from = head();
    azos_decision::record(Rule::UsbAuthorize, Verdict::Admit, 3, [0, 0, 0]);
    let ev = whole(from);
    let usb = ev.iter().find(|e| e.subject == 3).copied().unwrap_or_else(|| panic!("no usb event: {ev:?}"));
    assert_eq!((usb.parent, usb.domain), (0, 0));
}

/// The images from `from`.
fn images(from: u64) -> Vec<azos_seclog::Image> {
    let ring = azos_records::reader(azos_records::SOURCE_SECURITY).expect("a security ring: SEC_LOG on");
    let (mut c, mut env, mut p) = (from, azos_records::record::Envelope::default(), [0u8; azos_seclog::PAYLOAD]);
    let mut v = Vec::new();
    while ring.read(&mut c, &mut env, &mut p) == azos_records::record::Read::Record {
        if env.kind == kind::IMAGE {
            v.push(azos_seclog::Image::decode(&p[..env.len as usize]).unwrap());
        }
    }
    v
}

/// An admitted image's full digest is recorded once a boot (Kconfig
/// `SEC_LOG_IMAGE`), and again only once more images than the boot
/// remembers have come since.
///
/// **Canary.** `canary-image-every-exec`: a record at every exec.
#[test]
fn seclog_an_image_is_recorded_once_a_boot() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    clock();
    assert!(azos_limits::SEC_LOG_IMAGE, "run with SEC_LOG_IMAGE on");
    let from = head();
    let (digest, package) = ([0xa5u8; 32], [0x5au8; 32]);
    for _ in 0..3 {
        azos_decision::image_admitted(&digest, 2, || (package, 7));
    }
    let want = azos_seclog::Image { digest, package, basis: 2, topology_row_id: 7 };
    assert_eq!(images(from), vec![want]);
    let seen = azos_limits::SEC_LOG_IMAGE_SEEN as u8;
    for i in 0..seen {
        azos_decision::image_admitted(&[i; 32], 1, || ([0; 32], 0));
    }
    azos_decision::image_admitted(&digest, 2, || (package, 7));
    let all = images(from);
    assert_eq!((all.len(), all.last()), (2 + seen as usize, Some(&want)), "a digest that fell out is written again");
}

/// Kconfig `SEC_LOG_IMAGE` off: an admitted exec writes no image record (its
/// event keeps the digest prefix). Run with SEC_LOG on and SEC_LOG_IMAGE off
/// (the gate row `decisions(seclog)`'s second configuration).
///
/// **Canary.** `canary-image-ignores-option`: the record is written anyway.
#[test]
fn imageoff_no_image_is_recorded_without_its_option() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    clock();
    assert!(azos_records::SECURITY && !azos_limits::SEC_LOG_IMAGE, "run with SEC_LOG on and SEC_LOG_IMAGE off");
    let from = head();
    azos_decision::image_admitted(&[0xc3; 32], 1, || ([0; 32], 0));
    assert_eq!(images(from), vec![]);
}
