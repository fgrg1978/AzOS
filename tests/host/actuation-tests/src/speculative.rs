// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host-side tests for the dry run and the speculative chain (innovation R6):
//! `effect_gate::dry_run` and `effect_spec.rs` over the real gate, the real
//! flight recorder and the real decision journal.
//!
//! The properties and the test that holds each:
//!
//! * a dry run gives exactly the receipt the real call gets, and changes
//!   nothing, over 1000 random cases of every input the admission reads:
//!   `a_dry_run_gives_the_receipt_the_real_call_gets_and_changes_nothing`;
//! * a chain of 100 held calls queues no effect record and writes no device;
//!   its commit issues all 100, in order, each with its record:
//!   `a_hundred_held_effects_leave_nothing_until_commit_then_issue_in_order`;
//! * a world that changed between hold and commit refuses at commit with a
//!   receipt, and the chain ends there:
//!   `a_tightened_envelope_or_a_latched_stop_refuses_a_held_effect_at_commit`;
//! * a stop is never held: `a_stop_is_never_held_and_is_always_admitted`;
//! * the chain's limit refuses the next hold and keeps what is held:
//!   `the_limit_refuses_the_next_hold_and_keeps_the_chain`;
//! * a chain past its deadline is dropped with a record, by the watchdog's
//!   pass and by a late commit: `a_chain_past_its_deadline_is_dropped_with_a_record`.
//!
//! **Canaries** (host gate rows, each with the test it must turn red):
//! `dry-run-skips-judge-canary` the first test; `dry-run-records-canary` the
//! second (it also reddens the first); `spec-commit-trusts-hold-canary` the
//! third; `spec-hold-safe-canary` the fourth; `spec-limit-canary` the fifth;
//! `spec-no-abort-canary` the sixth.

use crate::effect_gate::{self, Class, Effect, Timing, Why, KIND_CLOCK, KIND_CONFIG_WRITE, KIND_MOTOR, KIND_NET_EGRESS, KIND_OTA_APPLY, KIND_RT_TIME, KIND_STORAGE_DELETE};
use crate::effect_spec::{self, HoldError, Replay, HELD_MAX, WINDOW_MS};
use crate::logger::*;
use crate::safe_state;
use crate::tests::fresh;
use azos_decision::{Rule, Verdict};
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use std::sync::Mutex;

const MS: u64 = 10_000;
const T0: u64 = 1_000_000_000;
const OP_COAST: u8 = 1;
const AGENT: u32 = 1 << 3;

/// The meet of the data's provenance and the Domain's row level, set per case.
static MEET: AtomicU8 = AtomicU8::new(0);
static ROW: AtomicU8 = AtomicU8::new(0);

fn probe(_tid: u32) -> (u32, u8) {
    let m = MEET.load(Ordering::SeqCst);
    (if m != 0 { AGENT } else { 0 }, m)
}

fn row_probe(_tid: u32, _kind: u8) -> u8 {
    ROW.load(Ordering::SeqCst)
}

fn drive(subject: u16, _op: u8) -> bool {
    let _ = subject;
    true
}

/// The scene: probes installed, a driver registered so a watch can be armed,
/// the clock set, nothing held, no chain.
fn scene() -> Scene {
    effect_gate::set_provenance_probe(probe);
    effect_gate::set_envelope_probe(row_probe);
    MEET.store(0, Ordering::SeqCst);
    ROW.store(0, Ordering::SeqCst);
    safe_state::register(KIND_MOTOR, drive, drive, |_| true);
    safe_state::clear_holds_for_test();
    effect_spec::clear_for_test();
    beh_test_drivers::clint::set_test_time(T0);
    Scene
}

/// Puts the probes' answers back to "nothing restricts" and forgets the chains,
/// panic or not: the probes are process state the other tests of the suite see.
struct Scene;

impl Drop for Scene {
    fn drop(&mut self) {
        MEET.store(0, Ordering::SeqCst);
        ROW.store(0, Ordering::SeqCst);
        effect_gate::clear_envelope_probe_for_test();
        beh_test_drivers::clint::clear_test_time();
        effect_spec::clear_for_test();
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn timing(deadline_ns: u64, placement_ns: u64, safe_op: u8) -> Timing {
    Timing { deadline_ns, placement_ns, commit_ns: 500_000, safe_op, compensate_op: 0 }
}

fn wheel(subject: u16, class: Class, tag: u32, duty: u32) -> Effect {
    Effect { kind: KIND_MOTOR, class, subject, tid: 77, a0: tag, a1: duty }
}

/// Queue effects until the ring refuses one, under no restriction.
fn fill_ring(subject: u16) {
    let meet = MEET.swap(0, Ordering::SeqCst);
    let mut tag = 0;
    while effect_gate::issue(&wheel(subject, Class::Reversible, tag, 10), &Timing::NONE, || ((), true)).is_ok() {
        tag += 1;
    }
    MEET.store(meet, Ordering::SeqCst);
}

fn drain() {
    logger_flusher_pass();
}

/// Effect records on the durable medium, in order.
fn effect_records() -> Vec<Effect> {
    let mut out = Vec::new();
    for f in crate::medium::durable() {
        for rec in f.get(LOG_FILE_HEADER_BYTES..).unwrap_or(&[]).chunks_exact(LOG_RECORD_SIZE) {
            let r = LogRecord::decode(rec.try_into().unwrap());
            if r.kind == LOG_EVT_ACTUATOR_CMD && r.flags == LOG_FLAG_EFFECT {
                out.push(Effect::from_payload(&r.payload).expect("a known class"));
            }
        }
    }
    out
}

fn random_effect(rng: &mut Rng) -> (Effect, Timing) {
    const KINDS: [u8; 7] =
        [KIND_MOTOR, KIND_MOTOR, KIND_STORAGE_DELETE, KIND_NET_EGRESS, KIND_CONFIG_WRITE, KIND_OTA_APPLY, KIND_RT_TIME];
    let kind = if rng.below(12) == 0 { KIND_CLOCK } else { KINDS[rng.below(KINDS.len() as u64) as usize] };
    let class = if rng.below(5) == 0 { Class::Safe } else { Class::Reversible };
    // Wheel 1 is the held device of the scene, wheel 2 a free one.
    let subject = if kind == KIND_MOTOR { 1 + rng.below(2) as u16 } else { rng.below(5) as u16 };
    let e = Effect {
        kind,
        class,
        subject,
        tid: 100 + rng.below(4) as u32,
        a0: rng.below(2_000_000) as u32,
        a1: if kind == KIND_MOTOR { rng.below(101) as u32 } else { rng.below(6) as u32 },
    };
    let t = match rng.below(4) {
        0 => Timing::NONE,
        1 => timing(2_000_000, 200_000, OP_COAST),
        2 => timing(2_000_000, 3_000_000, OP_COAST),
        _ => timing(2_000_000, 200_000, 0),
    };
    (e, t)
}

/// Make wheel 1 held in its safe state: an op that overruns its deadline.
fn hold_wheel_1() {
    beh_test_drivers::clint::set_test_time(T0);
    effect_gate::issue(&wheel(1, Class::Reversible, 0, 10), &timing(2_000_000, 200_000, OP_COAST), || {
        beh_test_drivers::clint::set_test_time(T0 + 5 * MS);
        ((), true)
    })
    .expect("admitted");
    assert!(safe_state::held(KIND_MOTOR, 1));
}

/// **The property.** For 1000 random effects under random meets, rows, held
/// devices, full queues and full watch tables: the dry run changes nothing
/// (no record queued, no watch armed, no decision record), and its receipt
/// is the real call's, the decision record's rule, verdict and numbers for a
/// refusal, an admission for an effect that goes through.
///
/// **Canaries.** `dry-run-skips-judge-canary`: the admission rules are
/// skipped, a refusal reads as an admission. `dry-run-records-canary`: the
/// dry run queues the record, so the ring grows.
#[test]
fn a_dry_run_gives_the_receipt_the_real_call_gets_and_changes_nothing() {
    let _g = fresh();
    let _scene = scene();
    hold_wheel_1();
    let mut rng = Rng(0x5eed_0006_d47a_11);
    let (mut refused, mut admitted, mut why_seen) = (0u32, 0u32, [false; 8]);
    for case in 0..1000 {
        MEET.store(rng.below(4) as u8, Ordering::SeqCst);
        ROW.store(rng.below(4) as u8, Ordering::SeqCst);
        let full_ring = rng.below(5) == 0;
        let full_watch = rng.below(6) == 0;
        if full_ring {
            fill_ring(9);
        }
        let tickets: Vec<_> = if full_watch {
            (0..8).filter_map(|_| safe_state::arm(&wheel(10, Class::Reversible, 0, 0), 5_000_000, OP_COAST)).collect()
        } else {
            Vec::new()
        };
        let (e, t) = random_effect(&mut rng);

        let (ring, decisions, watching) = (logger_ring_len(), azos_decision::total(), safe_state::watching());
        let dry = effect_gate::dry_run(&e, &t);
        assert_eq!(logger_ring_len(), ring, "case {case}: the dry run queued a record");
        assert_eq!(azos_decision::total(), decisions, "case {case}: the dry run wrote a decision record");
        assert_eq!(safe_state::watching(), watching, "case {case}: the dry run armed a watch");

        let ran = AtomicU32::new(0);
        let real = effect_gate::issue(&e, &t, || {
            ran.fetch_add(1, Ordering::SeqCst);
            ((), true)
        });
        match real {
            Err(r) => {
                refused += 1;
                why_seen[r.why as usize] = true;
                assert_eq!(ran.load(Ordering::SeqCst), 0, "case {case}: a refused effect reached the device");
                let rec = azos_decision::lookup(r.receipt).expect("the receipt is a decision record");
                assert_eq!(dry.verdict, Verdict::Refuse, "case {case}: {e:?} {t:?}: the dry run admitted what the real call refused ({:?})", r.why);
                assert_eq!(
                    (dry.rule as u8, dry.verdict as u8, dry.numbers, dry.why),
                    (rec.rule, rec.verdict, rec.n, Some(r.why)),
                    "case {case}: {e:?} {t:?}: the receipts differ"
                );
            }
            Ok(()) => {
                admitted += 1;
                assert_eq!(ran.load(Ordering::SeqCst), 1, "case {case}: an admitted effect did not run");
                assert_eq!(dry.verdict, Verdict::Admit, "case {case}: {e:?} {t:?}: the dry run refused what the real call admitted ({dry:?})");
                assert_eq!(dry.why, None);
            }
        }
        for k in tickets {
            safe_state::cancel(k);
        }
        if full_ring || logger_ring_len() > 50 {
            drain();
        }
    }
    // The generator reached every reason a gate refuses for, and both verdicts.
    assert!(refused > 100 && admitted > 100, "refused {refused}, admitted {admitted}");
    for why in [Why::RingFull, Why::Deadline, Why::Held, Why::NoWatch, Why::Provenance, Why::Envelope] {
        assert!(why_seen[why as usize], "the random cases never produced {why:?}");
    }
}

/// **100 held effects.** Holding queues no effect record and writes no device;
/// the commit issues every one, in order, each with its record.
///
/// **Canary** `dry-run-records-canary`: the admission a hold runs queues a
/// record, so the first assertions go red.
#[test]
fn a_hundred_held_effects_leave_nothing_until_commit_then_issue_in_order() {
    let _g = fresh();
    let _scene = scene();
    assert!(HELD_MAX >= 100, "the suite's chain length holds 100");
    let writes = Mutex::new(Vec::new());
    let ring = logger_ring_len();
    let base = azos_decision::total();
    for i in 0..100u32 {
        let n = effect_spec::hold(1, &wheel(5, Class::Reversible, i, 20), &Timing::NONE, T0).expect("held");
        assert_eq!(n, i as usize + 1);
    }
    assert_eq!(logger_ring_len(), ring, "a hold queued an effect record");
    drain();
    assert!(effect_records().is_empty(), "a hold reached the medium");
    assert!(writes.lock().unwrap().is_empty(), "a hold wrote a device");
    let holds = azos_decision::total() - base;
    assert_eq!(holds, 100, "one decision record per hold");

    let report = effect_spec::commit(1, T0 + MS, |e, t| match effect_gate::issue(e, t, || {
        writes.lock().unwrap().push(e.a0);
        ((), true)
    }) {
        Ok(()) => Replay::Issued,
        Err(r) => Replay::Refused(r.receipt),
    });
    assert_eq!((report.issued, report.dropped, report.stopped, report.expired), (100, 0, None, false));
    assert_eq!(*writes.lock().unwrap(), (0..100).collect::<Vec<u32>>(), "the device saw them out of order");
    assert_eq!(logger_ring_len(), ring + 100);
    drain();
    let tags: Vec<u32> = effect_records().iter().map(|e| e.a0).collect();
    assert_eq!(tags, (0..100).collect::<Vec<u32>>(), "the records are not in the order of the chain");
    assert_eq!(effect_spec::held_count(1), 0);
}

/// **The world changed.** Held under a `full` envelope, the effects meet a
/// tightened one at commit: the gate refuses the first, the receipt is its
/// decision record, nothing reaches the device, the rest is dropped. A halted
/// machine (a latched stop) refuses the step with a `speculative` record of
/// its own.
///
/// **Canary** `spec-commit-trusts-hold-canary`: the commit counts a refused
/// step as issued.
#[test]
fn a_tightened_envelope_or_a_latched_stop_refuses_a_held_effect_at_commit() {
    let _g = fresh();
    let _scene = scene();
    for i in 0..3 {
        effect_spec::hold(2, &wheel(6, Class::Reversible, i, 80), &Timing::NONE, T0).expect("held at 80 %");
    }
    // The data behind the effects now carries the agent's slow envelope (30 %).
    MEET.store(2, Ordering::SeqCst);
    let writes = AtomicU32::new(0);
    let step = |e: &Effect, t: &Timing| match effect_gate::issue(e, t, || {
        writes.fetch_add(1, Ordering::SeqCst);
        ((), true)
    }) {
        Ok(()) => Replay::Issued,
        Err(r) => Replay::Refused(r.receipt),
    };
    let report = effect_spec::commit(2, T0 + MS, step);
    assert_eq!((report.issued, report.dropped, report.expired), (0, 2, false));
    let (at, receipt) = report.stopped.expect("the chain stopped at the refused step");
    assert_eq!(at, 0);
    let rec = azos_decision::lookup(receipt).expect("the receipt is a decision record");
    assert_eq!((rec.rule, rec.verdict), (Rule::ProvenanceMeet as u8, Verdict::Refuse as u8));
    assert_eq!(writes.load(Ordering::SeqCst), 0, "a refused step reached the device");
    assert_eq!(effect_spec::held_count(2), 0, "the rest of the chain was kept");

    // A stop latched after the hold: the host's replay says halted.
    MEET.store(0, Ordering::SeqCst);
    for i in 0..2 {
        effect_spec::hold(2, &wheel(6, Class::Reversible, i, 50), &Timing::NONE, T0).expect("held");
    }
    let report = effect_spec::commit(2, T0 + MS, |_, _| Replay::Halted);
    assert_eq!((report.issued, report.dropped), (0, 1));
    let (at, id) = report.stopped.expect("refused");
    assert_eq!(at, 0);
    let rec = azos_decision::lookup(id).expect("a receipt");
    assert_eq!((rec.rule, rec.verdict, rec.n[0]), (Rule::Speculative as u8, Verdict::Refuse as u8, effect_spec::PHASE_HALTED));
}

/// **A stop is never held.** `hold` sends it back to be issued now, with an
/// empty chain, a full chain and an envelope that refuses everything else; the
/// dry run admits it under every restriction.
///
/// **Canary** `spec-hold-safe-canary`: the stop is parked in the chain.
#[test]
fn a_stop_is_never_held_and_is_always_admitted() {
    let _g = fresh();
    let _scene = scene();
    hold_wheel_1();
    MEET.store(3, Ordering::SeqCst);
    ROW.store(3, Ordering::SeqCst);
    fill_ring(9);
    let stop = wheel(1, Class::Safe, 0, 0);
    assert_eq!(effect_spec::hold(3, &stop, &Timing::NONE, T0), Err(HoldError::Straight));
    assert_eq!(effect_spec::held_count(3), 0, "a stop was parked");
    let dry = effect_gate::dry_run(&stop, &Timing::NONE);
    assert_eq!((dry.verdict, dry.why), (Verdict::Admit, None));
    // And the same stop through the real gate goes.
    let ran = AtomicU32::new(0);
    effect_gate::issue(&stop, &Timing::NONE, || { ran.fetch_add(1, Ordering::SeqCst); ((), true) }).expect("never refused");
    assert_eq!(ran.load(Ordering::SeqCst), 1);
    // A reversible effect is refused for the same world, so the restriction was live.
    let go = wheel(2, Class::Reversible, 1, 90);
    assert_eq!(effect_gate::dry_run(&go, &Timing::NONE).verdict, Verdict::Refuse);
    assert!(matches!(effect_spec::hold(3, &go, &Timing::NONE, T0), Err(HoldError::Refused { .. })));
}

/// **The limit.** The hold after the last free place is refused with a
/// `speculative` record, the chain keeps what it held, in order; a Domain that
/// finds no chain free is refused too.
///
/// **Canary** `spec-limit-canary`: the limit is not enforced (the last place
/// is overwritten).
#[test]
fn the_limit_refuses_the_next_hold_and_keeps_the_chain() {
    let _g = fresh();
    let _scene = scene();
    for i in 0..HELD_MAX as u32 {
        effect_spec::hold(4, &wheel(7, Class::Reversible, i, 20), &Timing::NONE, T0).expect("under the limit");
    }
    let Err(HoldError::Full { id }) = effect_spec::hold(4, &wheel(7, Class::Reversible, 9999, 20), &Timing::NONE, T0) else {
        panic!("a hold past the limit was kept")
    };
    let rec = azos_decision::lookup(id).expect("a receipt");
    assert_eq!((rec.rule, rec.verdict, rec.n[0], rec.n[2]), (Rule::Speculative as u8, Verdict::Refuse as u8, effect_spec::PHASE_LIMIT, HELD_MAX as u64));
    assert_eq!(effect_spec::held_count(4), HELD_MAX);
    let mut tags = Vec::new();
    effect_spec::commit(4, T0 + MS, |e, _| {
        tags.push(e.a0);
        Replay::Issued
    });
    assert_eq!(tags, (0..HELD_MAX as u32).collect::<Vec<_>>(), "the chain lost or reordered an effect");

    // Domains: DOMAINS chains at once, the next Domain is refused.
    for d in 0..effect_spec::DOMAINS as u32 {
        effect_spec::hold(10 + d, &wheel(7, Class::Reversible, 1, 20), &Timing::NONE, T0).expect("a free chain");
    }
    let extra = effect_spec::hold(10 + effect_spec::DOMAINS as u32, &wheel(7, Class::Reversible, 1, 20), &Timing::NONE, T0);
    assert!(matches!(extra, Err(HoldError::Full { .. })), "a Domain past the table was given a chain");
}

/// **The deadline.** A chain held for `EFFECT_SPEC_WINDOW_MS` is dropped by the
/// watchdog's pass with a record; one that was not swept is refused when
/// committed late, and nothing is issued.
///
/// **Canary** `spec-no-abort-canary`: the pass drops nothing.
#[test]
fn a_chain_past_its_deadline_is_dropped_with_a_record() {
    let _g = fresh();
    let _scene = scene();
    let base = azos_decision::total();
    for i in 0..3 {
        effect_spec::hold(5, &wheel(8, Class::Reversible, i, 20), &Timing::NONE, T0).expect("held");
    }
    assert_eq!(effect_spec::sweep(T0 + (WINDOW_MS - 1) * MS), 0, "a chain inside its window was dropped");
    assert_eq!(effect_spec::held_count(5), 3);
    assert_eq!(effect_spec::sweep(T0 + (WINDOW_MS + 1) * MS), 1);
    assert_eq!(effect_spec::held_count(5), 0, "the chain outlived its deadline");
    let mut dropped = Vec::new();
    azos_decision::for_each(|r| {
        if r.seq > base && r.rule == Rule::Speculative as u8 && r.n[0] == effect_spec::PHASE_DEADLINE {
            dropped.push(r.n[2]);
        }
    });
    assert_eq!(dropped, [3], "one record, naming the three it dropped");

    // A commit that comes after the deadline, with no pass between.
    for i in 0..2 {
        effect_spec::hold(5, &wheel(8, Class::Reversible, i, 20), &Timing::NONE, T0).expect("held");
    }
    let ran = AtomicU32::new(0);
    let report = effect_spec::commit(5, T0 + (WINDOW_MS + 1) * MS, |_, _| {
        ran.fetch_add(1, Ordering::SeqCst);
        Replay::Issued
    });
    assert!(report.expired);
    assert_eq!((report.issued, report.dropped, ran.load(Ordering::SeqCst)), (0, 2, 0));
    // An abort drops what is held and says how many.
    effect_spec::hold(5, &wheel(8, Class::Reversible, 1, 20), &Timing::NONE, T0).expect("held");
    assert_eq!(effect_spec::abort(5), 1);
    assert_eq!(effect_spec::abort(5), 0);
}

/// **A step the host denies has a receipt, and a late hold is not lost.** A
/// `Denied` step (the committer's capability, a gone holder) ends the chain
/// with a `speculative` record of phase 7. An effect held while a commit runs
/// is one more step of that commit, not silently dropped with the chain.
///
/// **Canary** `spec-commit-drops-late-canary`: the commit ends its chain
/// without looking again.
#[test]
fn a_denied_step_has_a_receipt_and_a_hold_during_a_commit_is_not_lost() {
    let _g = fresh();
    let _scene = scene();
    for i in 0..2 {
        effect_spec::hold(6, &wheel(8, Class::Reversible, i, 20), &Timing::NONE, T0).expect("held");
    }
    let report = effect_spec::commit(6, T0 + MS, |_, _| Replay::Denied);
    assert_eq!((report.issued, report.dropped), (0, 1));
    let (_, id) = report.stopped.expect("denied");
    let rec = azos_decision::lookup(id).expect("a receipt");
    assert_eq!((rec.rule, rec.verdict, rec.n[0]), (Rule::Speculative as u8, Verdict::Refuse as u8, effect_spec::PHASE_DENIED));

    effect_spec::hold(6, &wheel(8, Class::Reversible, 0, 20), &Timing::NONE, T0).expect("held");
    let mut seen = Vec::new();
    let report = effect_spec::commit(6, T0 + MS, |e, _| {
        seen.push(e.a0);
        if e.a0 == 0 {
            effect_spec::hold(6, &wheel(8, Class::Reversible, 1, 20), &Timing::NONE, T0).expect("held late");
        }
        Replay::Issued
    });
    assert_eq!(seen, [0, 1], "an effect held during the commit was lost");
    assert_eq!(report.issued, 2);
    assert_eq!(effect_spec::held_count(6), 0);
}
