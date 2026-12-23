// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel-hosted: the op is a direct call. Stalled means it does not come back. The model has the op advance the clock and run the pass, the same interleaving as the watchdog on another hart.
//! Ring-3: the driver is another task. The op blocks on the reply while the test runs one pass every 500 ms of test time. The kernel drives the device through `MockDevice::drive`, and the test checks the driver is never asked.
//! **Canaries** are mutations, run by hand and not shipped as features. Deleting the admission comparison in `issue` fails the first test. Making `sweep` skip `handle_miss` fails the kernel and ring-3 tests. Deleting the `compensate` call in `issue` fails the compensation test.

use crate::effect_gate::{self, Class, Effect, Timing, Why, KIND_MOTOR};
use crate::logger::*;
use crate::safe_state::{self, CAUSE_DEADLINE, CAUSE_HELD, COMP_NO_INVERSE, COMP_RAN, COMP_REFUSED, STATE_COMMANDED, STATE_SAFE};
use crate::tests::{effect, fresh};
use azos_decision::{Record, Rule, Verdict};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;

const MS: u64 = 10_000; // timer ticks per millisecond (the shim's 10 MHz)
const T0: u64 = 1_000_000_000;

const OP_COAST: u8 = 1;
const OP_STOP: u8 = 2;
const OP_UNSUPPORTED: u8 = 99;

static LOG: Mutex<Vec<(&'static str, u16, u8)>> = Mutex::new(Vec::new());
static DEVICE_SAFE: AtomicBool = AtomicBool::new(false);
static DRIVER_ASKED: AtomicU32 = AtomicU32::new(0);

fn mock_safe(subject: u16, op: u8) -> bool {
    LOG.lock().unwrap_or_else(|e| e.into_inner()).push(("safe", subject, op));
    if op == OP_UNSUPPORTED {
        return false;
    }
    DEVICE_SAFE.store(true, Ordering::SeqCst);
    true
}

fn mock_comp(subject: u16, op: u8) -> bool {
    LOG.lock().unwrap_or_else(|e| e.into_inner()).push(("comp", subject, op));
    op != OP_UNSUPPORTED
}

fn log() -> Vec<(&'static str, u16, u8)> {
    LOG.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn count(what: &str) -> usize {
    log().iter().filter(|(w, _, _)| *w == what).count()
}

struct Scene;

impl Scene {
    fn new() -> Scene {
        LOG.lock().unwrap_or_else(|e| e.into_inner()).clear();
        DEVICE_SAFE.store(false, Ordering::SeqCst);
        DRIVER_ASKED.store(0, Ordering::SeqCst);
        safe_state::register(KIND_MOTOR, mock_safe, mock_comp, |_| true);
        beh_test_drivers::clint::set_test_time(T0);
        safe_state::clear_holds_for_test();
        assert_eq!(safe_state::watching(), 0, "an earlier test left a watch armed");
        Scene
    }
}

impl Drop for Scene {
    fn drop(&mut self) {
        beh_test_drivers::clint::clear_test_time();
    }
}

fn at(t: u64) {
    beh_test_drivers::clint::set_test_time(t);
}

fn records(base: u64, rule: Rule) -> Vec<Record> {
    let mut out = Vec::new();
    azos_decision::for_each(|r| {
        if r.seq > base && r.rule == rule as u8 {
            out.push(*r);
        }
    });
    out
}

const EFFECT_WORD: u64 = (KIND_MOTOR as u64) << 8 | Class::Reversible as u64;
const DEVICE_ID: u32 = (KIND_MOTOR as u32) << 16 | 1;

fn kernel_timing() -> Timing {
    Timing { deadline_ns: 2_000_000, placement_ns: 200_000, commit_ns: 500_000, safe_op: OP_COAST, compensate_op: OP_STOP }
}

/// The same op on a ring-3 driver: its row's call budget is the placement.
fn ring3_timing() -> Timing {
    Timing { placement_ns: 800_000, ..kernel_timing() }
}

// REQ: SC-GATE-006
#[test]
fn an_unreachable_deadline_is_refused_with_a_receipt_and_nothing_is_issued() {
    let _g = fresh();
    let _s = Scene::new();
    let base = azos_decision::total();
    let queued = logger_ring_len();
    let ran = AtomicU32::new(0);
    let op = || { ran.fetch_add(1, Ordering::SeqCst); ((), true) };

    // 1.5 ms of placement and 1 ms to commit cannot meet 2 ms.
    let t = Timing { deadline_ns: 2_000_000, placement_ns: 1_500_000, commit_ns: 1_000_000, ..kernel_timing() };
    let r = effect_gate::issue(&effect(Class::Reversible, 1), &t, op);
    let Err(refusal) = r else { panic!("an unreachable deadline was admitted") };
    assert_eq!(refusal.why, Why::Deadline);
    assert_eq!(ran.load(Ordering::SeqCst), 0, "a refused effect reached the device");
    assert_eq!(logger_ring_len(), queued, "a refused effect left a record on the ring");
    assert_eq!(safe_state::watching(), 0, "a refused effect left a watch armed");
    let rec = azos_decision::lookup(refusal.receipt).expect("the receipt is a decision record");
    assert_eq!(rec.rule, Rule::EffectDeadline as u8);
    assert_eq!(rec.verdict, Verdict::Refuse as u8);
    assert_eq!((rec.subject, rec.n), (7, [EFFECT_WORD, 2_000_000, 2_500_000]));
    assert_eq!(records(base, Rule::EffectDeadline).len(), 1);

    let exact = Timing { deadline_ns: 1_700_000, placement_ns: 1_200_000, commit_ns: 500_000, ..kernel_timing() };
    effect_gate::issue(&effect(Class::Reversible, 2), &exact, op).expect("needed == deadline fits");
    let short = Timing { deadline_ns: 1_699_999, ..exact };
    assert!(effect_gate::issue(&effect(Class::Reversible, 3), &short, op).is_err());

    let none = Timing { deadline_ns: 0, commit_ns: u64::MAX, ..kernel_timing() };
    effect_gate::issue(&effect(Class::Reversible, 4), &none, op).expect("no deadline, no admission");

    effect_gate::issue(&effect(Class::Safe, 5), &t, op).expect("a stop is never refused");
    assert_eq!(ran.load(Ordering::SeqCst), 3);
    assert_eq!(safe_state::watching(), 0);
}

// REQ: SC-SAFE-001
#[test]
fn a_stalled_kernel_hosted_driver_reaches_its_safe_state_with_one_record() {
    let _g = fresh();
    let _s = Scene::new();
    let base = azos_decision::total();
    let t = kernel_timing();

    let mut swept = 0;
    let r = effect_gate::issue(&effect(Class::Reversible, 1), &t, || {
        // The call does not return. One tick past 2 ms, the pass on another hart finds the watch overdue.
        assert_eq!(safe_state::watching(), 1);
        at(T0 + 2 * MS + 1);
        swept = safe_state::sweep(T0 + 2 * MS + 1);
        assert!(DEVICE_SAFE.load(Ordering::SeqCst), "the pass did not reach the safe state");
        ((), true)
    });
    r.expect("the effect was admitted");
    assert_eq!(swept, 1);
    let recs = records(base, Rule::SafeState);
    assert_eq!(recs.len(), 1, "one miss, one record");
    assert_eq!(recs[0].verdict, Verdict::Admit as u8);
    assert_eq!((recs[0].subject, recs[0].n), (DEVICE_ID, [STATE_COMMANDED, STATE_SAFE, 7 << 8 | CAUSE_DEADLINE]));
    // Once from the pass, once when the stalled op returned and its write landed after.
    assert_eq!(log(), vec![("safe", 1, OP_COAST), ("safe", 1, OP_COAST)]);
    assert!(safe_state::held(KIND_MOTOR, 1));
    assert_eq!(safe_state::watching(), 0);

    // No pass ran. The caller finds its own watch overdue and drives after the op, one record.
    safe_state::clear_holds_for_test();
    LOG.lock().unwrap().clear();
    DEVICE_SAFE.store(false, Ordering::SeqCst);
    let base = azos_decision::total();
    effect_gate::issue(&effect(Class::Reversible, 2), &t, || {
        at(T0 + 10 * MS);
        assert!(!DEVICE_SAFE.load(Ordering::SeqCst), "driven before the op returned");
        ((), true)
    }).expect("admitted");
    assert!(DEVICE_SAFE.load(Ordering::SeqCst));
    assert_eq!(records(base, Rule::SafeState).len(), 1);
    assert_eq!(log(), vec![("safe", 1, OP_COAST)]);
}

#[test]
fn a_stalled_ring3_driver_reaches_its_safe_state_within_one_pass() {
    const PASS: u64 = 500 * MS;
    let t = ring3_timing();
    // The first pass after the deadline falls anywhere in a pass period.
    for phase_ms in [0u64, 1, 3, 77, 250, 499] {
        let _g = fresh();
        let _s = Scene::new();
        let base = azos_decision::total();
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let e = effect(Class::Reversible, 9);
        let worker = std::thread::spawn(move || {
            // No driver reply until the test sends one.
            effect_gate::issue(&e, &t, || { started_tx.send(()).unwrap(); rx.recv().unwrap(); ((), true) })
        });
        // The watch is armed only once the op runs. `watching()` is also set while the slot is still CLAIMED, and a pass then skips it.
        started_rx.recv().unwrap();
        assert_eq!(safe_state::watching(), 1);

        let mut reached: Option<u64> = None;
        let mut now = T0;
        let mut next_pass = T0 + phase_ms * MS + 1;
        while reached.is_none() && now < T0 + 2 * PASS {
            now = next_pass;
            at(now);
            safe_state::sweep(now);
            if DEVICE_SAFE.load(Ordering::SeqCst) {
                reached = Some(now);
            }
            next_pass += PASS;
        }
        let reached = reached.expect("a stalled driver never reached the safe state");
        let deadline = T0 + t.deadline_ns / 100; // ns to 100 ns ticks
        assert!(reached > deadline, "driven before the deadline (phase {phase_ms})");
        assert!(reached <= deadline + PASS, "phase {phase_ms}: reached {} ticks after the deadline, one pass is {PASS}", reached - deadline);
        assert_eq!(DRIVER_ASKED.load(Ordering::SeqCst), 0, "the stalled driver was asked to stop itself");
        assert_eq!(records(base, Rule::SafeState).len(), 1);
        safe_state::sweep(now + PASS);
        safe_state::sweep(now + 2 * PASS);
        assert_eq!(records(base, Rule::SafeState).len(), 1, "a later pass recorded the same miss again");
        assert_eq!(count("safe"), 1);

        // The late reply drives the device once more and records nothing.
        tx.send(()).unwrap();
        worker.join().unwrap().expect("admitted");
        assert_eq!(records(base, Rule::SafeState).len(), 1);
        assert_eq!(count("safe"), 2);
        assert_eq!(safe_state::watching(), 0);
    }
}

#[test]
fn an_effect_that_commits_in_time_leaves_no_trace() {
    let _g = fresh();
    let _s = Scene::new();
    let base = azos_decision::total();
    effect_gate::issue(&effect(Class::Reversible, 1), &kernel_timing(), || {
        assert_eq!(safe_state::watching(), 1);
        at(T0 + 2 * MS); // exactly the deadline is still in time
        ((), true)
    }).expect("admitted");
    assert_eq!(safe_state::watching(), 0);
    assert_eq!(safe_state::sweep(T0 + 100 * MS), 0, "a completed watch was swept");
    assert!(!safe_state::held(KIND_MOTOR, 1));
    assert!(log().is_empty());
    assert!(records(base, Rule::SafeState).is_empty());
    assert!(records(base, Rule::Compensation).is_empty());
}

// REQ: SC-SAFE-001
#[test]
fn a_missed_deadline_is_handled_by_exactly_one_party() {
    let _g = fresh();
    let _s = Scene::new();
    let stop = AtomicBool::new(false);
    let t = kernel_timing();
    let mut total_records = 0;
    /// Stops the pass thread on the way out, panic included. Otherwise the scope waits for it forever.
    struct Stop<'a>(&'a AtomicBool);
    impl Drop for Stop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    std::thread::scope(|sc| {
        let _stop = Stop(&stop);
        sc.spawn(|| {
            while !stop.load(Ordering::SeqCst) {
                safe_state::sweep(T0 + 10 * MS);
            }
        });
        for i in 0..300u32 {
            safe_state::clear_holds_for_test();
            at(T0);
            let base = azos_decision::total();
            effect_gate::issue(&effect(Class::Reversible, i), &t, || {
                // Overdue, with the pass spinning on the other thread.
                at(T0 + 10 * MS);
                std::thread::yield_now();
                ((), true)
            }).expect("admitted");
            // The pass can still be writing its record. The slot stays busy until that finishes.
            while safe_state::watching() != 0 {
                std::thread::yield_now();
            }
            let n = records(base, Rule::SafeState).len();
            assert_eq!(n, 1, "iteration {i}: {n} records for one missed effect");
            total_records += n;
            // Each committed effect record stays queued until the flusher takes it.
            logger_flusher_pass();
        }
    });
    assert_eq!(total_records, 300);
}

// REQ: SC-GATE-007
#[test]
fn a_held_device_takes_stops_only_and_a_stop_does_not_release_it() {
    let _g = fresh();
    let _s = Scene::new();
    let t = kernel_timing();
    effect_gate::issue(&effect(Class::Reversible, 1), &t, || { at(T0 + 5 * MS); ((), true) }).unwrap();
    assert!(safe_state::held(KIND_MOTOR, 1));
    assert!(!safe_state::held(KIND_MOTOR, 0), "another wheel is held too");

    at(T0);
    let base = azos_decision::total();
    let queued = logger_ring_len();
    let r = effect_gate::issue(&effect(Class::Reversible, 2), &t, || -> ((), bool) { panic!("a held device was commanded") });
    let Err(refusal) = r else { panic!("a held device took a motion op") };
    assert_eq!(refusal.why, Why::Held);
    let rec = azos_decision::lookup(refusal.receipt).unwrap();
    assert_eq!((rec.rule, rec.verdict), (Rule::SafeState as u8, Verdict::Refuse as u8));
    assert_eq!((rec.subject, rec.n), (DEVICE_ID, [STATE_SAFE, STATE_COMMANDED, 7 << 8 | CAUSE_HELD]));
    assert_eq!(logger_ring_len(), queued);
    assert_eq!(records(base, Rule::SafeState).len(), 1);

    let other = Effect { subject: 0, ..effect(Class::Reversible, 3) };
    effect_gate::issue(&other, &t, || ((), true)).expect("a held wheel held its neighbour");

    effect_gate::issue(&effect(Class::Safe, 4), &t, || ((), false)).expect("a stop is never refused");
    assert!(safe_state::held(KIND_MOTOR, 1), "a failed stop released a device");
    effect_gate::issue(&effect(Class::Safe, 5), &t, || ((), true)).expect("a stop is never refused");
    assert!(safe_state::held(KIND_MOTOR, 1), "a stop released a device");
    assert!(effect_gate::issue(&effect(Class::Reversible, 6), &t, || -> ((), bool) { panic!("a held device was commanded") }).is_err());
}

#[test]
fn a_full_watch_table_refuses_the_effect() {
    let _g = fresh();
    let _s = Scene::new();
    let e = effect(Class::Reversible, 1);
    let mut held = Vec::new();
    while let Some(k) = safe_state::arm(&e, 2_000_000, OP_COAST) {
        held.push(k);
        assert!(held.len() <= 64);
    }
    assert!(!held.is_empty());
    let queued = logger_ring_len();
    let r = effect_gate::issue(&e, &kernel_timing(), || -> ((), bool) { panic!("an effect that cannot be watched was issued") });
    assert_eq!(r.err().map(|x| x.why), Some(Why::NoWatch));
    assert_eq!(logger_ring_len(), queued, "an effect that could not be watched was recorded");
    // A stop needs no watch.
    effect_gate::issue(&effect(Class::Safe, 2), &kernel_timing(), || ((), true)).expect("a stop is never refused");
    // An effect with no deadline needs none either.
    effect_gate::issue(&e, &Timing { deadline_ns: 0, ..kernel_timing() }, || ((), true)).expect("unwatched");
    for k in held {
        safe_state::cancel(k);
    }
    assert_eq!(safe_state::watching(), 0);
    effect_gate::issue(&e, &kernel_timing(), || ((), true)).expect("a free slot admits again");
}

#[test]
fn a_failed_effect_is_compensated_by_the_kernel() {
    let _g = fresh();
    let _s = Scene::new();
    let t = kernel_timing();

    // Took: nothing to undo.
    let base = azos_decision::total();
    effect_gate::issue(&effect(Class::Reversible, 1), &t, || ((), true)).unwrap();
    assert!(log().is_empty() && records(base, Rule::Compensation).is_empty());

    // Failed, the row declares an inverse: the kernel runs it, one record.
    effect_gate::issue(&effect(Class::Reversible, 2), &t, || ((), false)).unwrap();
    assert_eq!(log(), vec![("comp", 1, OP_STOP)]);
    let recs = records(base, Rule::Compensation);
    assert_eq!(recs.len(), 1);
    assert_eq!((recs[0].verdict, recs[0].subject, recs[0].n), (Verdict::Admit as u8, 7, [EFFECT_WORD, OP_STOP as u64, COMP_RAN]));

    // Failed, no inverse declared: nothing runs; the refusal is recorded.
    LOG.lock().unwrap().clear();
    let base = azos_decision::total();
    let no_inverse = Timing { compensate_op: 0, ..t };
    effect_gate::issue(&effect(Class::Reversible, 3), &no_inverse, || ((), false)).unwrap();
    assert!(log().is_empty());
    let recs = records(base, Rule::Compensation);
    assert_eq!((recs.len(), recs[0].verdict, recs[0].n), (1, Verdict::Refuse as u8, [EFFECT_WORD, 0, COMP_NO_INVERSE]));

    // Failed, the kind's driver refuses the inverse: recorded as refused.
    let base = azos_decision::total();
    let refused = Timing { compensate_op: OP_UNSUPPORTED, ..t };
    effect_gate::issue(&effect(Class::Reversible, 4), &refused, || ((), false)).unwrap();
    let recs = records(base, Rule::Compensation);
    assert_eq!((recs.len(), recs[0].verdict, recs[0].n[2]), (1, Verdict::Refuse as u8, COMP_REFUSED));

    // A failed stop has nothing to undo; a refused effect never ran.
    LOG.lock().unwrap().clear();
    let base = azos_decision::total();
    effect_gate::issue(&effect(Class::Safe, 5), &t, || ((), false)).unwrap();
    let impossible = Timing { commit_ns: 5_000_000, ..t };
    assert!(effect_gate::issue(&effect(Class::Reversible, 6), &impossible, || ((), false)).is_err());
    assert!(log().is_empty());
    assert!(records(base, Rule::Compensation).is_empty());
}

/// No recorder, and a console line that takes 5 ms: the line comes after the op, so it neither spends the 2 ms deadline nor holds a stop back.
///
/// Mutants `unrecorded-said-in-window`, `unrecorded-said-before-stop`.
#[test]
fn slow_console_holds_no_wheel() {
    let _g = fresh();
    let _s = Scene::new();
    logger_shutdown();
    beh_test_drivers::LINE_COST.with(|c| c.set(Some(5 * MS)));
    let now = beh_test_drivers::clint::get_time;
    for class in [Class::Reversible, Class::Safe] {
        // The line comes at each power of two of a count that other tests move too.
        let said = (0..100_000).any(|_| {
            let asked = now();
            let ran = effect_gate::issue(&effect(class, 1), &kernel_timing(), || (now(), true));
            assert_eq!(ran.ok(), Some(asked), "the op waited for a console line");
            now() != asked
        });
        assert!(said, "no line was said, so nothing was tried");
    }
    beh_test_drivers::LINE_COST.with(|c| c.set(None));
    assert!(!safe_state::held(KIND_MOTOR, 1), "the kernel's own console line made the op late");
}

/// Mutant `hold-unsaid`: a wheel is held with nothing on the console. Mutant `hold-said-each-miss`.
#[test]
fn held_wheel_is_said_once() {
    let _g = fresh();
    let _s = Scene::new();
    beh_test_drivers::SAID.with(|s| *s.borrow_mut() = Some(String::new()));
    let first = safe_state::arm(&effect(Class::Reversible, 1), 2_000_000, OP_COAST).unwrap();
    let second = safe_state::arm(&effect(Class::Reversible, 2), 2_000_000, OP_COAST).unwrap();
    at(T0 + 5 * MS);
    assert_eq!(safe_state::sweep(T0 + 5 * MS), 2);
    assert!(!safe_state::complete(first) && !safe_state::complete(second));
    let said = beh_test_drivers::SAID.with(|s| s.borrow_mut().take()).unwrap();
    assert_eq!(said.matches("is held in its safe state").count(), 1, "{said}");
    assert!(said.contains("the op of task 7 had not returned 3000 us past its deadline"), "{said}");
    assert!(said.contains("until the operator's signed release of this hold"), "no way out: {said}");
}

/// Two wheels stall together and a console line takes 5 ms: both are driven before the first line, and the slot is free by then.
///
/// Mutant `sweep-said-between-drives`.
#[test]
fn sweep_drives_before_it_says() {
    static LATEST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    static BUSY: AtomicU32 = AtomicU32::new(0);
    let _g = fresh();
    let _s = Scene::new();
    safe_state::register(KIND_MOTOR, |_, _| {
        LATEST.store(beh_test_drivers::clint::get_time(), Ordering::SeqCst);
        true
    }, mock_comp, |_| true);
    let sweep_at = T0 + 5 * MS;
    for subject in 0..2 {
        safe_state::arm(&Effect { subject, ..effect(Class::Reversible, 1) }, 2_000_000, OP_COAST).expect("a free slot");
    }
    at(sweep_at);
    beh_test_drivers::LINE_COST.with(|c| c.set(Some(5 * MS)));
    assert_eq!(safe_state::sweep(sweep_at), 2);
    beh_test_drivers::LINE_COST.with(|c| c.set(None));
    assert_eq!(LATEST.load(Ordering::SeqCst), sweep_at, "a wheel waited for a console line");
    assert_eq!(beh_test_drivers::clint::get_time(), sweep_at + 10 * MS, "each hold is said");

    // A late return: its slot serves another effect while the line is written.
    at(T0);
    safe_state::clear_holds_for_test();
    let k = safe_state::arm(&effect(Class::Reversible, 1), 2_000_000, OP_COAST).unwrap();
    at(sweep_at);
    BUSY.store(u32::MAX, Ordering::SeqCst);
    beh_test_drivers::ON_LINE.with(|c| c.set(Some(|_| BUSY.store(safe_state::watching() as u32, Ordering::SeqCst))));
    assert!(!safe_state::complete(k));
    beh_test_drivers::ON_LINE.with(|c| c.set(None));
    assert_eq!(BUSY.load(Ordering::SeqCst), 0);
}

/// A miss is the host's only when the op's own CPU left its timer interrupt untaken for at least half of the lateness.
///
/// Mutants `miss-blamed-on-the-host`, `miss-cpu-lost`.
#[test]
fn miss_names_a_stopped_cpu() {
    use beh_test_drivers::watch::{HART, OVERDUE};
    let _g = fresh();
    let _s = Scene::new();
    // The CPU whose timer interrupt is due, since when, and the verdict on an op of CPU 3 seen 4 ms late.
    for (due, stopped) in [(None, false), (Some((3, T0 + 2 * MS)), true), (Some((1, T0 + 2 * MS)), false), (Some((3, T0 + 5 * MS)), false)] {
        at(T0);
        safe_state::clear_holds_for_test();
        HART.store(3, Ordering::SeqCst);
        safe_state::arm(&effect(Class::Reversible, 1), 2_000_000, OP_COAST).unwrap();
        HART.store(0, Ordering::SeqCst);
        *OVERDUE.lock().unwrap() = due;
        assert!(!safe_state::held_on_stopped_cpu(KIND_MOTOR, 1), "not held");
        at(T0 + 6 * MS);
        assert_eq!(safe_state::sweep(T0 + 6 * MS), 1);
        *OVERDUE.lock().unwrap() = None;
        assert_eq!(safe_state::held_on_stopped_cpu(KIND_MOTOR, 1), stopped, "{due:?}");
    }
}

#[test]
fn a_miss_the_kernel_cannot_drive_is_recorded_as_refused() {
    let _g = fresh();
    let _s = Scene::new();
    let base = azos_decision::total();
    let t = Timing { safe_op: OP_UNSUPPORTED, ..kernel_timing() };
    effect_gate::issue(&effect(Class::Reversible, 1), &t, || { at(T0 + 5 * MS); ((), true) }).unwrap();
    let recs = records(base, Rule::SafeState);
    assert_eq!((recs.len(), recs[0].verdict), (1, Verdict::Refuse as u8), "a drive that failed must not read as success");
    assert!(!DEVICE_SAFE.load(Ordering::SeqCst));
    // The device is held all the same: it did not commit and could not be stopped. So the machine is.
    assert!(safe_state::held(KIND_MOTOR, 1));
    assert!(crate::estop::estop_is_active());
    crate::estop::estop_release(crate::estop::ReleaseAuthority::for_test());
}
