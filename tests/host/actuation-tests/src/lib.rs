// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Write-ahead receipts. The shipping effect gate and flight-recorder queues run here.
//! The medium, the clock and the sync primitives are stand-ins. One per-CPU queue is "the ring".
//!
//! The ring keeps `QUEUE_SAFETY_RESERVE` slots for safety records (latching
//! and releasing e-stops, the release nonce floor) alone, so such a record
//! always fits and no effect record is ever evicted for it, over 1000
//! random sequences too.
//!
//! **Canaries.** `--features effect-issue-before-commit-canary` (the gate
//! issues the op first): `the_op_runs_only_after_its_record_is_committed` and
//! `a_power_cut_never_leaves_an_effect_without_its_record` must both FAIL.
//! `--features ring-reserve-canary` (effects and ordinary records may use the
//! reserve): the ring tests above must FAIL. `--features durable-full-canary`
//! (a full queue answers as if it took the record): the refusal tests must
//! FAIL. `--features durable-staging-canary` (a batch leaves RAM before the
//! write): `a_cut_flush_keeps_…` and the power-cut model must FAIL.

#![cfg(test)]

extern crate beh_test_drivers as azos_time;
extern crate beh_test_drivers as azos_console;
// What `watchdog.rs` asks of the CPU, the hardware watchdog and the configuration (`shims/drivers/src/watch.rs`).
extern crate beh_test_drivers as azos_arch;
extern crate beh_test_drivers as azos_config;
extern crate beh_test_drivers as azos_wdt;

#[allow(dead_code, reason = "the host recorder tests omit boot replay and the sensor, skill and supervisor record encoders")]
#[path = "../../../../crates/core/actuation/src/logger.rs"]
mod logger;

#[path = "../../../../crates/core/actuation/src/kind.rs"]
mod kind;
#[cfg_attr(feature = "effect-issue-before-commit-canary", expect(dead_code, unused_imports, reason = "issuing before commit bypasses the refusal path and its normal atomic accounting"))]
#[path = "../../../../crates/core/actuation/src/effect_gate.rs"]
mod effect_gate;

#[allow(dead_code, reason = "only the held-refusal path is not reached by the host harness")]
#[path = "../../../../crates/core/actuation/src/safe_state.rs"]
mod safe_state;

#[path = "../../../../crates/core/actuation/src/effect_spec.rs"]
mod effect_spec;
#[cfg(feature = "effect-leases")]
#[allow(dead_code, reason = "the lease table alias is unused on the host")]
#[path = "../../../../crates/core/actuation/src/lease.rs"]
mod lease;
#[cfg(all(test, feature = "effect-leases"))]
mod lease_tests;
// Freshness check (Kconfig `EFFECT_FRESHNESS`), independent of the gate.
#[path = "../../../../crates/core/actuation/src/freshness.rs"]
mod freshness;
#[cfg(test)]
mod freshness_tests;

#[cfg(test)]
mod deadline;
#[cfg(test)]
mod chain_deadline;
#[cfg(test)]
mod decision_sink;
#[cfg(test)]
mod estop_refusal;
mod foreign_interp;
#[cfg(test)]
mod soc_kinds;
#[cfg(test)]
mod abi_numbers;

#[cfg(test)]
mod receipt;
#[cfg(test)]
mod b4;
#[path = "../../../../crates/core/actuation/src/output.rs"]
mod output;
#[cfg(test)]
mod marked_output;
#[cfg(test)]
mod machine_power;
#[cfg(test)]
mod envelope;
#[path = "../../../../crates/core/actuation/src/standing.rs"]
mod standing;
#[cfg(test)]
mod ended_task;
// Class::Irreversible: the record is durable before the op.
#[cfg(test)]
mod irreversible;
// The RC override's record, never refused.
#[cfg(test)]
mod rc_override;
#[allow(dead_code, reason = "only the recorded throttle write is driven here; behavior-tests has the rest")]
#[path = "../../../../crates/domains/robot/safety-core/src/esc_rule.rs"]
mod esc_rule;
#[cfg(test)]
mod esc_full_recorder;
#[cfg(test)]
mod held;
#[cfg(test)]
mod speculative;
#[cfg(test)]
mod txn;
#[cfg(test)]
mod recorder_rotates;
#[cfg(test)]
mod recorder_names;
mod stop_state;
mod key_change;
#[path = "../../../../crates/core/actuation/src/unfinished.rs"]
mod unfinished;
mod unfinished_tests;

// `logger.rs` calls `crate::estop`, whose latch work goes through `providers`.
#[allow(dead_code, reason = "operator key pin, relax and ingress-record paths are not driven by the host harness")]
#[path = "../../../../crates/core/actuation/src/estop.rs"]
mod estop;
#[path = "../../../../crates/core/actuation/src/providers.rs"]
mod providers;
#[allow(dead_code, reason = "the host harness never builds the refuse verdict constant")]
#[path = "../../../../crates/core/actuation/src/effect.rs"]
mod effect;
#[path = "../../../../crates/core/actuation/src/verdict.rs"]
mod verdict;
#[path = "../../../../crates/core/actuation/src/liveness.rs"]
mod liveness;
#[cfg(test)]
mod liveness_tests;
#[allow(dead_code, reason = "the tick count, the panic halt and the boot line belong to the timer interrupt and the boot")]
#[path = "../../../../crates/core/actuation/src/watchdog.rs"]
mod watchdog;
#[cfg(test)]
mod watchdog_tests;
#[path = "../../../../crates/core/actuation/src/power_down.rs"]
mod power_down;
#[path = "../../../../crates/core/actuation/src/fault_stop.rs"]
mod fault_stop;
#[cfg(test)]
mod fault_stop_tests;
/// `gate.rs` needs the endpoint servers; this is the one call the watchdog makes in it.
mod gate {
    pub fn run_panic_stops() {
        crate::providers::panic_stop_all();
    }
}
#[cfg(test)]
mod verdict_tests;
#[path = "../../../../crates/core/actuation/src/boot_good_ask.rs"]
mod boot_good_ask;
#[cfg(test)]
mod boot_good_ask_tests;
#[path = "../../../../crates/core/actuation/src/manager_lost.rs"]
mod manager_lost;
#[cfg(test)]
mod manager_lost_tests;
#[path = "../../../../crates/core/actuation/src/estop_pin.rs"]
mod estop_pin;
#[path = "../../../../crates/core/actuation/src/estop_line.rs"]
mod estop_line;
#[cfg(feature = "estop-ingress")]
#[allow(dead_code, reason = "parser constants and buffer accessors used only by the target build")]
#[path = "../../../../crates/core/actuation/src/estop_ingress.rs"]
mod estop_ingress;
#[cfg(test)]
mod estop_ingress_tests;
// The companion link's silence watch, beside the ingress's dead-man.
#[allow(dead_code, reason = "containment profiles are exercised by the behavior crate, not by this harness")]
#[path = "../../../../crates/domains/robot/behavior/src/containment.rs"]
mod containment;
#[allow(dead_code, reason = "the flight handoff latch and the global watch are exercised by the behavior crate")]
#[path = "../../../../crates/domains/robot/behavior/src/link_watch.rs"]
mod link_watch;
#[cfg(test)]
mod unserved;

#[cfg(test)]
mod ext_conformance;
#[cfg(test)]
mod estop_races;

/// Volatile write cache: `write` lands there, `fsync` makes it durable, a power cut drops it.
/// The power can be cut at the Nth observable step of a run.
#[cfg(test)]
mod medium {
    use crate::logger::{LogHandle, LogStorage, LogStorageError};
    use std::sync::Mutex;

    /// `(real-time, ordinary)` answers from `rt_request_class_now` during writes and fsyncs.
    pub static CLASS_SEEN: [std::sync::atomic::AtomicU32; 2] =
        [std::sync::atomic::AtomicU32::new(0), std::sync::atomic::AtomicU32::new(0)];

    /// The block layer would stamp this class on the request.
    fn note_class() {
        let rt = crate::logger::rt_request_class_now();
        CLASS_SEEN[if rt { 0 } else { 1 }].fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn class_seen() -> (u32, u32) {
        let at = |i: usize| CLASS_SEEN[i].load(std::sync::atomic::Ordering::SeqCst);
        (at(0), at(1))
    }

    pub fn class_reset() {
        CLASS_SEEN[0].store(0, std::sync::atomic::Ordering::SeqCst);
        CLASS_SEEN[1].store(0, std::sync::atomic::Ordering::SeqCst);
    }

    #[derive(Default)]
    pub struct File {
        pub durable: Vec<u8>,
        pub cache: Vec<u8>,
    }

    #[derive(Default)]
    pub struct State {
        pub files: Vec<File>,
        /// `fsync` fails and the bytes stay in the cache.
        pub fsync_fails: bool,
        /// Steps left before the power goes. `None`: no cut armed.
        pub cut_in: Option<u32>,
    }

    /// Unwound by `step` and caught by the model. Nothing after it runs.
    pub struct PowerCut;

    static M: Mutex<State> = Mutex::new(State { files: Vec::new(), fsync_fails: false, cut_in: None });

    pub fn with<R>(f: impl FnOnce(&mut State) -> R) -> R {
        f(&mut M.lock().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn reset() {
        with(|m| *m = State::default());
    }

    /// One observable step. An armed cut stops the run when the count hits zero.
    pub fn step() {
        let cut = with(|m| match m.cut_in {
            Some(1) => { m.cut_in = None; true }
            Some(n) => { m.cut_in = Some(n - 1); false }
            None => false,
        });
        if cut {
            std::panic::resume_unwind(Box::new(PowerCut));
        }
    }

    pub fn durable() -> Vec<Vec<u8>> {
        with(|m| m.files.iter().map(|f| f.durable.clone()).collect())
    }

    /// Durable bytes plus the volatile cache.
    pub fn pipeline() -> Vec<Vec<u8>> {
        with(|m| m.files.iter().map(|f| [f.durable.clone(), f.cache.clone()].concat()).collect())
    }

    pub struct Medium;
    pub static MEDIUM: Medium = Medium;

    impl LogStorage for Medium {
        fn open(&self, _serial: u32) -> Result<LogHandle, LogStorageError> {
            Ok(with(|m| {
                m.files.push(File::default());
                LogHandle((m.files.len() - 1) as u32)
            }))
        }
        fn write(&self, h: LogHandle, buf: &[u8]) -> Result<usize, LogStorageError> {
            note_class();
            step();
            with(|m| m.files[h.0 as usize].cache.extend_from_slice(buf));
            step();
            Ok(buf.len())
        }
        fn fsync(&self, h: LogHandle) -> Result<(), LogStorageError> {
            note_class();
            step();
            let ok = with(|m| {
                if m.fsync_fails {
                    return false;
                }
                let f = &mut m.files[h.0 as usize];
                let c = std::mem::take(&mut f.cache);
                f.durable.extend_from_slice(&c);
                true
            });
            step();
            if ok { Ok(()) } else { Err(LogStorageError::Io) }
        }
        fn close(&self, _h: LogHandle) -> Result<(), LogStorageError> {
            Ok(())
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use crate::effect_gate::{self, Class, Effect, Refusal, Timing, Why, KIND_MOTOR};
    use crate::logger::*;
    use crate::medium::{self, PowerCut};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Mutex;

    /// Process-wide logger state. One test at a time, via `fresh` or `ext_conformance`.
    pub(crate) static SERIAL: Mutex<()> = Mutex::new(());

    fn rt_yes() -> bool { true }
    fn rt_no() -> bool { false }

    /// Fresh recorder and medium. The previous ring is flushed to a throwaway.
    pub(crate) fn fresh() -> std::sync::MutexGuard<'static, ()> {
        let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        fresh_in_place();
        g
    }

    /// [`fresh`] for a caller that already holds the lock.
    pub(crate) fn fresh_in_place() {
        // This recorder's tests generate their ordinary records with the telemetry encoders.
        telemetry_on_ring_for_test(true);
        cpu_for_test(None);
        crate::providers::clear_for_tests();
        crate::estop::estop_release(crate::estop::ReleaseAuthority::for_test());
        crate::estop::test_reset_held();
        crate::estop::test_reset_operator_authority();
        crate::estop::test_lift_unfinished();
        crate::safe_state::clear_holds_for_test();
        logger_set_rt_probe(rt_no);
        azos_decision::set_durable_sink(|_| {});
        decision_lost_reset_for_test();
        // Close what the previous test left open on its medium, then drain
        // what it left on the ring into a throwaway one.
        logger_shutdown();
        logger_set_storage(&medium::MEDIUM);
        medium::reset();
        let _ = logger_init();
        logger_shutdown();
        medium::reset();
        logger_init().expect("the host medium mounts");
    }

    /// No timing, and an op that cannot fail.
    fn issue0<R>(e: &Effect, op: impl FnOnce() -> R) -> Result<R, Refusal> {
        effect_gate::issue(e, &Timing::NONE, || (op(), true))
    }

    pub(crate) fn effect(class: Class, tag: u32) -> Effect {
        Effect { kind: KIND_MOTOR, class, subject: 1, tid: 7, a0: tag, a1: 50 }
    }

    fn effect_records(files: &[Vec<u8>]) -> Vec<Effect> {
        let mut out = Vec::new();
        for f in files {
            for rec in f.get(LOG_FILE_HEADER_BYTES..).unwrap_or(&[]).chunks_exact(LOG_RECORD_SIZE) {
                let r = LogRecord::decode(rec.try_into().unwrap());
                if r.kind == LOG_EVT_ACTUATOR_CMD && r.flags == LOG_FLAG_EFFECT {
                    out.push(Effect::from_payload(&r.payload).expect("a known class"));
                }
            }
        }
        out
    }

    fn flush_all() {
        logger_flusher_pass();
        assert_eq!(logger_ring_len(), 0, "the flusher left records behind");
    }

    // REQ: SC-GATE-002
    /// Canary `effect-issue-before-commit-canary`: the op runs first, so the
    /// ring is still empty inside it and this goes red.
    #[test]
    fn the_op_runs_only_after_its_record_is_committed() {
        let _g = fresh();
        for class in [Class::Safe, Class::Reversible] {
            let before = logger_ring_len();
            let seen = std::cell::Cell::new(usize::MAX);
            issue0(&effect(class, 1), || seen.set(logger_ring_len())).expect("issued");
            assert_eq!(seen.get(), before + 1, "{class:?}: the op ran before its record was on the ring");
        }
    }

    // REQ: SC-GATE-004
    /// The fence is not observable on the host, so this counts the call between the commit and the op.
    /// Canary `effect-wmb-canary`: the fence is left out and this goes red.
    #[test]
    fn a_reversible_op_runs_after_the_gate_fenced_its_record() {
        use std::sync::atomic::Ordering::Relaxed;
        let _g = fresh();
        let before = effect_gate::WMB_CALLS.load(Relaxed);
        let seen = std::cell::Cell::new((0, 0));
        issue0(&effect(Class::Reversible, 1), || {
            seen.set((effect_gate::WMB_CALLS.load(Relaxed), logger_ring_len()))
        })
        .expect("issued");
        assert!(seen.get().0 > before, "the op ran with no fence after the record");
        assert!(seen.get().1 > 0, "and with no record on the ring");
    }

    // REQ: SC-GATE-002
    #[test]
    fn the_record_on_the_medium_says_what_was_issued() {
        let _g = fresh();
        let e = Effect { kind: KIND_MOTOR, class: Class::Reversible, subject: 1, tid: 0xABCD, a0: 3, a1: 77 };
        issue0(&e, || ()).unwrap();
        flush_all();
        assert_eq!(effect_records(&medium::durable()), vec![e]);
        let mut bad = e.payload();
        bad[1] = 9;
        assert_eq!(Effect::from_payload(&bad), None, "an unknown class must not decode");
    }

    /// The slots an effect or an ordinary record may take. Written out here,
    /// not read from `ORDINARY_QUEUE_LIMIT`: the reserve canary changes that
    /// constant, and a test that read it would agree with the canary.
    const LIMIT: usize = LOG_QUEUE_CAPACITY - QUEUE_SAFETY_RESERVE;

    // REQ: SC-GATE-003
    /// **Canary** `ring-reserve-canary`: effects may use the reserve, so the
    /// refusal never comes at the limit and this goes red.
    #[test]
    fn a_ring_at_its_effect_limit_refuses_the_effect_with_a_receipt() {
        let _g = fresh();
        let dropped0 = logger_analytics().events_dropped;
        for i in 0..LIMIT as u32 {
            issue0(&effect(Class::Reversible, 100 + i), || ()).expect("under the limit");
        }
        let ran = AtomicU32::new(0);
        let r = issue0(&effect(Class::Reversible, 999), || { ran.fetch_add(1, Ordering::Relaxed); });
        let Err(Refusal { receipt, why }) = r else { panic!("a ring at its limit issued an effect") };
        assert_eq!(why, Why::RingFull);
        assert_eq!(ran.load(Ordering::Relaxed), 0, "a refused effect reached the device");
        assert_ne!(receipt, 0, "a refusal without a receipt");
        let rec = azos_decision::lookup(receipt).expect("the receipt is a decision record");
        assert_eq!(rec.rule, azos_decision::Rule::EffectRecord as u8);
        assert_eq!(rec.verdict, azos_decision::Verdict::Refuse as u8);
        assert_eq!((rec.subject, rec.n[0], rec.n[1]), (7, (KIND_MOTOR as u64) << 8 | 1, Why::RingFull as u64));
        assert_eq!(rec.n[2], LIMIT as u64, "the record says how many were queued");
        assert_eq!(logger_analytics().events_dropped, dropped0, "a refusal dropped something");
        assert_eq!(logger_ring_len(), LIMIT, "a refusal evicted something");

        flush_all();
        let tags: Vec<u32> = effect_records(&medium::durable()).iter().map(|e| e.a0).collect();
        assert_eq!(tags, (100..100 + LIMIT as u32).collect::<Vec<_>>(), "a committed record was lost or reordered");
        issue0(&effect(Class::Reversible, 1000), || ()).expect("the drained ring admits effects again");
    }

    // REQ: SC-GATE-001 SC-REC-002
    /// **Canary** `ring-reserve-canary` does not apply (it opens the reserve
    /// to effects too); the reverting canary for this row is `Admit::Stop`
    /// written back as `Admit::Commit`: the queue stays at `LIMIT` and the stop
    /// is lost (`Full`, counted unrecorded), which fails the first assertion.
    #[test]
    fn a_stop_is_never_refused_by_a_full_ring_and_is_recorded_in_the_reserve() {
        let _g = fresh();
        for i in 0..LIMIT as u32 {
            issue0(&effect(Class::Reversible, i), || ()).unwrap();
        }
        assert!(issue0(&effect(Class::Reversible, 5000), || ()).is_err());

        let ran = AtomicU32::new(0);
        issue0(&effect(Class::Safe, 6000), || { ran.fetch_add(1, Ordering::Relaxed); }).expect("a stop");
        assert_eq!(ran.load(Ordering::Relaxed), 1, "a full ring stopped a stop");
        assert_eq!(logger_ring_len(), LIMIT + 1, "the stop's record is not in the reserve");
        let tags: Vec<u32> = effect_records(&{ flush_all(); medium::durable() }).iter().map(|e| e.a0).collect();
        let mut want: Vec<u32> = (0..LIMIT as u32).collect();
        want.push(6000);
        assert_eq!(tags, want, "recording a stop evicted an effect record, or the stop has no record");
    }

    // REQ: SC-REC-002
    /// **Canary:** `Admit::Stop` limited to the whole queue (no
    /// `STOP_KEEPS_FREE`): the loop fills the reserves and the e-stop is lost.
    #[test]
    fn a_loop_of_stops_cannot_take_the_slots_the_estop_needs() {
        let _g = fresh();
        let mut want_tags = Vec::new();
        for q in 0..LOG_QUEUES {
            cpu_for_test(Some(q));
            for i in 0..LIMIT as u32 {
                let tag = 100 + 1000 * q as u32 + i;
                issue0(&effect(Class::Reversible, tag), || ()).unwrap();
                want_tags.push(tag);
            }
        }
        cpu_for_test(Some(0));
        let stops = 4 * (LOG_QUEUES * QUEUE_SAFETY_RESERVE) as u32;
        let ran = AtomicU32::new(0);
        for k in 0..stops {
            issue0(&effect(Class::Safe, 70_000 + k), || { ran.fetch_add(1, Ordering::Relaxed); }).expect("a stop");
        }
        assert_eq!(ran.load(Ordering::Relaxed), stops, "a stop was refused");
        // Written out, not read from `STOP_KEEPS_FREE`: the canary changes it.
        let half = QUEUE_SAFETY_RESERVE / 2;
        assert_eq!(logger_ring_len(), LOG_QUEUES * (LIMIT + half), "stops did not stop at half of each reserve");

        let lost0 = logger_latch_stats().1;
        for k in 0..(LOG_QUEUES * half) as u32 {
            log_safety_violation(SAFETY_ESTOP, 1, 0xE5_00 + k);
        }
        cpu_for_test(None);
        assert_eq!(logger_latch_stats().1, lost0, "the e-stop lost its slot to a loop of stops");
        assert_eq!(logger_ring_len(), LOG_QUEUES * LOG_QUEUE_CAPACITY);
        logger_flusher_pass();
        let files = medium::durable();
        assert_eq!(estop_details(&files), (0..(LOG_QUEUES * half) as u32).map(|k| 0xE5_00 + k).collect::<Vec<_>>());
        let tags: Vec<u32> = effect_records(&files).iter().map(|e| e.a0).filter(|&t| t < 70_000).collect();
        assert_eq!(tags, want_tags, "an effect record was evicted");
    }

    // REQ: SC-REC-001
    #[test]
    fn committed_effect_records_are_never_evicted() {
        let _g = fresh();
        for i in 0..10 {
            issue0(&effect(Class::Reversible, i), || ()).unwrap();
        }
        let dropped0 = logger_analytics().events_dropped;
        for _ in 0..4 * LOG_QUEUE_CAPACITY {
            log_error(2, 2, 0);
        }
        assert!(logger_analytics().events_dropped > dropped0, "the overrun must cost ordinary records");
        flush_all();
        let tags: Vec<u32> = effect_records(&medium::durable()).iter().map(|e| e.a0).collect();
        assert_eq!(tags, (0..10).collect::<Vec<_>>());
    }

    fn records_of(files: &[Vec<u8>], kind: u8) -> Vec<LogRecord> {
        let mut out = Vec::new();
        for f in files {
            for rec in f.get(LOG_FILE_HEADER_BYTES..).unwrap_or(&[]).chunks_exact(LOG_RECORD_SIZE) {
                let r = LogRecord::decode(rec.try_into().unwrap());
                if r.kind == kind && r.flags == 0 {
                    out.push(r);
                }
            }
        }
        out
    }

    /// A configured pin is recorded not armed (`SAFETY_ESTOP_PIN_INVALID`, action
    /// "no kill switch", the pin as detail). "no pin" says nothing.
    ///
    /// **Canary.** Return before the record in `report_without_kill_switch`:
    /// the medium has no such record.
    #[test]
    fn a_configured_estop_pin_without_a_kill_switch_is_recorded() {
        use crate::estop_pin::{report_without_kill_switch, NO_PIN, PIN_NO_KILL_SWITCH};
        let _g = fresh();
        assert!(!report_without_kill_switch(NO_PIN), "no pin was reported");
        assert!(report_without_kill_switch(5));
        logger_flusher_pass();
        let got: Vec<(u8, u32)> = records_of(&medium::durable(), LOG_EVT_SAFETY_VIOLATION).iter()
            .filter(|r| r.payload[0] == SAFETY_ESTOP_PIN_INVALID)
            .map(|r| (r.payload[1], u32::from_le_bytes(r.payload[4..8].try_into().unwrap())))
            .collect();
        assert_eq!(got, vec![(PIN_NO_KILL_SWITCH, 5)], "one record, for the configured pin only");
    }

    /// **Canary.** `estop-line-dead-ready-canary`: a bridge that did not
    /// answer is reported ready.
    #[test]
    fn a_dead_uart_estop_line_latches_the_estop_and_an_absent_one_is_said() {
        use crate::estop_line::{line, report, Line};
        assert_eq!(line(true, true), Line::Ready);
        assert_eq!(line(false, false), Line::NoBridge);
        assert_eq!(line(true, false), Line::Dead, "a bridge that did not answer");
        assert!(report(Line::Ready));
        assert!(report(Line::NoBridge));
        assert!(!report(Line::Dead), "the boot goes on without an e-stop line");
        use crate::estop_line::{mark_dead, take_dead};
        assert!(!take_dead());
        mark_dead();
        assert!(take_dead() && !take_dead(), "the latch is asked for once");
    }

    /// `detail` of every `SAFETY_ESTOP` record in `files`, in order.
    fn estop_details(files: &[Vec<u8>]) -> Vec<u32> {
        records_of(files, LOG_EVT_SAFETY_VIOLATION).iter()
            .filter(|r| r.payload[0] == SAFETY_ESTOP)
            .map(|r| u32::from_le_bytes(r.payload[4..8].try_into().unwrap()))
            .collect()
    }

    fn ring_at_its_limit_of_pinned_effects() {
        for i in 0..LIMIT as u32 {
            issue0(&effect(Class::Reversible, 100 + i), || ()).expect("under the limit");
        }
        assert_eq!(logger_ring_len(), LIMIT);
        let dropped0 = logger_analytics().events_dropped;
        log_error(1, 1, 0);
        assert_eq!(logger_analytics().events_dropped, dropped0 + 1, "an ordinary record was queued past the limit");
        assert_eq!(logger_ring_len(), LIMIT, "an ordinary record took a slot of the reserve");
    }

    /// **Canary** `ring-reserve-canary`: effects fill the whole ring, the
    /// e-stop has no slot and is lost.
    #[test]
    fn the_estop_is_recorded_when_the_ring_is_at_its_limit_and_no_effect_is_evicted() {
        let _g = fresh();
        ring_at_its_limit_of_pinned_effects();
        assert!(issue0(&effect(Class::Reversible, 999), || ()).is_err());

        logger_set_rt_probe(rt_yes);
        let lost0 = logger_latch_stats().1;
        let dropped0 = logger_analytics().events_dropped;
        let _ = log_safety_violation_durable(SAFETY_ESTOP, 6, 0xE57);
        logger_set_rt_probe(rt_no);
        assert_eq!(logger_latch_stats().1, lost0, "the latching e-stop record was lost to a full ring");
        assert!(logger_latch_stats().2, "the latching e-stop record is not pending");
        assert_eq!(logger_analytics().events_dropped, dropped0, "recording the e-stop dropped a record");
        assert_eq!(logger_ring_len(), LIMIT + 1);

        log_safety_violation(SAFETY_ESTOP, 6, 0xE58);
        assert_eq!(logger_analytics().events_dropped, dropped0, "the plain e-stop dropped a record");
        assert_eq!(logger_ring_len(), LIMIT + 2);

        logger_flusher_pass();
        let files = medium::durable();
        assert_eq!(estop_details(&files), vec![0xE57, 0xE58], "an e-stop record is not on the medium");
        let tags: Vec<u32> = effect_records(&files).iter().map(|e| e.a0).collect();
        assert_eq!(tags, (100..100 + LIMIT as u32).collect::<Vec<_>>(), "an effect record was evicted");
    }

    #[test]
    fn release_restore_and_nonce_records_use_the_reserve() {
        let _g = fresh();
        ring_at_its_limit_of_pinned_effects();
        logger_set_rt_probe(rt_yes);
        let lost0 = logger_latch_stats().1;
        let _ = log_safety_violation_durable(SAFETY_ESTOP, 3, 0xC1);
        let _ = log_safety_violation_durable(SAFETY_ESTOP, crate::logger::ESTOP_ACTION_RESTORED, 0xC2);
        let _ = log_release_nonce_floor_durable(0x1234_5678_9ABC);
        logger_set_rt_probe(rt_no);
        assert_eq!(logger_latch_stats().1, lost0);
        assert_eq!(logger_ring_len(), LIMIT + 3);
        for k in 3..QUEUE_SAFETY_RESERVE as u32 {
            log_safety_violation(SAFETY_ESTOP, 1, 0xC3 + k);
        }
        assert_eq!(logger_ring_len(), LOG_QUEUE_CAPACITY, "the reserve is not all usable");
        assert_eq!(logger_latch_stats().1, lost0, "a safety record was lost with the reserve not yet full");

        logger_flusher_pass();
        let tags: Vec<u32> = effect_records(&medium::durable()).iter().map(|e| e.a0).collect();
        assert_eq!(tags, (100..100 + LIMIT as u32).collect::<Vec<_>>(), "an effect record was evicted");
    }

    /// **Canary.** Make `push_durable` skip `DURABLE_WANT` (or
    /// `durable_record_pending` answer `false`): the first pending assertion
    /// fails. Make a flush never advance `DURABLE_POS`: the last one does.
    #[test]
    fn a_durable_record_is_pending_until_an_fsync_covers_it() {
        let _g = fresh();
        log_mode_change(1, 2);
        flush_all();
        assert!(!durable_record_pending(), "nothing is waiting");
        log_mode_change(2, 3);
        assert!(!durable_record_pending(), "an ordinary record is no demand");

        logger_set_rt_probe(rt_yes);
        let _ = log_safety_violation_durable(SAFETY_ESTOP, 6, 0xD1);
        logger_set_rt_probe(rt_no);
        assert!(durable_record_pending(), "the record is on the ring, not on the medium");
        assert!(estop_details(&medium::durable()).is_empty(), "the real-time caller wrote it itself");

        medium::with(|m| m.fsync_fails = true);
        logger_flusher_pass();
        assert!(durable_record_pending(), "written is not durable");
        medium::with(|m| m.fsync_fails = false);
        log_mode_change(3, 4);
        logger_flusher_pass();
        assert!(!durable_record_pending(), "an Ok fsync covered the record");
        // The failed sync left the batch in RAM, so the next pass writes it again.
        // Replay takes the two copies as one.
        assert_eq!(estop_details(&medium::durable()), vec![0xD1, 0xD1]);

        assert!(log_safety_violation_durable(SAFETY_ESTOP, 6, 0xD2).is_ok());
        assert!(!durable_record_pending());
        logger_set_rt_probe(rt_yes);
        let _ = log_release_nonce_floor_durable(0x77);
        logger_set_rt_probe(rt_no);
        assert!(durable_record_pending());
        logger_flusher_pass();
        assert!(!durable_record_pending());

        logger_set_rt_probe(rt_yes);
        let _ = log_safety_violation_durable(SAFETY_ESTOP, 6, 0xD3);
        logger_set_rt_probe(rt_no);
        medium::with(|m| m.fsync_fails = true);
        logger_shutdown();
        assert!(!durable_record_pending(), "no logger, no demand");
    }

    /// **Canary.** Make `rt_request_class_now` ignore `FLUSHING_TID` (the
    /// caller outside a flush then answers yes), or skip `FlushingHere::enter`
    /// in `logger_flush_locked` (the flush answers no): this goes red.
    #[test]
    fn only_the_flush_that_carries_a_pending_record_asks_for_the_real_time_class() {
        let _g = fresh();
        log_mode_change(1, 2);
        flush_all();

        medium::class_reset();
        log_mode_change(2, 3);
        flush_all();
        let (rt, plain) = medium::class_seen();
        assert_eq!((rt, plain > 0), (0, true), "an ordinary flush asked for the class");

        logger_set_rt_probe(rt_yes);
        let _ = log_safety_violation_durable(SAFETY_ESTOP, 6, 0xE1);
        logger_set_rt_probe(rt_no);
        assert!(durable_record_pending());
        assert!(!rt_request_class_now(), "outside any flush, the pending record gives the caller no class");
        medium::class_reset();
        logger_flusher_pass();
        let (rt, plain) = medium::class_seen();
        assert!(rt >= 2, "the flush's write and fsync both carry the record (saw {rt})");
        assert_eq!(plain, 0, "no call of that flush was ordinary");
        assert!(!durable_record_pending());
        assert!(!rt_request_class_now(), "after the flush, the flusher is ordinary again");

        medium::class_reset();
        assert!(log_safety_violation_durable(SAFETY_ESTOP, 6, 0xE2).is_ok());
        let (rt, plain) = medium::class_seen();
        assert!(rt >= 2 && plain == 0, "the caller's own flush carries the record ({rt}, {plain})");

        medium::class_reset();
        log_mode_change(3, 4);
        flush_all();
        assert_eq!(medium::class_seen().0, 0);
    }

    // REQ: SC-REC-002
    /// **Canary.** Let `reserve_admit` answer `Safety` for any record: the
    /// first assertion fails.
    #[test]
    fn only_a_safety_record_may_use_the_reserve() {
        let _g = fresh();
        ring_at_its_limit_of_pinned_effects();
        for (code, action) in [
            (SAFETY_ENVELOPE_REFUSED, 0),
            (SAFETY_ESTOP, crate::estop::ESTOP_ACTION_COMMANDER_LOST),
            (SAFETY_ESTOP, 7),
        ] {
            let dropped0 = logger_analytics().events_dropped;
            log_safety_violation(code, action, 0);
            logger_set_rt_probe(rt_yes);
            let _ = log_safety_violation_durable(code, action, 0);
            logger_set_rt_probe(rt_no);
            assert_eq!(logger_analytics().events_dropped, dropped0 + 2,
                "code {code:#x} action {action}: a record that does not decide the latch must be the one lost");
            assert_eq!(logger_ring_len(), LIMIT, "code {code:#x} action {action}: it took a slot of the reserve");
        }

        for k in 0..QUEUE_SAFETY_RESERVE as u32 {
            log_safety_violation(SAFETY_ESTOP, 1, 0xA0 + k);
        }
        assert_eq!(logger_ring_len(), LOG_QUEUE_CAPACITY);
        let lost0 = logger_latch_stats().1;
        log_safety_violation(SAFETY_ESTOP, 1, 0xB0);
        assert_eq!(logger_latch_stats().1, lost0, "a latching record found no other queue");
        assert_eq!(logger_ring_len(), LOG_QUEUE_CAPACITY + 1);
        let mut want: Vec<u32> = (0..QUEUE_SAFETY_RESERVE as u32).map(|k| 0xA0 + k).collect();
        want.push(0xB0);
        for q in 1..LOG_QUEUES {
            cpu_for_test(Some(q));
            // Queue 1 already holds the record that spilled.
            let effects = LIMIT - if q == 1 { 1 } else { 0 };
            for i in 0..effects as u32 {
                issue0(&effect(Class::Reversible, 5000 + i), || ()).expect("under the limit");
            }
            let room = LOG_QUEUE_CAPACITY - LIMIT;
            for k in 0..room as u32 {
                log_safety_violation(SAFETY_ESTOP, 1, 0xC00 * q as u32 + k);
                want.push(0xC00 * q as u32 + k);
            }
        }
        cpu_for_test(None);
        assert_eq!(logger_ring_len(), LOG_QUEUES * LOG_QUEUE_CAPACITY);
        log_safety_violation(SAFETY_ESTOP, 1, 0xBAD);
        assert_eq!(logger_latch_stats().1, lost0 + 1, "a latching record lost to full reserves must be counted");
        assert_eq!(logger_ring_len(), LOG_QUEUES * LOG_QUEUE_CAPACITY);

        logger_flusher_pass();
        let files = medium::durable();
        assert_eq!(estop_details(&files), want);
        let tags: Vec<u32> = effect_records(&files).iter().map(|e| e.a0).filter(|&t| t < 5000).collect();
        assert_eq!(tags, (100..100 + LIMIT as u32).collect::<Vec<_>>(), "an effect record was evicted");
    }

    // REQ: SC-REC-002
    #[test]
    fn ordinary_records_never_queue_into_the_reserve() {
        let _g = fresh();
        for _ in 0..3 * LOG_QUEUE_CAPACITY {
            log_error(3, 3, 0);
            assert!(logger_ring_len() <= LIMIT, "an ordinary record took a slot of the reserve");
        }
        assert_eq!(logger_ring_len(), LIMIT);
        let dropped0 = logger_analytics().events_dropped;
        log_safety_violation(SAFETY_ESTOP, 1, 0xE5);
        assert_eq!(logger_ring_len(), LIMIT + 1);
        assert_eq!(logger_analytics().events_dropped, dropped0);
    }

    // REQ: SC-GATE-003
    /// **Canary** `durable-full-canary`: the full queue answers as if it took
    /// the record, the op runs with no record, and this goes red.
    #[test]
    fn a_full_queue_refuses_its_cpus_effect_while_another_cpus_admits() {
        let _g = fresh();
        cpu_for_test(Some(0));
        for i in 0..LIMIT as u32 {
            issue0(&effect(Class::Reversible, 100 + i), || ()).expect("under the limit");
        }
        let ran = AtomicU32::new(0);
        let r = issue0(&effect(Class::Reversible, 999), || { ran.fetch_add(1, Ordering::Relaxed); });
        assert!(matches!(r, Err(Refusal { why: Why::RingFull, .. })), "a full queue issued an effect: {r:?}");
        assert_eq!(ran.load(Ordering::Relaxed), 0, "a refused effect reached the device");
        let lost0 = logger_latch_stats().1;
        log_safety_violation(SAFETY_ESTOP, 2, 0xF0);
        assert_eq!(logger_latch_stats().1, lost0, "the latch found no slot in the reserve");
        cpu_for_test(Some(1));
        issue0(&effect(Class::Reversible, 2000), || { ran.fetch_add(1, Ordering::Relaxed); })
            .expect("another CPU's queue is not full");
        assert_eq!(ran.load(Ordering::Relaxed), 1);
        cpu_for_test(None);
        flush_all();
        let files = medium::durable();
        let mut want: Vec<u32> = (100..100 + LIMIT as u32).collect();
        want.push(2000);
        assert_eq!(effect_records(&files).iter().map(|e| e.a0).collect::<Vec<_>>(), want);
        assert_eq!(estop_details(&files), vec![0xF0]);
    }

    // REQ: SC-REC-004
    /// RAM survives the fault, so a cut flush still holds the record for the next pass.
    /// **Canary** `durable-staging-canary`: the batch leaves RAM before the
    /// write, so a cut inside the write loses it and this goes red.
    /// By hand: skip the sync again of a pass that has nothing new to write
    /// (`flush_one_batch`); a cut after the write took the record (step 3)
    /// then leaves it pending, red.
    #[test]
    fn a_cut_flush_keeps_its_records_for_the_next_pass() {
        let _g = fresh();
        for cut_at in 1..=4u32 {
            fresh_in_place();
            cpu_for_test(Some(0));
            log_error(1, 1, 1);
            cpu_for_test(Some(1));
            logger_set_rt_probe(rt_yes);
            assert_eq!(log_safety_violation_durable(SAFETY_ESTOP, 2, 0xC0 + cut_at), Err(LogStorageError::Deferred));
            logger_set_rt_probe(rt_no);
            cpu_for_test(Some(0));
            log_error(2, 2, 2);
            cpu_for_test(None);
            let (durable0, _, _) = logger_latch_stats();
            medium::with(|m| m.cut_in = Some(cut_at));
            let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { logger_flusher_pass(); }));
            medium::with(|m| m.cut_in = None);
            assert!(run.is_err_and(|p| p.is::<PowerCut>()), "cut at {cut_at}: the pass was not cut");
            assert!(durable_record_pending(), "cut at {cut_at}: the latch record is called durable");
            assert_eq!(logger_latch_stats().0, durable0, "cut at {cut_at}: announced before an fsync covered it");
            logger_flusher_pass();
            assert!(!durable_record_pending(), "cut at {cut_at}: the next pass did not make it durable");
            assert_eq!(logger_latch_stats().0, durable0 + 1, "cut at {cut_at}: not announced once");
            let got = estop_details(&medium::durable());
            assert!(got.contains(&(0xC0 + cut_at)), "cut at {cut_at}: the latch record was lost: {got:x?}");
        }
    }

    /// **Canary** `durable-spill-canary`: no record leaves its own queue; the
    /// stop and the latch are lost (red).
    #[test]
    fn a_full_queue_hands_a_stop_and_a_latch_to_another_queue_in_order() {
        let _g = fresh();
        cpu_for_test(Some(0));
        for i in 0..LIMIT as u32 {
            issue0(&effect(Class::Reversible, 100 + i), || ()).unwrap();
        }
        for k in 0..QUEUE_SAFETY_RESERVE as u32 {
            log_safety_violation(SAFETY_ESTOP, 1, 0xA0 + k);
        }
        let lost0 = logger_latch_stats().1;
        let dropped0 = logger_analytics().events_dropped;
        issue0(&effect(Class::Safe, 9000), || ()).expect("a stop");
        log_safety_violation(SAFETY_ESTOP, 2, 0xF1);
        cpu_for_test(None);
        assert_eq!(logger_latch_stats().1, lost0, "the latch was lost with another queue empty");
        assert_eq!(logger_analytics().events_dropped, dropped0, "the stop's record was lost with another queue empty");
        flush_all();
        let files = medium::durable();
        let tags: Vec<u32> = effect_records(&files).iter().map(|e| e.a0).collect();
        let mut want: Vec<u32> = (100..100 + LIMIT as u32).collect();
        want.push(9000);
        assert_eq!(tags, want);
        let mut latches: Vec<u32> = (0..QUEUE_SAFETY_RESERVE as u32).map(|k| 0xA0 + k).collect();
        latches.push(0xF1);
        assert_eq!(estop_details(&files), latches);
    }

    /// **Canary** `durable-nowake-canary`: no push asks (red).
    #[test]
    fn a_push_that_reaches_the_watermark_asks_for_a_flush() {
        let _g = fresh();
        cpu_for_test(Some(0));
        let r0 = flush_requests_for_test();
        for _ in 0..LOG_FLUSH_WATERMARK - 1 {
            log_error(5, 5, 0);
        }
        assert_eq!(flush_requests_for_test(), r0, "a push below the watermark asked for a flush");
        log_error(5, 5, 1);
        cpu_for_test(None);
        assert!(flush_requests_for_test() > r0, "the push that reached the watermark did not ask for a flush");
    }

    #[derive(Clone, Copy, Debug)]
    enum Op { Reversible, Stop, Ordinary, Estop, Release, DurableRt, DurableNonRt, Flush }

    // REQ: SC-REC-001
    /// A safety record pushed while fewer than half the reserve had been pushed since the last flush is kept. Stops take the other half.
    /// **Canary** `ring-reserve-canary`: the ring fills with effects and the
    /// next safety record is lost.
    #[test]
    fn no_committed_effect_is_ever_evicted_over_random_sequences() {
        let _g = fresh();
        let mut rng = Lcg(0xB1_5EED_0016);
        let ops = [Op::Reversible, Op::Stop, Op::Ordinary, Op::Estop, Op::Release,
                   Op::DurableRt, Op::DurableNonRt, Op::Flush];
        let fill = [Op::Reversible, Op::Reversible, Op::Reversible, Op::Reversible, Op::Reversible,
                    Op::Reversible, Op::Reversible, Op::Reversible, Op::Stop, Op::Ordinary];
        let safety = [Op::Estop, Op::Release, Op::DurableRt];
        let mut refusals = 0u32;
        let mut safety_pushed = 0u32;
        for seq in 0..1000u32 {
            fresh_in_place();
            let mut committed: Vec<u32> = Vec::new();
            let mut since_flush = 0usize;
            let mut next_tag = 0u32;
            // Half the sequences never flush: they fill the ring with effects
            // for as long as it takes to reach the limit, then push safety
            // records into a queue at its limit.
            let bias = rng.next() % 2 == 0;
            let fill_steps = 100 + (rng.next() % 100) as u32;
            let total = if bias { fill_steps + 1 + (rng.next() % 12) as u32 } else { 20 + (rng.next() % 300) as u32 };
            for step in 0..total {
                let op = if bias && step < fill_steps { fill[(rng.next() % fill.len() as u64) as usize] }
                         else if bias { safety[(rng.next() % safety.len() as u64) as usize] }
                         else { ops[(rng.next() % ops.len() as u64) as usize] };
                let len_before = logger_ring_len();
                let lost0 = logger_latch_stats().1;
                match op {
                    Op::Reversible | Op::Stop => {
                        let class = if matches!(op, Op::Stop) { Class::Safe } else { Class::Reversible };
                        let tag = next_tag; next_tag += 1;
                        match issue0(&effect(class, tag), || ()) {
                            Ok(()) if class == Class::Reversible => committed.push(tag),
                            Ok(()) => {}
                            Err(_) => {
                                refusals += 1;
                                assert!(len_before >= LIMIT, "seq {seq} step {step}: refused with {len_before} queued");
                            }
                        }
                    }
                    Op::Ordinary => log_error(4, 4, step),
                    Op::Estop | Op::Release | Op::DurableRt | Op::DurableNonRt => {
                        let action = if matches!(op, Op::Release) { 3 } else { 1 };
                        let latching = action != 3;
                        let needs = since_flush < QUEUE_SAFETY_RESERVE / 2;
                        safety_pushed += 1;
                        match op {
                            Op::DurableRt => {
                                logger_set_rt_probe(rt_yes);
                                let _ = log_safety_violation_durable(SAFETY_ESTOP, action, 0xE000 + step);
                                logger_set_rt_probe(rt_no);
                            }
                            Op::DurableNonRt => {
                                let _ = log_safety_violation_durable(SAFETY_ESTOP, action, 0xE000 + step);
                            }
                            _ => log_safety_violation(SAFETY_ESTOP, action, 0xE000 + step),
                        }
                        since_flush += 1;
                        if matches!(op, Op::DurableNonRt) { since_flush = 0; }
                        if needs && latching {
                            assert_eq!(logger_latch_stats().1, lost0,
                                "seq {seq} step {step}: a safety record was lost with only {} pushed since the last flush", since_flush - 1);
                        }
                    }
                    Op::Flush => { logger_flusher_pass(); since_flush = 0; }
                }
            }
            logger_flusher_pass();
            let tags: Vec<u32> = effect_records(&medium::durable()).iter().map(|e| e.a0).collect();
            // Safe effects may also be on the medium; only the reversible ones
            // are promised.
            let reversible: Vec<u32> = tags.into_iter().filter(|t| committed.contains(t)).collect();
            assert_eq!(reversible, committed, "seq {seq}: a committed effect record was evicted");
        }
        assert!(refusals > 100, "the model refused only {refusals} effects, the limit was rarely met");
        assert!(safety_pushed > 1000);
    }

    /// Same sequence every run.
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            self.0 >> 33
        }
    }

    static DEVICE: Mutex<Vec<u32>> = Mutex::new(Vec::new());

    /// Two steps bracket the effect. A cut before the first leaves the device alone.
    /// A cut after the second means the effect happened, then the power went.
    fn device_write(tag: u32) {
        medium::step();
        DEVICE.lock().unwrap_or_else(|e| e.into_inner()).push(tag);
        medium::step();
    }

    // REQ: SC-REC-003
    /// A record is durable only after a flush, so a power cut that loses RAM can lose it. Durability is not asserted here.
    /// Both outcomes have to show up in every class: a record with no effect, and an effect with its record.
    /// Canary `effect-issue-before-commit-canary`: the op runs first, a cut
    /// after it leaves an effect nobody recorded, and this goes red.
    #[test]
    fn a_power_cut_never_leaves_an_effect_without_its_record() {
        let _g = fresh();
        let mut rng = Lcg(0x5EED_B1_0001);
        let classes = [Class::Safe, Class::Reversible];
        // Per class: [record without effect, effect with record, run not cut].
        let mut seen = [[0u32; 3]; 2];
        let mut cuts = 0u32;

        for iteration in 0..1000u32 {
            let tag = 1_000_000 + iteration;
            fresh_in_place();
            for k in 0..rng.next() % 5 {
                issue0(&effect(Class::Reversible, k as u32), || ()).unwrap();
            }
            if rng.next() % 2 == 0 {
                logger_flusher_pass();
            }
            DEVICE.lock().unwrap_or_else(|e| e.into_inner()).clear();

            let ci = (rng.next() % 2) as usize;
            let class = classes[ci];
            // The longest run is 6 steps (a flush is write+sync, 2 steps each,
            // the device write 2): 1..=8 leaves some runs uncut.
            let cut_at = 1 + (rng.next() % 8) as u32;
            medium::with(|m| m.cut_in = Some(cut_at));

            let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                issue0(&effect(class, tag), || device_write(tag)).expect("issued");
                logger_flusher_pass();
            }));
            medium::with(|m| m.cut_in = None);
            let cut = match run {
                Ok(()) => false,
                Err(p) => {
                    assert!(p.is::<PowerCut>(), "the run failed for a reason other than the cut");
                    true
                }
            };
            cuts += cut as u32;

            // What a fault that keeps RAM leaves: also the ring and the cache.
            logger_flusher_pass();
            let in_pipeline = effect_records(&medium::pipeline()).iter().any(|e| e.a0 == tag);
            let applied = DEVICE.lock().unwrap_or_else(|e| e.into_inner()).contains(&tag);

            assert!(!applied || in_pipeline,
                "iteration {iteration} ({class:?}, cut at step {cut_at}): the effect reached the device with no record");
            let row = &mut seen[ci];
            row[2] += !cut as u32;
            row[1] += applied as u32;
            row[0] += (!applied && in_pipeline) as u32;
        }
        assert!(cuts > 400 && cuts < 1000, "the model cut {cuts} of 1000 runs");
        for (ci, c) in classes.iter().enumerate() {
            assert!(seen[ci][0] > 0, "{c:?}: no cut ever fell between the record and the effect, the model is blind to that side");
            assert!(seen[ci][1] > 0, "{c:?}: no cut ever fell after the effect, the model is blind to that side");
            assert!(seen[ci][2] > 0, "{c:?}: no run ever finished");
        }
    }

    static ROBOT_KINDS: azos_ext_api::Manifest = azos_ext_api::Manifest {
        name: "robot-kinds",
        api_level: azos_ext_api::API_LEVEL,
        providers: &[azos_ext_api::Provider {
            name: "robot actuators",
            kinds: &[KIND_MOTOR, effect_gate::KIND_PAYLOAD, effect_gate::KIND_ESC],
            stop: || {},
            panic_stop: || {},
            on_latch: None,
            ready: None,
        }],
        hooks: &[],
    };

    fn served() -> std::sync::MutexGuard<'static, ()> {
        let g = crate::ext_conformance::fresh();
        crate::ext_conformance::install(&ROBOT_KINDS);
        g
    }

    fn device(kind: u8, class: Class, tag: u32) -> Effect {
        Effect { kind, class, subject: 2, tid: 9, a0: tag, a1: 0 }
    }

    // REQ: SC-GATE-002
    /// Canary `effect-issue-before-commit-canary`: the op first, the ring still
    /// empty inside it.
    #[test]
    fn a_served_payload_or_esc_write_runs_after_its_record() {
        let _g = served();
        for kind in [effect_gate::KIND_PAYLOAD, effect_gate::KIND_ESC] {
            for class in [Class::Safe, Class::Reversible] {
                let before = logger_ring_len();
                let seen = std::cell::Cell::new(usize::MAX);
                let ran = effect_gate::issue_served(&device(kind, class, 1), &mut || {
                    seen.set(logger_ring_len());
                    true
                });
                assert!(ran, "kind {kind} {class:?}: refused");
                assert_eq!(seen.get(), before + 1, "kind {kind} {class:?}: the write ran before its record");
            }
        }
        flush_all();
        let kinds: Vec<(u8, Class)> = effect_records(&medium::durable()).iter().map(|e| (e.kind, e.class)).collect();
        assert_eq!(kinds, vec![
            (effect_gate::KIND_PAYLOAD, Class::Safe), (effect_gate::KIND_PAYLOAD, Class::Reversible),
            (effect_gate::KIND_ESC, Class::Safe), (effect_gate::KIND_ESC, Class::Reversible)]);
    }

    // REQ: SC-GATE-004
    /// A stop is fenced like any effect. Canary `effect-wmb-canary`.
    #[test]
    fn a_safe_op_runs_after_the_gate_fenced_its_record() {
        use std::sync::atomic::Ordering::Relaxed;
        let _g = fresh();
        let before = effect_gate::WMB_CALLS.load(Relaxed);
        let seen = std::cell::Cell::new(0);
        issue0(&effect(Class::Safe, 1), || seen.set(effect_gate::WMB_CALLS.load(Relaxed))).expect("issued");
        assert!(seen.get() > before, "a stop ran with no fence after its record");
    }

    // REQ: SC-GATE-001 SC-GATE-003
    #[test]
    fn a_full_ring_refuses_a_payload_start_and_never_a_stop() {
        let _g = served();
        for i in 0..LIMIT as u32 {
            issue0(&effect(Class::Reversible, i), || ()).unwrap();
        }
        let ran = AtomicU32::new(0);
        let started = effect_gate::issue_served(&device(effect_gate::KIND_PAYLOAD, Class::Reversible, 2), &mut || {
            ran.fetch_add(1, Ordering::Relaxed);
            true
        });
        assert!(!started && ran.load(Ordering::Relaxed) == 0, "a start went through a full ring");
        let stopped = effect_gate::issue_served(&device(effect_gate::KIND_PAYLOAD, Class::Safe, 3), &mut || {
            ran.fetch_add(1, Ordering::Relaxed);
            true
        });
        assert!(stopped && ran.load(Ordering::Relaxed) == 1, "a full ring stopped a pump stop");
    }

    // REQ: SC-GATE-001
    /// A Safe effect of an unserved kind still records and runs. Canary `unserved-safe-canary`: it is refused.
    #[test]
    fn a_safe_payload_effect_runs_even_when_no_provider_serves_its_kind() {
        let _g = crate::ext_conformance::fresh();
        let ran = AtomicU32::new(0);
        let issued = effect_gate::issue_served(&device(effect_gate::KIND_PAYLOAD, Class::Safe, 5), &mut || {
            ran.fetch_add(1, Ordering::Relaxed);
            true
        });
        assert!(issued && ran.load(Ordering::Relaxed) == 1, "a stop was skipped");
    }

    #[test]
    fn a_payload_effect_is_refused_without_a_provider_for_its_kind() {
        let _g = crate::ext_conformance::fresh();
        let ran = AtomicU32::new(0);
        let issued = effect_gate::issue_served(&device(effect_gate::KIND_PAYLOAD, Class::Reversible, 4), &mut || {
            ran.fetch_add(1, Ordering::Relaxed);
            true
        });
        assert!(!issued && ran.load(Ordering::Relaxed) == 0);
    }
}

#[cfg(test)]
mod allow_reasons;
