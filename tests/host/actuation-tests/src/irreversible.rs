// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host-side tests for `Class::Irreversible` (Kconfig `EFFECT_IRREVERSIBLE_DURABLE`,
//! feature `effect-irreversible-durable`): an unlink, a cut below a file's
//! size and the OTA slot switch have their record on the medium before the op
//! runs, on every envelope row. The medium has a volatile write cache and a
//! power cut loses it (`medium`), so "durable" here is what `medium::durable()`
//! holds.
//!
//! The option ON is `--features effect-irreversible-durable`; the OFF tests
//! run in the default build and pin today's behaviour (a reversible effect,
//! unrecorded on a `full` row).
//!
//! **Canaries** (each turns its test red):
//! `irreversible-no-wait-canary`: the record is queued, not waited for.
//! `irreversible-full-row-canary`: a `full` row skips the record.
//! `irreversible-ignores-failure-canary`: the op runs though the record is not durable.
//! `irreversible-off-canary` (build with the option OFF): the effects are irreversible anyway.
//! `irreversible-inactive-canary`: with no recorder the effect runs unrecorded.

use crate::effect_gate::{self, class_of, Class, Effect, Timing, KIND_OTA_APPLY, KIND_STORAGE_DELETE};
use crate::logger::*;
use crate::medium;
use crate::tests::{effect, fresh};
use azos_common::envelope::{DeleteOp, OtaOp};
use std::cell::Cell;

fn unlink(tag: u32) -> Effect {
    Effect {
        kind: KIND_STORAGE_DELETE,
        class: class_of(KIND_STORAGE_DELETE, DeleteOp::Unlink as u16),
        subject: DeleteOp::Unlink as u16,
        tid: 9,
        a0: tag,
        a1: 0,
    }
}

fn issue(e: &Effect, op: impl FnOnce()) -> Result<(), effect_gate::Refusal> {
    effect_gate::issue(e, &Timing::NONE, || (op(), true))
}

/// Effect records in the bytes that reached the medium proper.
fn durable_effects() -> Vec<Effect> {
    let mut out = Vec::new();
    for f in medium::durable() {
        for rec in f.get(LOG_FILE_HEADER_BYTES..).unwrap_or(&[]).chunks_exact(LOG_RECORD_SIZE) {
            let r = LogRecord::decode(rec.try_into().unwrap());
            if r.kind == LOG_EVT_ACTUATOR_CMD && r.flags == LOG_FLAG_EFFECT {
                out.push(Effect::from_payload(&r.payload).expect("a known class"));
            }
        }
    }
    out
}

/// The class byte of an irreversible effect's record reads back.
#[test]
fn an_irreversible_record_reads_back_with_its_class() {
    let e = Effect { kind: KIND_OTA_APPLY, class: Class::Irreversible, subject: 2, tid: 5, a0: 1, a1: 0 };
    assert_eq!(Effect::from_payload(&e.payload()), Some(e));
    let mut p = e.payload();
    p[1] = 3;
    assert_eq!(Effect::from_payload(&p), None, "a class this build does not know");
}

/// A reversible record is still in RAM when its op runs, with the option on or
/// off: the window `Documentation/effects.md` D1 names for the other classes.
#[test]
fn a_reversible_record_is_in_ram_when_its_op_runs() {
    let _g = fresh();
    let e = effect(Class::Reversible, 1);
    let seen = Cell::new(usize::MAX);
    issue(&e, || seen.set(durable_effects().len())).expect("issued");
    assert_eq!(seen.get(), 0, "a reversible record is not flushed before its op");
    assert_eq!(logger_ring_len(), 1);
}

/// The boot reads the pstore region into `/fat/CRASH.LOG` only after the
/// flight recorder starts: a rotation of the log is an irreversible effect,
/// which is refused while there is no recorder, and the crash record would
/// stay in RAM.
#[test]
fn pstore_recovery_follows_the_recorder() {
    let src = include_str!("../../../../kernel/src/boot/devices.rs");
    let code: String = src.lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n");
    let recorder = code.find("install_flight_recorder();").expect("the boot starts the recorder");
    let recover = code.find("pstore::recover();").expect("the boot recovers the region");
    assert!(recorder < recover, "pstore::recover runs before install_flight_recorder");
    assert_eq!(code.matches("pstore::recover();").count(), 1);
}

#[cfg(feature = "effect-irreversible-durable")]
mod on {
    use super::*;
    use crate::effect_gate::{Why, KIND_NET_EGRESS};
    use crate::medium::PowerCut;
    use crate::tests::fresh_in_place;

    fn restricted(_tid: u32, _kind: u8) -> u8 {
        3
    }

    /// Which effects are irreversible: every delete op and the OTA switch.
    #[test]
    fn every_delete_op_and_the_ota_switch_are_irreversible_and_nothing_else_is() {
        assert_eq!(class_of(KIND_STORAGE_DELETE, DeleteOp::Unlink as u16), Class::Irreversible);
        assert_eq!(class_of(KIND_STORAGE_DELETE, DeleteOp::Truncate as u16), Class::Irreversible);
        assert_eq!(class_of(KIND_OTA_APPLY, OtaOp::Switch as u16), Class::Irreversible);
        assert_eq!(class_of(KIND_STORAGE_DELETE, DeleteOp::Replace as u16), Class::Irreversible);
        assert_eq!(class_of(KIND_STORAGE_DELETE, DeleteOp::SnapshotDrop as u16), Class::Irreversible);
        assert_eq!(class_of(KIND_OTA_APPLY, OtaOp::Stage as u16), Class::Reversible);
        assert_eq!(class_of(KIND_NET_EGRESS, 0), Class::Reversible);
    }

    /// On a `full` row (no probe: nothing holds the Domain) the record is on
    /// the medium when the op runs, and the queue holds nothing.
    /// Canary `irreversible-no-wait-canary` (queued, not waited for) and
    /// `irreversible-full-row-canary` (not recorded at all): red.
    #[test]
    fn an_irreversible_record_is_durable_when_the_op_runs_on_a_full_row() {
        let _g = fresh();
        effect_gate::clear_envelope_probe_for_test();
        let e = unlink(77);
        let seen = Cell::new(Vec::new());
        issue(&e, || seen.set(durable_effects())).expect("issued");
        assert_eq!(seen.take(), vec![e], "the record was not on the medium when the op ran");
        assert_eq!(logger_ring_len(), 0);
    }

    /// The cut model: a power cut at any step, then the medium after the cut.
    /// Whenever the op ran, the record survived.
    /// Canary `irreversible-no-wait-canary`: the op ran, the record died in RAM.
    #[test]
    fn a_power_cut_after_the_op_keeps_an_irreversible_record() {
        let _g = fresh();
        effect_gate::clear_envelope_probe_for_test();
        let (mut ran_cut, mut ran_whole) = (0, 0);
        for cut_at in 1..=12u32 {
            fresh_in_place();
            let e = unlink(1000 + cut_at);
            let ran = Cell::new(false);
            medium::with(|m| m.cut_in = Some(cut_at));
            let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = issue(&e, || {
                    ran.set(true);
                    medium::step();
                });
            }));
            medium::with(|m| m.cut_in = None);
            let cut = match run {
                Ok(()) => false,
                Err(p) => {
                    assert!(p.is::<PowerCut>(), "the run failed for a reason other than the cut");
                    true
                }
            };
            if ran.get() {
                assert!(durable_effects().contains(&e), "cut {cut_at}: the op ran and its record did not survive");
                if cut { ran_cut += 1 } else { ran_whole += 1 }
            }
        }
        assert!(ran_cut > 0 && ran_whole > 0, "the model must cut after the op and also run whole");
    }

    /// An effect whose record cannot be made durable does not run and is
    /// refused with a receipt: a failing fsync, and a caller that may not block.
    /// Canary `irreversible-ignores-failure-canary`: the op runs anyway.
    #[test]
    fn an_irreversible_op_does_not_run_when_its_record_cannot_be_made_durable() {
        let _g = fresh();
        effect_gate::clear_envelope_probe_for_test();
        medium::with(|m| m.fsync_fails = true);
        let ran = Cell::new(false);
        let r = issue(&unlink(5), || ran.set(true));
        medium::with(|m| m.fsync_fails = false);
        assert_eq!(r.map_err(|f| f.why), Err(Why::NotDurable));
        assert!(!ran.get(), "the op ran though its record was not durable");

        fn rt_yes() -> bool { true }
        logger_set_rt_probe(rt_yes);
        let r = issue(&unlink(6), || ran.set(true));
        assert_eq!(r.as_ref().map_err(|f| f.why), Err(Why::NotDurable), "a real-time caller cannot wait");
        assert_ne!(r.unwrap_err().receipt, 0, "the refusal has a receipt");
        assert!(!ran.get());
    }

    /// A rename over a file and a snapshot drop are held to the same rule as an
    /// unlink: a caller that may not block gets `NotDurable`, and the op does
    /// not run. Canary `irreversible-ignores-failure-canary`: the op runs anyway.
    #[test]
    fn a_replace_and_a_snapshot_drop_do_not_run_when_their_record_cannot_be_made_durable() {
        let _g = fresh();
        effect_gate::clear_envelope_probe_for_test();
        fn rt_yes() -> bool { true }
        logger_set_rt_probe(rt_yes);
        for op in [DeleteOp::Replace, DeleteOp::SnapshotDrop] {
            let e = Effect {
                kind: KIND_STORAGE_DELETE,
                class: class_of(KIND_STORAGE_DELETE, op as u16),
                subject: op as u16,
                tid: 9,
                a0: 1,
                a1: 0,
            };
            let ran = Cell::new(false);
            let r = issue(&e, || ran.set(true));
            assert_eq!(r.map_err(|f| f.why), Err(Why::NotDurable));
            assert!(!ran.get());
        }
    }

    /// A queue at its limit is drained by the caller, so a dev image's unlink
    /// is not refused for a full recorder; when the medium fails the drain
    /// makes room but the record is not durable, and the op does not run.
    #[test]
    fn a_full_queue_is_drained_by_an_irreversible_caller_before_it_is_refused() {
        let _g = fresh();
        effect_gate::clear_envelope_probe_for_test();
        let reversible = |k: u32| effect(Class::Reversible, k);
        let mut k = 0;
        while issue(&reversible(k), || ()).is_ok() {
            k += 1;
        }
        assert!(issue(&unlink(1), || ()).is_ok(), "the caller's drain made room");

        let mut k = 0;
        while issue(&reversible(k), || ()).is_ok() {
            k += 1;
        }
        medium::with(|m| m.fsync_fails = true);
        let ran = Cell::new(false);
        let r = issue(&unlink(2), || ran.set(true));
        medium::with(|m| m.fsync_fails = false);
        assert_eq!(r.map_err(|f| f.why), Err(Why::NotDurable));
        assert!(!ran.get());
    }

    /// An envelope row that forbids the effect refuses it before anything is
    /// recorded: durability does not widen what a Domain may do.
    #[test]
    fn a_contained_row_refuses_an_irreversible_effect_with_no_record() {
        let _g = fresh();
        effect_gate::set_envelope_probe(restricted);
        let ran = Cell::new(false);
        let r = issue(&unlink(3), || ran.set(true));
        effect_gate::clear_envelope_probe_for_test();
        assert_eq!(r.map_err(|f| f.why), Err(Why::Envelope));
        assert!(!ran.get());
        assert_eq!(logger_ring_len(), 0);
        assert!(durable_effects().is_empty());
    }

    /// With no recorder (no medium opened) an unlink is refused with a receipt
    /// and does not run, the dry run says the same, and a reversible effect
    /// still runs. Canary `irreversible-inactive-canary`: red.
    #[test]
    fn no_recorder_refuses_an_unlink() {
        let _g = fresh();
        effect_gate::clear_envelope_probe_for_test();
        logger_shutdown();
        let ran = Cell::new(false);
        let r = issue(&unlink(10), || ran.set(true));
        assert_eq!(r.as_ref().map_err(|f| f.why), Err(Why::NotDurable));
        assert_ne!(r.unwrap_err().receipt, 0, "the refusal has a receipt");
        assert!(!ran.get(), "the unlink ran with no record");
        assert_eq!(effect_gate::dry_run(&unlink(11), &Timing::NONE).why, Some(Why::NotDurable));
        issue(&effect(Class::Reversible, 2), || ran.set(true)).expect("a reversible effect still runs");
        assert!(ran.get());
    }

    /// The dry run reports route 4 (durable) and changes nothing.
    #[test]
    fn a_dry_run_names_the_durable_route() {
        let _g = fresh();
        effect_gate::clear_envelope_probe_for_test();
        let r = effect_gate::dry_run(&unlink(4), &Timing::NONE);
        assert_eq!(r.numbers[1], 4);
        assert_eq!(logger_ring_len(), 0);
    }
}

#[cfg(not(feature = "effect-irreversible-durable"))]
mod off {
    use super::*;

    /// Option off: no effect is irreversible, so the effects keep today's class.
    /// Canary `irreversible-off-canary`: red.
    #[test]
    fn with_the_option_off_nothing_is_irreversible() {
        for (kind, op) in [
            (KIND_STORAGE_DELETE, DeleteOp::Unlink as u16),
            (KIND_STORAGE_DELETE, DeleteOp::Truncate as u16),
            (KIND_STORAGE_DELETE, DeleteOp::Replace as u16),
            (KIND_STORAGE_DELETE, DeleteOp::SnapshotDrop as u16),
            (KIND_OTA_APPLY, OtaOp::Switch as u16),
        ] {
            assert_eq!(class_of(kind, op), Class::Reversible);
        }
    }

    /// Option off, no recorder: an unlink still runs, unrecorded.
    /// Canary `irreversible-off-canary`: red.
    #[test]
    fn no_recorder_still_runs_unlinks() {
        let _g = fresh();
        effect_gate::clear_envelope_probe_for_test();
        logger_shutdown();
        let ran = Cell::new(false);
        issue(&unlink(12), || ran.set(true)).expect("issued");
        assert!(ran.get());
    }

    /// Option off, a `full` row: the unlink is not recorded (a full queue
    /// cannot refuse it); under a restricting row it is queued, not flushed.
    #[test]
    fn with_the_option_off_an_unlink_on_a_full_row_leaves_no_record() {
        let _g = fresh();
        effect_gate::clear_envelope_probe_for_test();
        let ran = Cell::new(false);
        issue(&unlink(8), || ran.set(true)).expect("issued");
        assert!(ran.get());
        assert_eq!(logger_ring_len(), 0, "a full row records nothing");
        assert!(durable_effects().is_empty());

        fn cautious(_: u32, _: u8) -> u8 { 1 }
        effect_gate::set_envelope_probe(cautious);
        issue(&unlink(9), || ()).expect("a cautious row lets an unlink through");
        effect_gate::clear_envelope_probe_for_test();
        assert_eq!(logger_ring_len(), 1, "queued, as any reversible effect");
        assert!(durable_effects().is_empty(), "and not flushed before the op");
    }
}

/// An op's declared effect class is the gate's class plus one, so the IDL's 0
/// is an op that declares none.
#[test]
fn idl_effect_class_plus_one() {
    assert_eq!(azos_idl::EFFECT_SAFE, Class::Safe as u8 + 1);
    assert_eq!(azos_idl::EFFECT_REVERSIBLE, Class::Reversible as u8 + 1);
    assert_eq!(azos_idl::EFFECT_IRREVERSIBLE, Class::Irreversible as u8 + 1);
    assert_eq!(azos_idl::EFFECT_UNDECLARED, 0);
}
