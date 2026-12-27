// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An unfinished control machine on a real board starts held: no warrant releases it, a stop is still taken, and the
//! record of the hold is never replayed as a stop somebody gave.
use crate::estop::{self, Release, ReleaseDenial, ReleaseTarget};
use crate::logger::{estop_action_latches, logger_flush};
use crate::stop_state::warrants::{relax_signed, signed, DEVICE};
use crate::tests::fresh;
use crate::unfinished::{self, Start};
use azos_decision::ProvenanceRecord;
use ed25519_dalek::SigningKey;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};

static TOLD: AtomicU32 = AtomicU32::new(0);

fn count_told(p: &ProvenanceRecord) {
    if p.rule == azos_decision::Rule::EstopRelease as u8 && p.n[0] == estop::RELEASE_CAUSE_UNFINISHED {
        TOLD.fetch_add(1, SeqCst);
    }
}

/// A machine with the operator's key and this device's record, as a start leaves it.
fn provisioned() {
    estop::release_device_init(&DEVICE);
    assert!(estop::operator_authority_init(&SigningKey::from_bytes(&[0x51; 32]).verifying_key().to_bytes()));
    TOLD.store(0, SeqCst);
    azos_decision::set_durable_sink(count_told);
}

fn done() {
    estop::test_lift_unfinished();
    azos_decision::set_durable_sink(|_| {});
}

/// Only a control machine on a real board the builder did not accept is held; desktop and server say nothing.
/// **Mutants** `unfinished-accepted-ignored`, `unfinished-qemu-held`: red.
#[test]
fn only_a_real_unaccepted_control_machine_is_held() {
    assert_eq!(unfinished::start(true, false, false), Start::Held);
    assert_eq!(unfinished::start(true, false, true), Start::Told);
    assert_eq!(unfinished::start(true, true, false), Start::Told);
    assert_eq!(unfinished::start(false, false, false), Start::Silent);
    assert_eq!(unfinished::start(false, true, false), Start::Silent);
}

/// Held: every kind of signed release is refused with its own reason, each kind recorded once, and the latch stays.
/// **Mutants** `unfinished-release-judged`, `unfinished-told-every-time`, `unfinished-not-held`: red.
#[test]
fn held_start_refuses_every_release() {
    let _g = fresh();
    provisioned();
    unfinished::apply(Start::Held);
    assert!(estop::estop_is_active() && estop::unfinished_held());
    let a = estop::estop_arming();
    for nonce in [10, 11] {
        assert_eq!(estop::release_by_warrant(a, None, nonce, &signed(ReleaseTarget::Latch { arming: a }, nonce)),
                   Err(ReleaseDenial::Unfinished));
    }
    let hold = ReleaseTarget::Hold { kind: 1, subject: 0 };
    assert_eq!(estop::verify_operator_release_of(hold, 12, &signed(hold, 12)).err(), Some(ReleaseDenial::Unfinished));
    assert_eq!(estop::verify_operator_relax(7, &[], 13, &relax_signed(7, 13)).err(), Some(ReleaseDenial::Unfinished));
    assert_eq!(estop::verify_operator_release_of(ReleaseTarget::Latch { arming: a }, 14, &[0; estop::RELEASE_SIG_BYTES]).err(),
               Some(ReleaseDenial::Unfinished), "an unsigned release is told the same reason");
    assert_eq!(TOLD.load(SeqCst), 3, "the latch, a held device and a relaxation, once each");
    assert_eq!(estop::release_nonce_floor(), 0, "a refused warrant spends no nonce");
    assert!(estop::estop_is_active());
    done();
}

/// The release rule itself refuses while held, whatever proof reaches it.
/// **Mutant** `unfinished-rule-releases`: red.
#[test]
fn held_start_release_rule_takes_nothing() {
    let _g = fresh();
    unfinished::apply(Start::Held);
    let a = estop::estop_arming();
    assert_eq!(estop::estop_release_if(estop::ReleaseAuthority::for_test_arming(a)), Release::NotAtArming);
    assert!(estop::estop_is_active());
    done();
}

/// Accepted, or on QEMU: the same warrant releases the latch as on any start.
/// **Mutant** `unfinished-always-held`: red.
#[test]
fn told_start_takes_the_release() {
    let _g = fresh();
    provisioned();
    unfinished::apply(Start::Told);
    assert!(!estop::estop_is_active() && !estop::unfinished_held());
    unfinished::boot();
    assert!(!estop::estop_is_active(), "the host stands for the QEMU development build, where nothing changes");
    estop::estop_activate();
    let a = estop::estop_arming();
    assert_eq!(estop::release_by_warrant(a, None, 20, &signed(ReleaseTarget::Latch { arming: a }, 20)), Ok(Release::Cleared));
    assert_eq!(TOLD.load(SeqCst), 0);
    done();
}

/// A stop is never refused: it arms the held latch again, and a hold is not a stop the next start replays.
/// **Mutants** `unfinished-stop-refused`, `unfinished-record-latches`: red.
#[test]
fn held_start_still_takes_a_stop() {
    let _g = fresh();
    unfinished::apply(Start::Held);
    let a = estop::estop_arming();
    assert!(!estop::estop_stop(estop::ESTOP_ACTION_KILL_SWITCH, 0), "held already, so the caller writes no record");
    assert!(estop::estop_arming() > a, "the stop armed the latch again");
    assert!(estop::estop_is_active());
    assert_eq!(estop_action_latches(estop::ESTOP_ACTION_UNFINISHED), None);
    let _ = logger_flush();
    done();
}
