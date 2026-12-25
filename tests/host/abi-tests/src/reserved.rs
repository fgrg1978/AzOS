// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The places `azos_abi::reserved` keeps are free, and a program that sets one is refused.

use azos_abi::budget::{ResourceKind, ENERGY, NEXT_FREE};
use azos_abi::ipc_msg::*;
use azos_abi::permit::{permit_check_tail, INTENT_RECORD_KIND, PERMIT_ID_BYTES};
use azos_abi::reserved::*;
use azos_abi::syscall_nr::{unused_args_zero, CAP_REVOKE_PENDING, SYS_CAP_REVOKE};
use azos_abi::ushell::{SpawnReq, SPAWN_F_DOMAIN_CAP, SPAWN_F_KNOWN, SPAWN_REQ_VERSION};
use azos_abi::version::Header;

/// Mutants: `msg-outcome-sendable`, `msg-outcome-held-sendable`.
#[test]
fn kept_outcome_bits_are_free() {
    let taken = MSG_KEEP | MSG_HANDOVER | MSG_FOR | MSG_BADGED | MSG_MORE | MSG_LATE;
    assert_eq!((taken & MSG_OUTCOME_MASK, MSG_SEND_FLAGS & MSG_OUTCOME_MASK), (0, 0));
    let outcomes =
        [OUTCOME_UNCERTAIN, OUTCOME_AUTHORISED, OUTCOME_SENT, OUTCOME_CONFIRMED, OUTCOME_HELD, OUTCOME_RELEASED, OUTCOME_DROPPED];
    assert_eq!(outcomes, [0, 1, 2, 3, 4, 5, 6], "a reply that says nothing is uncertain");
    assert!(outcomes.iter().all(|o| o << MSG_OUTCOME_SHIFT & !MSG_OUTCOME_MASK == 0));
}

/// A send names a call in `origin` when it is made for another, and only then: with one of the two alone it is refused. A writer of
/// minor 3 declares no request and reads none.
///
/// Mutants: `msg-origin-without-flag`, `msg-for-nobody`.
#[test]
fn origin_goes_with_its_flag() {
    let sent = |flags, origin, label_wide| MsgDesc { version: MSG_VERSION, flags, origin, label_wide, ..MsgDesc::default() }.sent_tail();
    assert!(sent(0, 0, 0) && sent(MSG_KEEP, 0, 0) && sent(MSG_FOR, 7, 0) && sent(MSG_FOR | MSG_KEEP, 7, 0));
    assert!(!sent(0, 7, 0) && !sent(MSG_KEEP, 7, 0) && !sent(MSG_FOR, 0, 0));
    assert!(!sent(MSG_FOR, 7, 1) && !sent(0, 0, 1));
    let minor3 = Header::new(MSG_MAJOR, MSG_MINOR_ENDPOINT, MSG_MIN_SIZE);
    assert!(MsgDesc { version: minor3, ..MsgDesc::default() }.well_formed());
    assert_eq!((MsgDesc::read_len(minor3), MsgDesc::write_back_len(minor3)), (MSG_MIN_SIZE, MSG_MIN_SIZE));
    assert_eq!(MsgDesc::unknown_len(minor3), Some(0));
}

/// Mutant: `label-stays-ignored`.
#[test]
fn the_stays_label_is_refused() {
    let d = MsgDesc { version: MSG_VERSION, ..MsgDesc::default() };
    assert_eq!(LABEL_WIDE_STAYS & LABEL_WIDE_SECRECY_MASK, LABEL_WIDE_STAYS);
    assert!(d.well_formed());
    assert!(!MsgDesc { label_wide: LABEL_WIDE_STAYS, ..d }.well_formed());
}

/// A program that asks for a closed child or a rehearsal never gets a plain one.
///
/// Mutants: `spawn-closed-ignored`, `spawn-rehearse-ignored`.
#[test]
fn kept_spawn_flags_are_refused() {
    let asks = |flags| SpawnReq { version: SPAWN_REQ_VERSION, flags, ..SpawnReq::default() }.check_header(8, 4096);
    assert!(asks(SPAWN_F_DOMAIN_CAP).is_ok(), "the control");
    for kept in [SPAWN_F_CLOSED, SPAWN_F_REHEARSE] {
        assert_eq!(SPAWN_F_KNOWN & kept, 0, "{kept}");
        assert!(asks(kept).is_err(), "{kept}");
        assert!(asks(SPAWN_F_DOMAIN_CAP | kept).is_err(), "{kept} beside a served flag");
    }
}

/// Mutant: `revoke-deadline-ignored`.
#[test]
fn a_revoke_deadline_is_refused() {
    let mut a = [5, 0, 0, 0, 0, 0];
    assert!(unused_args_zero(SYS_CAP_REVOKE, &a, 64));
    a[REVOKE_DEADLINE_ARG] = 1;
    assert!(!unused_args_zero(SYS_CAP_REVOKE, &a, 64));
}

/// Each answer is a value of its own, in its field.
///
/// Mutants: `place-remote-as-ring3`, `place-guest-as-remote`, `revoke-remote-as-pending`.
#[test]
fn kept_answers_are_told_apart() {
    let places = [PLACE_UNTOLD, PLACE_KERNEL, PLACE_RING3, PLACE_REMOTE, PLACE_GUEST];
    assert_eq!(places, [0, 1, 2, 3, 4]);
    assert!(places.iter().all(|p| u32::from(*p) < 1 << CAP_INFO_PLACE_BITS));
    assert_eq!(CAP_REVOKE_REMOTE & CAP_REVOKE_PENDING, 0, "two things may be owed at once");
    assert_eq!([CLOSED_LINK_CUT, CLOSED_WITHDRAWN, CLOSED_EXPIRED], [2, 3, 4], "0 is open and 1 is closed, not told why");
}

/// Mutants: `budget-kept-kind-live`, `budget-rate-as-total`.
#[test]
fn kept_budget_kinds_unknown() {
    assert_eq!([BUDGET_STORAGE_BYTES, BUDGET_EGRESS_BYTES], [NEXT_FREE, NEXT_FREE + 1]);
    for kind in [BUDGET_STORAGE_BYTES, BUDGET_EGRESS_BYTES] {
        assert_eq!(ResourceKind::from_raw(kind), None, "kind {kind}");
    }
    for kind in [ResourceKind::Memory as u8, ResourceKind::Kmem as u8, ENERGY, BUDGET_EGRESS_BYTES] {
        assert_eq!(ResourceKind::from_raw(BUDGET_RATE | kind), None, "a rate is not read as a total of {kind}");
    }
}

/// The two records of an action fill the payload with no field over another, and are found by a permit id, which is refused.
///
/// Mutants: `step-outcome-over-kind`, `permit-first-ids-served`.
#[test]
fn kept_action_records_are_refused() {
    assert_eq!([INTENT_RECORD_KIND, ACTION_RECORD_KIND, STEP_RECORD_KIND], [9, 10, 11]);
    let fields = [
        (0, PERMIT_ID_BYTES), (STEP_DEPENDS_ON, PERMIT_ID_BYTES), (STEP_APPROVER, 1), (STEP_COUNTER, 1), (STEP_ACTION_KIND, 1),
        (STEP_OUTCOME, 1), (STEP_ENERGY, 8),
    ];
    let end = fields.iter().fold(0, |at, &(start, len)| {
        assert_eq!(start, at);
        start + len
    });
    assert_eq!((end, PERMIT_ID_BYTES + ACTION_ID_BYTES), (20, 20));
    for id in 1..=4u32 {
        assert!(permit_check_tail(id.to_le_bytes()).is_err(), "permit {id}");
    }
}

/// 0 says nothing in each list, and no two entries share a number. Mutant: `approver-rule-as-person`.
#[test]
fn kept_action_words_are_distinct() {
    use action_kind::*;
    assert_eq!([UNTOLD, UPDATE, DRIVER, HELPER, AGENT], [0, 1, 2, 3, 4]);
    assert_eq!([approver::UNTOLD, approver::PERSON, approver::WITNESS, approver::RULE, approver::SECOND_OWNER], [0, 1, 2, 3, 4]);
    use counter_kind as c;
    assert_eq!([c::UNTOLD, c::MESSAGE, c::FETCH, c::PAY, c::PUT, c::LOG_IN], [0, 1, 2, 3, 4, 5]);
}
