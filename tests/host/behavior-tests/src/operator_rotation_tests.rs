// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The change of the key that releases the stop. The store beside the topology floor is one `Option` here; what a cut leaves of the real
//! one is `tests/host/topology-tests` `operator_rotation_tests`.

use super::estop::*;
use super::log_storage_mock as fsmock;
use super::logger::{self, OperatorPin};
use super::operator_key::{provision, Provision, VolumeKey};
use super::operator_rotation::*;
use azos_crypto::key_handover::{message, Proof, Rotation, SEQUENCE_MAX};
use azos_decision::Verdict;
use ed25519_dalek::{Signer, SigningKey};

const DEVICE: [u8; 16] = *b"robot-under-test";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public(k: &SigningKey) -> [u8; 32] {
    k.verifying_key().to_bytes()
}

fn old() -> SigningKey {
    key(0x42)
}

fn new() -> SigningKey {
    key(0x99)
}

fn pin(k: &SigningKey, sequence: u32) -> OperatorPin {
    OperatorPin { fp: operator_key_fp(&public(k)), sequence }
}

fn word(k: &SigningKey) -> u64 {
    u64::from_le_bytes(operator_key_fp(&public(k))[..8].try_into().unwrap())
}

/// The old key is lost, and [`new`] takes over.
fn lost(from: &SigningKey, sequence: u32) -> Rotation {
    let accepted = new().sign(&message(&DEVICE, &public(from), &public(&new()), sequence)).to_bytes();
    Rotation { previous: public(from), sequence, proof: Proof::Lost, accepted }
}

/// `signer` hands `device` over from `from` to `to`.
fn handover(signer: &SigningKey, device: &[u8; 16], from: &SigningKey, to: &SigningKey, sequence: u32) -> Rotation {
    let sig = signer.sign(&message(device, &public(from), &public(to), sequence)).to_bytes();
    // The new key's own signature is right, so a refusal is the handover's.
    let accepted = new().sign(&message(&DEVICE, &public(from), &public(&new()), sequence)).to_bytes();
    Rotation { previous: public(from), sequence, proof: Proof::Handover(sig), accepted }
}

/// No key, no recorder, and the robot obeys `held`.
fn robot(held: Option<OperatorPin>) -> super::flight_recorder::RecorderGuard {
    let g = super::flight_recorder::begin(0);
    test_reset_operator_authority();
    test_reset();
    release_device_init(&DEVICE);
    if estop_is_active() {
        estop_release(ReleaseAuthority::for_test());
    }
    operator_key_pin_seed(held);
    g
}

/// The boot's side: choose, then provision what was chosen.
fn boot(stored: Stored, to: &SigningKey, r: Option<&Rotation>) -> Choice {
    let signed = public(to);
    let choice = choose(stored, &signed, r);
    let install = match choice {
        Choice::Topology => signed,
        Choice::Until(k) | Choice::Kept(k, _) => k,
        Choice::Nobody(_) => return choice,
    };
    let _ = provision(&install, false, false, || VolumeKey::Absent);
    choice
}

/// Whether `k` would release the stop. Its nonce is spent if so.
fn releases(k: &SigningKey, nonce: u64) -> bool {
    let mut m = [0u8; RELEASE_MSG_LEN];
    let c = RELEASE_CONTEXT.len();
    m[..c].copy_from_slice(RELEASE_CONTEXT);
    m[c] = RELEASE_PURPOSE_LATCH;
    m[c + 1..c + 17].copy_from_slice(&DEVICE);
    m[c + 20..c + 28].copy_from_slice(&1u64.to_be_bytes());
    m[c + 28..].copy_from_slice(&nonce.to_be_bytes());
    verify_operator_release_for(true, ReleaseTarget::Latch { arming: 1 }, nonce, &k.sign(&m).to_bytes()).is_ok()
}

fn receipts(from: u64) -> Vec<(u8, u32, [u64; 3])> {
    (from + 1..=azos_decision::total())
        .map(|n| azos_decision::get(n).expect("a record"))
        .filter(|r| r.rule == azos_decision::Rule::EstopRelease as u8)
        .map(|r| (r.verdict, r.subject, r.n))
        .collect()
}

/// The old key signs, or it is lost and the topology key answers. Until the boot is confirmed the old key releases the stop, from then on
/// only the new one does, and one receipt says so.
#[test]
fn change_takes_effect_when_confirmed() {
    for (r, by) in [(handover(&old(), &DEVICE, &old(), &new(), 1), By::OldKey), (lost(&old(), 1), By::TopologyKey)] {
        let _g = robot(Some(pin(&old(), 0)));
        let before = azos_decision::total();
        assert_eq!(boot(Stored::Absent, &new(), Some(&r)), Choice::Until(public(&old())));
        assert!(!releases(&new(), 1) && releases(&old(), 2), "{by:?}: not confirmed yet");
        assert!(receipts(before).is_empty());

        let mut stored = None;
        assert_eq!(confirm(|p| { stored = Some(*p); true }), Confirmed::Changed(by));
        assert_eq!(stored, Some(pin(&new(), 1)));
        assert!(!releases(&old(), 3) && releases(&new(), 4), "{by:?}: confirmed");
        assert_eq!(receipts(before), [(Verdict::Admit as u8, by as u32, [RELEASE_CAUSE_KEY_ROTATED, word(&old()), word(&new())])]);
        assert_eq!(confirm(|_| panic!("stored twice")), Confirmed::Nothing);
        test_reset_operator_authority();
    }
}

/// `tools/sign/operator_handover.py` for the same keys, device and sequence printed these signatures.
#[test]
fn host_tool_signs_same_message() {
    let hex = "ec361b5559c05425a01d6c95784e3c4963d656e7cff08aaef70025a8b7f3ca55b32f24b6694c8f527200820430443fd043f3cf126246145a04a2ad29c9f9640e";
    let accepted = "d42f52e0e8e832a68b3ffffe050bb337a0b717be2e4acafb296ad0e693d87e9fe318390f6b8ebc9d5a831af47ef4e26eb9aa72b44044a618c38a1befbd455a00";
    let sig = |hex: &str| -> [u8; 64] { std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()) };
    let r = handover(&old(), &DEVICE, &old(), &new(), 1);
    assert_eq!((r.proof, r.accepted), (Proof::Handover(sig(hex)), sig(accepted)));
}

/// Whichever key answers for the old one, the holder of the new one says so for this device and this change.
///
/// **Canary.** `operator-key-unaccepted-canary`: a key nobody holds is stored and nobody can release the stop.
#[test]
fn new_key_signs_too() {
    let by = |signer: &SigningKey, device: &[u8; 16], sequence: u32| {
        signer.sign(&message(device, &public(&old()), &public(&new()), sequence)).to_bytes()
    };
    for good in [handover(&old(), &DEVICE, &old(), &new(), 1), lost(&old(), 1)] {
        for (what, accepted) in [
            ("nobody", [0; 64]),
            ("the old key", by(&old(), &DEVICE, 1)),
            ("the new key, for another robot", by(&new(), b"another-robot-id", 1)),
            ("the new key, for another change", by(&new(), &DEVICE, 2)),
        ] {
            let _g = robot(Some(pin(&old(), 0)));
            let r = Rotation { accepted, ..good };
            assert_eq!(boot(Stored::Absent, &new(), Some(&r)), Choice::Kept(public(&old()), Refused::NotAccepted), "{what}");
            assert_eq!(confirm(|_| panic!("{what}: stored")), Confirmed::Nothing);
            assert!(releases(&old(), 1), "{what}: the old key stays");
            test_reset_operator_authority();
        }
    }
}

/// **Canary.** `operator-handover-unsigned-canary`: whoever writes the topology is the operator.
#[test]
fn only_old_key_hands_over() {
    let good = handover(&old(), &DEVICE, &old(), &new(), 1);
    let bad = [
        ("the new key signed", handover(&new(), &DEVICE, &old(), &new(), 1)),
        ("a third key signed", handover(&key(7), &DEVICE, &old(), &new(), 1)),
        ("for another robot", handover(&old(), b"another-robot-id", &old(), &new(), 1)),
        ("for another new key", handover(&old(), &DEVICE, &old(), &key(7), 1)),
        ("for another sequence", Rotation { proof: good.proof, ..handover(&old(), &DEVICE, &old(), &new(), 2) }),
    ];
    for (what, r) in bad {
        let _g = robot(Some(pin(&old(), 0)));
        let before = azos_decision::total();
        assert_eq!(boot(Stored::Absent, &new(), Some(&r)), Choice::Kept(public(&old()), Refused::BadHandover), "{what}");
        assert_eq!(receipts(before), [(Verdict::Refuse as u8, 0, [RELEASE_CAUSE_ROTATION_REFUSED, Refused::BadHandover as u64, word(&new())])]);
        assert_eq!(confirm(|_| panic!("{what}: stored")), Confirmed::Nothing);
        assert!(!releases(&new(), 1) && releases(&old(), 2), "{what}: the old key stays");
        test_reset_operator_authority();
    }
}

/// **Canary.** `operator-handover-replay-canary`: a change made before brings back the key it named.
#[test]
fn older_change_is_a_replay() {
    for (held, offered) in [(5, 5), (5, 4), (SEQUENCE_MAX, SEQUENCE_MAX)] {
        for r in [handover(&old(), &DEVICE, &old(), &new(), offered), lost(&old(), offered)] {
            let _g = robot(Some(pin(&old(), held)));
            assert_eq!(boot(Stored::Absent, &new(), Some(&r)), Choice::Kept(public(&old()), Refused::Replayed), "{held} {offered}");
            assert!(!releases(&new(), 1) && releases(&old(), 2));
            test_reset_operator_authority();
        }
    }
}

#[test]
fn change_starts_from_pinned_key() {
    let _g = robot(Some(pin(&key(7), 0)));
    let before = azos_decision::total();
    assert_eq!(boot(Stored::Absent, &new(), Some(&lost(&old(), 1))), Choice::Nobody(Refused::OtherPrevious));
    assert_eq!(receipts(before).len(), 1);
    assert!(!operator_authority_provisioned());
    assert_eq!(confirm(|_| panic!("stored")), Confirmed::Nothing);
    test_reset_operator_authority();
}

#[test]
fn unusable_new_key_is_refused() {
    let _g = robot(Some(pin(&old(), 0)));
    // The identity point: every signature check under it fails.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    assert_eq!(choose(Stored::Absent, &identity, Some(&lost(&old(), 1))), Choice::Kept(public(&old()), Refused::NotAccepted));
    test_reset_operator_authority();
}

#[test]
fn change_needs_a_device_id() {
    for r in [handover(&old(), &[0; 16], &old(), &new(), 1), lost(&old(), 1)] {
        let _g = robot(Some(pin(&old(), 0)));
        test_reset_operator_authority();
        operator_key_pin_seed(Some(pin(&old(), 0)));
        assert_eq!(choose(Stored::Absent, &public(&new()), Some(&r)), Choice::Kept(public(&old()), Refused::NoDevice));
        test_reset_operator_authority();
    }
}

/// **Canary.** `operator-rotation-unstored-canary`: the new key releases the stop and the next boot refuses it.
#[test]
fn unstored_change_keeps_old_key() {
    let _g = robot(Some(pin(&old(), 0)));
    assert_eq!(boot(Stored::Absent, &new(), Some(&lost(&old(), 1))), Choice::Until(public(&old())));
    let before = azos_decision::total();
    assert_eq!(confirm(|_| false), Confirmed::NotStored);
    assert_eq!(receipts(before), [(Verdict::Refuse as u8, 0, [RELEASE_CAUSE_ROTATION_REFUSED, Refused::NotStored as u64, word(&new())])]);
    assert!(!releases(&new(), 1) && releases(&old(), 2));
    assert_eq!(operator_key_pin(), Some(pin(&old(), 0)));
    test_reset_operator_authority();
}

/// A warrant spent under the old key stays spent, and the latch stays taken.
#[test]
fn change_keeps_floor_and_latch() {
    let _g = robot(Some(pin(&old(), 0)));
    boot(Stored::Absent, &new(), Some(&lost(&old(), 1)));
    assert!(releases(&old(), 9));
    estop_activate();
    assert_eq!(confirm(|_| true), Confirmed::Changed(By::TopologyKey));
    assert!(estop_is_active());
    assert_eq!(release_nonce_floor(), 9);
    assert!(!releases(&new(), 9) && releases(&new(), 10));
    test_reset_operator_authority();
}

/// The same topology stays in place for ever: at the next boot its change is history.
#[test]
fn change_done_is_ignored() {
    let _g = robot(Some(pin(&new(), 1)));
    let before = azos_decision::total();
    assert_eq!(boot(Stored::Pin(pin(&new(), 1)), &new(), Some(&lost(&old(), 1))), Choice::Topology);
    assert!(releases(&new(), 1));
    assert!(receipts(before).is_empty());
    assert_eq!(confirm(|p| *p == pin(&new(), 1)), Confirmed::Same(true));
    test_reset_operator_authority();
}

/// A robot that first meets the topology of a later key keeps its sequence, or the changes before it would play again.
#[test]
fn first_key_keeps_its_sequence() {
    let _g = robot(None);
    logger::logger_init().expect("the mock storage always mounts");
    assert_eq!(boot(Stored::Absent, &new(), Some(&lost(&old(), 3))), Choice::Topology);
    assert_eq!(operator_key_pin(), Some(pin(&new(), 0)));
    assert_eq!(confirm(|p| *p == pin(&new(), 3)), Confirmed::Same(true));
    assert_eq!(operator_key_pin(), Some(pin(&new(), 3)));
    logger::logger_shutdown();
    test_reset_operator_authority();
}

/// The key did not change, but the topology names a higher number: it counts only when the key's holder signed it, or the topology alone
/// could use up the numbers and end every later change.
///
/// **Canary.** `operator-sequence-unsigned-canary`: the pin takes the highest number there is.
#[test]
fn unsigned_sequence_is_not_taken() {
    let forged = Rotation { accepted: lost(&old(), 2).accepted, ..lost(&old(), SEQUENCE_MAX) };
    for held in [Some(pin(&new(), 1)), None] {
        for (r, sequence, refused) in [(forged, held.map_or(0, |p| p.sequence), true), (lost(&old(), 2), 2, false)] {
            let _g = robot(held);
            logger::logger_init().expect("the mock storage always mounts");
            let before = azos_decision::total();
            assert_eq!(boot(Stored::Absent, &new(), Some(&r)), Choice::Topology);
            let want = [(Verdict::Refuse as u8, 0, [RELEASE_CAUSE_ROTATION_REFUSED, Refused::NotAccepted as u64, word(&new())])];
            assert_eq!(receipts(before), if refused { &want[..] } else { &[] });
            assert_eq!(confirm(|p| *p == pin(&new(), sequence)), Confirmed::Same(true), "{held:?} {}", r.sequence);
            assert_eq!(operator_key_pin(), Some(pin(&new(), sequence)));
            assert!(releases(&new(), 1), "the key itself stays in force");
            logger::logger_shutdown();
            test_reset_operator_authority();
        }
    }
}

#[test]
fn newer_record_wins() {
    let (a, b) = (pin(&old(), 1), pin(&new(), 2));
    for (stored, logged, want) in [
        (Stored::Pin(b), Some(a), b),
        (Stored::Pin(a), Some(b), b),
        (Stored::Pin(b), None, b),
        (Stored::Absent, Some(b), b),
        (Stored::Damaged, Some(b), b),
    ] {
        let _g = robot(logged);
        let before = azos_decision::total();
        assert_eq!(boot(stored, &new(), None), Choice::Topology);
        assert_eq!(operator_key_pin(), Some(want), "{stored:?} {logged:?}");
        assert!(releases(&new(), 1));
        // The recorder still named the old key: the boot that changed it was cut before its receipt.
        let late = [(Verdict::Admit as u8, By::EarlierBoot as u32, [RELEASE_CAUSE_KEY_ROTATED, word(&old()), word(&new())])];
        assert_eq!(receipts(before), if logged == Some(a) { &late[..] } else { &[] });
        test_reset_operator_authority();
    }
}

/// Nobody knows whom the robot obeys, so nobody is obeyed.
#[test]
fn unusable_records_install_nobody() {
    for (stored, logged, why) in [
        (Stored::Damaged, None, Refused::RecordDamaged),
        (Stored::Pin(pin(&old(), 1)), Some(pin(&new(), 1)), Refused::RecordsDisagree),
    ] {
        let _g = robot(logged);
        let before = azos_decision::total();
        assert_eq!(boot(stored, &new(), None), Choice::Nobody(why));
        assert!(!operator_authority_provisioned());
        assert_eq!(receipts(before), [(Verdict::Refuse as u8, 0, [RELEASE_CAUSE_ROTATION_REFUSED, why as u64, word(&new())])]);
        test_reset_operator_authority();
    }
}

#[test]
fn undeclared_change_is_refused() {
    let _g = robot(None);
    assert_eq!(choose(Stored::Pin(pin(&old(), 1)), &public(&new()), None), Choice::Topology);
    assert_eq!(provision(&public(&new()), true, false, || panic!("asked")), Provision::Signed(KeyPin::Changed));
    assert_eq!(confirm(|_| panic!("stored")), Confirmed::Nothing);
    test_reset_operator_authority();
}

/// The recorder's copy: the sequence survives a reboot, and a refused write leaves the change to the stored copy.
#[test]
fn recorder_keeps_the_sequence() {
    for refuse in [false, true] {
        let _g = robot(Some(pin(&old(), 0)));
        logger::logger_init().expect("the mock storage always mounts");
        boot(Stored::Absent, &new(), Some(&lost(&old(), 0x01_0203)));
        if refuse {
            fsmock::with(|r| r.fail_write_at = Some(r.writes));
        }
        assert_eq!(confirm(|_| true), Confirmed::Changed(By::TopologyKey));
        assert_eq!(operator_key_pin(), Some(pin(&new(), 0x01_0203)));
        logger::logger_shutdown();
        if !refuse {
            let replay = logger::replay_boot(&mut File0 { pos: 0 });
            assert_eq!(replay.operator_key_pin, Some(pin(&new(), 0x01_0203)));
        }
        test_reset_operator_authority();
    }
}

struct File0 {
    pos: usize,
}

impl logger::LogReplaySource for File0 {
    fn list(&mut self, f: &mut dyn FnMut(u32)) -> Result<(), logger::LogStorageError> {
        f(0);
        Ok(())
    }
    fn open(&mut self, serial: u32) -> Result<(), logger::LogStorageError> {
        self.pos = 0;
        if serial == 0 { Ok(()) } else { Err(logger::LogStorageError::Unavailable) }
    }
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, logger::LogStorageError> {
        let bytes = fsmock::file_bytes(0);
        let n = buf.len().min(bytes.len().saturating_sub(self.pos));
        buf[..n].copy_from_slice(&bytes[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
    fn close(&mut self) {}
}
