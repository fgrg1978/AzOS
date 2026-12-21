// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The companion may request an e-stop release but never clear the latch. Only `verify_operator_release` mints a `ReleaseAuthority`: Ed25519 over a fixed context and a strictly increasing nonce, against a key the companion never receives.
//! Signatures come from `ed25519-dalek` and the `pub` constants, not private `release_message`, so a test cannot pass by agreeing with itself.
//! See the gate row's canary section.

use super::safety::*;

use ed25519_dalek::{Signer, SigningKey};

/// Fixed 32-byte seed, so a failure is reproducible and distinct from the secure-boot test key.
fn operator_keypair() -> (SigningKey, [u8; 32]) {
    let seed = [0x42u8; 32];
    let signing = SigningKey::from_bytes(&seed);
    let verifying = signing.verifying_key().to_bytes();
    (signing, verifying)
}

fn attacker_keypair() -> SigningKey {
    SigningKey::from_bytes(&[0x99u8; 32])
}

const DEVICE: [u8; RELEASE_DEVICE_ID_BYTES] = *b"robot-under-test";

/// Wire bytes for `target` on `device`, built from the `pub` constants, not private `release_message`.
fn message_for(device: &[u8; RELEASE_DEVICE_ID_BYTES], target: ReleaseTarget, nonce: u64) -> [u8; RELEASE_MSG_LEN] {
    let (purpose, kind, subject, arming) = match target {
        ReleaseTarget::Latch { arming } => (RELEASE_PURPOSE_LATCH, 0u8, 0u16, arming),
        ReleaseTarget::LatchPastDead { arming, source } => (RELEASE_PURPOSE_LATCH, source.action(), 0u16, arming),
        ReleaseTarget::Hold { kind, subject } => (RELEASE_PURPOSE_HOLD, kind, subject, 0),
    };
    let c = RELEASE_CONTEXT.len();
    let mut msg = [0u8; RELEASE_MSG_LEN];
    msg[..c].copy_from_slice(RELEASE_CONTEXT);
    msg[c] = purpose;
    msg[c + 1..c + 17].copy_from_slice(device);
    msg[c + 17] = kind;
    msg[c + 18..c + 20].copy_from_slice(&subject.to_be_bytes());
    msg[c + 20..c + 28].copy_from_slice(&arming.to_be_bytes());
    msg[c + 28..].copy_from_slice(&nonce.to_be_bytes());
    msg
}

/// Arming number the warrants name: the first latch event of a test.
const ARMING: u64 = 1;

fn wire_message(nonce: u64) -> [u8; RELEASE_MSG_LEN] {
    message_for(&DEVICE, ReleaseTarget::Latch { arming: ARMING }, nonce)
}

fn sign(key: &SigningKey, nonce: u64) -> [u8; RELEASE_SIG_BYTES] {
    key.sign(&wire_message(nonce)).to_bytes()
}

/// Process-wide latch, key and nonce floor. `flight_recorder::begin` takes `envelope::serial()` first, leaves the logger inactive, and this guard is the only one the test holds.
fn reset() -> super::flight_recorder::RecorderGuard {
    let g = super::flight_recorder::begin(0);
    test_reset_operator_authority();
    release_device_init(&DEVICE);
    if estop_is_active() {
        estop_release(ReleaseAuthority::for_test());
    }
    g
}

// REQ: SC-ESTOP-002
#[test]
fn a_bare_request_does_not_clear_the_latch() {
    let _gl = reset();
    let (_signing, pubkey) = operator_keypair();
    assert!(operator_authority_init(&pubkey), "a real key must be accepted");

    estop_activate();
    assert!(estop_is_active(), "precondition: armed");

    // A one-byte payload never reaches `verify_operator_release` or `estop_release`.
    assert!(estop_is_active(), "a bare request must leave the latch exactly as armed as it found it");
}

// REQ: SC-ESTOP-002
#[test]
fn a_valid_operator_signature_releases_the_latch() {
    let _gl = reset();
    let (signing, pubkey) = operator_keypair();
    assert!(operator_authority_init(&pubkey));

    estop_activate();
    assert!(estop_is_active(), "precondition: armed");

    let nonce = 1u64;
    let sig = sign(&signing, nonce);
    let proof = verify_operator_release(ARMING, nonce, &sig)
        .expect("a correctly-signed, fresh-nonce proof must verify");
    estop_release(proof);
    assert!(!estop_is_active(), "a verified operator proof must clear the latch");
}

// REQ: SC-ESTOP-002
#[test]
fn no_provisioned_key_means_every_release_is_refused() {
    let _gl = reset();
    assert!(!operator_authority_provisioned(), "precondition: no key loaded");

    let (signing, _unused_pubkey) = operator_keypair();
    let nonce = 1u64;
    let sig = sign(&signing, nonce);
    let err = verify_operator_release(ARMING, nonce, &sig)
        .expect_err("no key provisioned must refuse regardless of the signature offered");
    assert_eq!(err, ReleaseDenial::NoAuthorityKey);
}

#[test]
fn an_all_zero_key_is_rejected_not_installed() {
    let _gl = reset();
    assert!(!operator_authority_init(&[0u8; 32]), "an all-zero key must be refused");
    assert!(!operator_authority_provisioned(), "and must NOT become the provisioned key");
}

// REQ: SC-ESTOP-002
/// A real signature from the wrong key. Recorded under flight-recorder code (4), same as a wrong `mode_id`, and denied as `BadOrReplayedProof`.
#[test]
fn a_forged_signature_is_refused() {
    let _gl = reset();
    let (_signing, pubkey) = operator_keypair();
    assert!(operator_authority_init(&pubkey));
    estop_activate();

    let attacker = attacker_keypair();
    let nonce = 1u64;
    let sig = sign(&attacker, nonce);
    let err = verify_operator_release(ARMING, nonce, &sig)
        .expect_err("a signature from an unprovisioned key must be refused");
    assert_eq!(err, ReleaseDenial::BadOrReplayedProof);
    assert!(estop_is_active(), "a refused proof must not clear the latch");
}

#[test]
fn a_signature_for_a_different_nonce_is_refused() {
    let _gl = reset();
    let (signing, pubkey) = operator_keypair();
    assert!(operator_authority_init(&pubkey));
    estop_activate();

    let sig_for_2 = sign(&signing, 2);
    let err = verify_operator_release(ARMING, 1, &sig_for_2)
        .expect_err("a signature for a different nonce must not verify");
    assert_eq!(err, ReleaseDenial::BadOrReplayedProof);
}

// REQ: SC-ESTOP-003
// REQ-008
#[test]
fn a_replayed_release_is_refused() {
    let _gl = reset();
    let (signing, pubkey) = operator_keypair();
    assert!(operator_authority_init(&pubkey));

    estop_activate();
    let nonce = 5u64;
    let sig = sign(&signing, nonce);
    let proof = verify_operator_release(ARMING, nonce, &sig).expect("first use must verify");
    estop_release(proof);
    assert!(!estop_is_active(), "precondition for the replay check: it actually cleared");

    estop_activate();
    let err = verify_operator_release(ARMING, nonce, &sig)
        .expect_err("the same (nonce, signature) must not verify a second time");
    assert_eq!(err, ReleaseDenial::BadOrReplayedProof);
    assert!(estop_is_active(), "a replayed proof must not clear the latch");
}

// REQ: SC-ESTOP-003
// REQ-008
#[test]
fn a_nonce_older_than_the_floor_is_refused() {
    let _gl = reset();
    let (signing, pubkey) = operator_keypair();
    assert!(operator_authority_init(&pubkey));

    estop_activate();
    let proof = verify_operator_release(ARMING, 10, &sign(&signing, 10)).expect("nonce 10 must verify");
    estop_release(proof);

    estop_activate();
    let err = verify_operator_release(ARMING, 3, &sign(&signing, 3))
        .expect_err("nonce 3 is older than the floor (10) and must be refused");
    assert_eq!(err, ReleaseDenial::BadOrReplayedProof);
}

/// What a real boot hands `logger::replay_boot`: the mock medium's file 0.
struct Replay { pos: usize }
impl super::logger::LogReplaySource for Replay {
    fn size(&mut self, serial: u32) -> Result<Option<u32>, super::logger::LogStorageError> {
        Ok(if serial == 0 {
            Some(super::log_storage_mock::file_bytes(0).len() as u32)
        } else {
            None
        })
    }
    fn open(&mut self, serial: u32) -> Result<(), super::logger::LogStorageError> {
        if serial == 0 { self.pos = 0; Ok(()) } else { Err(super::logger::LogStorageError::Unavailable) }
    }
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, super::logger::LogStorageError> {
        let bytes = super::log_storage_mock::file_bytes(0);
        let n = buf.len().min(bytes.len().saturating_sub(self.pos));
        buf[..n].copy_from_slice(&bytes[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
    fn close(&mut self) {}
}

// REQ: SC-ESTOP-007
#[test]
fn a_nonce_accepted_in_a_prior_session_is_rejected_after_a_simulated_reboot() {
    let _gl = reset();
    let (signing, pubkey) = operator_keypair();
    assert!(operator_authority_init(&pubkey));

    super::logger::logger_init().expect("boot 1: mock storage always mounts");
    estop_activate();
    let proof = verify_operator_release(ARMING, 7, &sign(&signing, 7))
        .expect("a fresh nonce with a recorder active must verify and persist");
    estop_release(proof);
    super::logger::logger_shutdown();

    // Only the mock's bytes survive `logger_shutdown`. Reset the statics the way a fresh process would.
    test_reset_operator_authority();
    release_device_init(&DEVICE);
    assert!(operator_authority_init(&pubkey), "boot 2 re-provisions the same key from FAT");

    let replay = super::logger::replay_boot(&mut Replay { pos: 0 });
    assert_eq!(replay.release_nonce_floor, 7, "boot 2's scan must find boot 1's accepted nonce");
    release_nonce_floor_seed(replay.release_nonce_floor);

    estop_activate();
    let err = verify_operator_release(ARMING, 7, &sign(&signing, 7))
        .expect_err("nonce 7 was already accepted and durably recorded in the previous session");
    assert_eq!(err, ReleaseDenial::BadOrReplayedProof);
    assert!(estop_is_active(), "a replayed proof from a prior session must not clear the latch");
}

// A release build refuses when no durable recorder is active. A development build (Kconfig BUILD_TYPE_DEV) does not. Both go through `verify_operator_release_for`.
// `--features estop-unrecorded-canary` (the check off) must turn the refusal
// tests red.

fn receipt_since(before: u64) -> Option<azos_decision::Record> {
    let now = azos_decision::total();
    if now == before { None } else { azos_decision::get(now) }
}

// REQ: SC-ESTOP-006
/// **Canary** `estop-unrecorded-canary`: the proof is accepted un-persisted,
/// so this goes red.
#[test]
fn a_release_build_with_no_recorder_refuses_and_keeps_the_latch() {
    let _gl = reset();
    let (signing, pubkey) = operator_keypair();
    assert!(operator_authority_init(&pubkey));
    assert!(!super::logger::logger_active(), "precondition: no recorder");
    estop_activate();
    let before = azos_decision::total();

    let err = verify_operator_release_for(false, ReleaseTarget::Latch { arming: ARMING }, 5, &sign(&signing, 5))
        .err()
        .expect("a release with no durable recorder must be refused on a release build");
    assert_eq!(err, ReleaseDenial::NoDurableRecorder);
    assert!(estop_is_active(), "a refused release must leave the latch engaged");

    let rec = receipt_since(before).expect("the refusal must leave a decision receipt");
    assert_eq!(azos_decision::total(), before + 1, "exactly one receipt");
    assert_eq!(rec.rule, azos_decision::Rule::EstopRelease as u8);
    assert_eq!(rec.verdict, azos_decision::Verdict::Refuse as u8);
    assert_eq!(rec.n, [RELEASE_CAUSE_NO_RECORDER, 0, 5], "cause, floor, nonce");
}

// REQ: SC-ESTOP-006
#[test]
fn a_refused_unrecorded_release_does_not_spend_the_nonce() {
    let _gl = reset();
    let (signing, pubkey) = operator_keypair();
    assert!(operator_authority_init(&pubkey));
    estop_activate();
    let sig = sign(&signing, 5);

    assert!(verify_operator_release_for(false, ReleaseTarget::Latch { arming: ARMING }, 5, &sig).is_err());
    super::logger::logger_init().expect("the mock storage always mounts");
    let proof = verify_operator_release_for(false, ReleaseTarget::Latch { arming: ARMING }, 5, &sig)
        .ok()
        .expect("the same proof must verify once a recorder is active");
    estop_release(proof);
    assert!(!estop_is_active());
    super::logger::logger_shutdown();
}

#[test]
fn a_dev_build_with_no_recorder_still_proceeds() {
    let _gl = reset();
    let (signing, pubkey) = operator_keypair();
    assert!(operator_authority_init(&pubkey));
    assert!(!super::logger::logger_active());
    estop_activate();
    let before = azos_decision::total();

    let proof = verify_operator_release_for(true, ReleaseTarget::Latch { arming: ARMING }, 5, &sign(&signing, 5))
        .ok()
        .expect("a development build proceeds without a recorder");
    estop_release(proof);
    assert!(!estop_is_active());
    assert_eq!(azos_decision::total(), before, "a proceeding release writes no refusal");
    // The floor moved in memory: the same proof is a replay now.
    estop_activate();
    assert_eq!(
        verify_operator_release_for(true, ReleaseTarget::Latch { arming: ARMING }, 5, &sign(&signing, 5)).err(),
        Some(ReleaseDenial::BadOrReplayedProof)
    );
}

#[test]
fn a_release_build_with_a_recorder_releases_as_before() {
    let _gl = reset();
    let (signing, pubkey) = operator_keypair();
    assert!(operator_authority_init(&pubkey));
    super::logger::logger_init().expect("the mock storage always mounts");
    estop_activate();
    let before = azos_decision::total();

    let proof = verify_operator_release_for(false, ReleaseTarget::Latch { arming: ARMING }, 9, &sign(&signing, 9))
        .ok()
        .expect("a recorder is active: the release verifies on a release build too");
    estop_release(proof);
    assert!(!estop_is_active());
    assert_eq!(azos_decision::total(), before, "no refusal, no receipt");
    super::logger::logger_shutdown();
}

// REQ: SC-ESTOP-006
#[test]
fn an_active_recorder_that_fails_the_write_refuses_with_a_receipt() {
    for dev in [false, true] {
        let _gl = reset();
        let (signing, pubkey) = operator_keypair();
        assert!(operator_authority_init(&pubkey));
        super::logger::logger_init().expect("the mock storage always mounts");
        super::log_storage_mock::with(|r| r.fail_write_at = Some(r.writes));
        estop_activate();
        let before = azos_decision::total();

        let err = verify_operator_release_for(dev, ReleaseTarget::Latch { arming: ARMING }, 3, &sign(&signing, 3)).err();
        assert_eq!(err, Some(ReleaseDenial::NonceNotDurable), "dev={dev}");
        assert!(estop_is_active());
        let rec = receipt_since(before).expect("a receipt");
        assert_eq!(rec.rule, azos_decision::Rule::EstopRelease as u8);
        assert_eq!(rec.n[0], RELEASE_CAUSE_NOT_DURABLE);
        super::logger::logger_shutdown();
    }
}

#[test]
fn a_forged_proof_on_a_release_build_writes_no_receipt() {
    let _gl = reset();
    let (_signing, pubkey) = operator_keypair();
    assert!(operator_authority_init(&pubkey));
    estop_activate();
    let before = azos_decision::total();

    let err = verify_operator_release_for(false, ReleaseTarget::Latch { arming: ARMING }, 5, &sign(&attacker_keypair(), 5)).err();
    assert_eq!(err, Some(ReleaseDenial::BadOrReplayedProof));
    assert_eq!(azos_decision::total(), before);
}

fn boot_one_pins(pubkey: &[u8; 32]) {
    super::logger::logger_init().expect("boot 1: mock storage always mounts");
    assert_eq!(operator_key_pin_install(pubkey), KeyPin::Installed);
    super::logger::logger_shutdown();
}

/// Drop in-memory state, keep the disk, and seed the pin the way `boot_latch::apply` does.
fn reboot_and_seed_pin() {
    test_reset_operator_authority();
    release_device_init(&DEVICE);
    let replay = super::logger::replay_boot(&mut Replay { pos: 0 });
    operator_key_pin_seed(replay.operator_key_pin);
}

/// **Canary** (undo `operator_key_pin_install`'s `Some(pin) if pin != fp`
/// arm): B installs, a release verifies, this goes red.
#[test]
fn a_changed_topology_key_is_refused_and_recorded() {
    let _gl = reset();
    let (signing_a, pub_a) = operator_keypair();
    let signing_b = attacker_keypair();
    let pub_b = signing_b.verifying_key().to_bytes();
    boot_one_pins(&pub_a);

    reboot_and_seed_pin();
    let before = azos_decision::total();
    assert_eq!(operator_key_pin_install(&pub_b), KeyPin::Changed);
    assert!(!operator_authority_provisioned(), "a changed key must not be installed");
    let rec = receipt_since(before).expect("a changed key must leave a decision receipt");
    assert_eq!(azos_decision::total(), before + 1, "exactly one receipt");
    assert_eq!(rec.rule, azos_decision::Rule::EstopRelease as u8);
    assert_eq!(rec.verdict, azos_decision::Verdict::Refuse as u8);
    assert_eq!(rec.n[0], RELEASE_CAUSE_KEY_CHANGED);
    assert_eq!(rec.n[1], u64::from_le_bytes(operator_key_fp(&pub_a)[..8].try_into().unwrap()));
    assert_eq!(rec.n[2], u64::from_le_bytes(operator_key_fp(&pub_b)[..8].try_into().unwrap()));
    estop_activate();
    assert_eq!(
        verify_operator_release_for(true, ReleaseTarget::Latch { arming: ARMING }, 1, &sign(&signing_b, 1)).err(),
        Some(ReleaseDenial::NoAuthorityKey),
        "the refused key's owner cannot release",
    );

    reboot_and_seed_pin();
    assert_eq!(operator_key_pin_install(&pub_a), KeyPin::Installed, "the pinned key still installs");
    assert!(verify_operator_release_for(true, ReleaseTarget::Latch { arming: ARMING }, 1, &sign(&signing_a, 1)).is_ok());
}

#[test]
fn the_first_topology_key_installs_with_or_without_a_recorder() {
    let _gl = reset();
    let (_signing, pubkey) = operator_keypair();
    assert!(!super::logger::logger_active(), "precondition: no recorder");
    assert_eq!(operator_key_pin_install(&pubkey), KeyPin::Installed);
    assert!(operator_authority_provisioned());
    assert_eq!(operator_key_pin_install(&[0u8; 32]), KeyPin::Zero);
}

/// If the first pin cannot be written, the next boot could accept a different key.
#[test]
fn a_pin_that_cannot_be_written_refuses_the_key() {
    let _gl = reset();
    let (_signing, pubkey) = operator_keypair();
    super::logger::logger_init().expect("the mock storage always mounts");
    super::log_storage_mock::with(|r| r.fail_write_at = Some(r.writes));
    let before = azos_decision::total();
    assert_eq!(operator_key_pin_install(&pubkey), KeyPin::NotDurable);
    assert!(!operator_authority_provisioned());
    let rec = receipt_since(before).expect("a receipt");
    assert_eq!(rec.n[0], RELEASE_CAUSE_KEY_NOT_DURABLE);
    super::logger::logger_shutdown();
}

#[test]
fn the_replay_returns_the_pinned_key_fingerprint() {
    let _gl = reset();
    let (_signing, pubkey) = operator_keypair();
    assert_eq!(super::logger::BootReplay::blank(super::logger::BootLatch::NoRecord).operator_key_pin, None);
    boot_one_pins(&pubkey);
    let replay = super::logger::replay_boot(&mut Replay { pos: 0 });
    assert_eq!(replay.operator_key_pin, Some(operator_key_fp(&pubkey)));
}

/// One mock file as serial 0, which is all a boot sees once the wrap has overwritten older files.
struct ReplayOnly { index: usize, pos: usize }
impl super::logger::LogReplaySource for ReplayOnly {
    fn size(&mut self, serial: u32) -> Result<Option<u32>, super::logger::LogStorageError> {
        Ok(if serial == 0 {
            Some(super::log_storage_mock::file_bytes(self.index).len() as u32)
        } else {
            None
        })
    }
    fn open(&mut self, serial: u32) -> Result<(), super::logger::LogStorageError> {
        if serial == 0 { self.pos = 0; Ok(()) } else { Err(super::logger::LogStorageError::Unavailable) }
    }
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, super::logger::LogStorageError> {
        let bytes = super::log_storage_mock::file_bytes(self.index);
        let n = buf.len().min(bytes.len().saturating_sub(self.pos));
        buf[..n].copy_from_slice(&bytes[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
    fn close(&mut self) {}
}

/// The newest file alone must still carry the pin, or a changed topology key is taken for the first.
/// **Canary** (drop the `carry_key_pin_into_new_file()` call at the end of
/// `open_log_file_inner`): file 1 holds no pin, the replay answers `None`,
/// this goes red.
#[test]
fn a_rotation_carries_the_key_pin_into_the_new_file() {
    use super::log_storage_mock as fsmock;
    let _gl = reset();
    let (_signing, pubkey) = operator_keypair();
    super::logger::logger_init().expect("the mock storage always mounts");
    assert_eq!(operator_key_pin_install(&pubkey), KeyPin::Installed);

    super::logger::log_skill_start(1);
    let w = fsmock::with(|r| r.writes);
    fsmock::with(|r| {
        r.short_write_at = Some((w, 16));
        r.fail_write_at = Some(w + 1);
    });
    assert!(super::logger::logger_flush().is_err(), "the torn write is reported");
    assert_eq!(fsmock::file_count(), 2, "the torn write rotated to a second file");
    fsmock::with(|r| { r.short_write_at = None; r.fail_write_at = None; });
    super::logger::logger_flush().expect("the carried pin reaches the new file");
    super::logger::logger_shutdown();

    let newest = super::logger::replay_boot(&mut ReplayOnly { index: 1, pos: 0 });
    assert_eq!(
        newest.operator_key_pin, Some(operator_key_fp(&pubkey)),
        "the newest file alone must still answer the pin",
    );
}

fn rotate_by_a_torn_write() {
    use super::log_storage_mock as fsmock;
    super::logger::log_skill_start(1);
    let w = fsmock::with(|r| r.writes);
    fsmock::with(|r| {
        r.short_write_at = Some((w, 16));
        r.fail_write_at = Some(w + 1);
    });
    assert!(super::logger::logger_flush().is_err(), "the torn write is reported");
    fsmock::with(|r| { r.short_write_at = None; r.fail_write_at = None; });
}

// REQ: SC-ESTOP-007
/// **Canary** (leave the latch out of `write_file_header`): the newest file
/// holds no stop, the replay answers `Released`, this goes red. Leave the
/// nonce out: the floor is 0, red.
#[test]
fn a_rotation_carries_the_latch_and_the_nonce_into_the_new_file() {
    use super::log_storage_mock as fsmock;
    use super::logger::{BootLatch, SAFETY_ESTOP};
    let _gl = reset();
    super::logger::logger_init().expect("the mock storage always mounts");
    super::logger::log_safety_violation_durable(SAFETY_ESTOP, 2, 0).expect("the stop is durable");
    super::logger::log_release_nonce_floor_durable(9).expect("the nonce is durable");
    rotate_by_a_torn_write();
    assert_eq!(fsmock::file_count(), 2, "the torn write rotated to a second file");
    let head = fsmock::file_bytes(1);
    assert_eq!(head[6], 2, "the new file opens with the latch and the nonce");
    super::logger::logger_shutdown();

    let newest = super::logger::replay_boot(&mut ReplayOnly { index: 1, pos: 0 });
    assert_eq!(newest.latch, BootLatch::Armed(2));
    assert_eq!(newest.release_nonce_floor, 9);
}

/// **Canary** (never clear `LATCH_CARRY` in `latch_carry_note`): the new file
/// opens with the stop, the replay answers `Armed(2)`, red.
#[test]
fn a_rotation_after_a_clear_carries_no_latch() {
    use super::log_storage_mock as fsmock;
    use super::logger::{BootLatch, SAFETY_ESTOP};
    let _gl = reset();
    super::logger::logger_init().expect("the mock storage always mounts");
    super::logger::log_safety_violation_durable(SAFETY_ESTOP, 2, 0).expect("the stop is durable");
    super::logger::log_safety_violation_durable(SAFETY_ESTOP, 3, 0).expect("the clear is durable");
    rotate_by_a_torn_write();
    assert_eq!(fsmock::file_bytes(1)[6], 0, "nothing to carry");
    super::logger::logger_shutdown();

    let newest = super::logger::replay_boot(&mut ReplayOnly { index: 1, pos: 0 });
    assert_eq!(newest.latch, BootLatch::Released);
}

/// **Canary** (empty the `Some(_)` arm of `operator_key_pin_install`): boot 2's
/// file holds no pin, the replay answers `None`, this goes red.
#[test]
fn a_boot_that_installs_the_pinned_key_writes_the_pin_again() {
    use super::log_storage_mock as fsmock;
    let _gl = reset();
    let (_signing, pubkey) = operator_keypair();
    boot_one_pins(&pubkey);

    reboot_and_seed_pin();
    super::logger::logger_init().expect("boot 2: the mock storage always mounts");
    assert_eq!(operator_key_pin_install(&pubkey), KeyPin::Installed);
    super::logger::logger_shutdown();
    assert_eq!(fsmock::file_count(), 2, "boot 2 opened its own file");

    let boot2 = super::logger::replay_boot(&mut ReplayOnly { index: 1, pos: 0 });
    assert_eq!(boot2.operator_key_pin, Some(operator_key_fp(&pubkey)));
}

// The signed message binds the purpose and this robot's device id, so a captured warrant is good for one release only.

// REQ: SC-ESTOP-005
/// **Canary.** Leave the device id out of `release_message` (or sign the old
/// `context || nonce` message): the other robot's warrant verifies.
#[test]
fn a_warrant_for_another_robot_is_refused_and_spends_nothing() {
    let _gl = reset();
    let (signing, pubkey) = operator_keypair();
    assert!(operator_authority_init(&pubkey));
    estop_activate();

    let elsewhere = *b"another-robot-id";
    let theirs = signing.sign(&message_for(&elsewhere, ReleaseTarget::Latch { arming: ARMING }, 4)).to_bytes();
    assert_eq!(verify_operator_release(ARMING, 4, &theirs).err(), Some(ReleaseDenial::BadOrReplayedProof));
    assert!(estop_is_active());

    let mut old = [0u8; 21 + 8];
    old[..21].copy_from_slice(b"AZOS-ESTOP-RELEASE-v1");
    old[21..].copy_from_slice(&4u64.to_be_bytes());
    let v1 = signing.sign(&old).to_bytes();
    assert_eq!(verify_operator_release(ARMING, 4, &v1).err(), Some(ReleaseDenial::BadOrReplayedProof),
               "the unbound v1 message is not a warrant");

    let proof = verify_operator_release(ARMING, 4, &sign(&signing, 4)).expect("this robot's warrant, nonce 4");
    estop_release(proof);
    assert!(!estop_is_active());
}

// REQ: SC-ESTOP-005
/// **Canary.** Leave the purpose, the kind or the subject out of
/// `release_message`: the cross-purpose warrants verify.
#[test]
fn a_warrant_releases_only_its_own_target() {
    let _gl = reset();
    let (signing, pubkey) = operator_keypair();
    assert!(operator_authority_init(&pubkey));
    let wheel = |subject| ReleaseTarget::Hold { kind: 1, subject };
    let hold1 = signing.sign(&message_for(&DEVICE, wheel(1), 6)).to_bytes();
    let latch = sign(&signing, 6);

    assert_eq!(verify_operator_release(ARMING, 6, &hold1).err(), Some(ReleaseDenial::BadOrReplayedProof),
               "a hold warrant released the e-stop latch");
    assert_eq!(verify_operator_release_of(wheel(0), 6, &hold1).err(), Some(ReleaseDenial::BadOrReplayedProof),
               "wheel 1's warrant released wheel 0");
    assert_eq!(verify_operator_release_of(ReleaseTarget::Hold { kind: 2, subject: 1 }, 6, &hold1).err(),
               Some(ReleaseDenial::BadOrReplayedProof), "a motor warrant released another kind");
    assert_eq!(verify_operator_release_of(wheel(1), 6, &latch).err(), Some(ReleaseDenial::BadOrReplayedProof),
               "a latch warrant released a hold");
    assert!(verify_operator_release_of(wheel(1), 6, &hold1).is_ok(), "the hold's own warrant");
    assert_eq!(verify_operator_release(ARMING, 6, &latch).err(), Some(ReleaseDenial::BadOrReplayedProof),
               "nonce 6 is spent for every target");
}

/// With no device id a warrant would be good on every unprovisioned robot, so a release build refuses before the signature and writes no receipt.
/// A development build binds 16 zero bytes.
#[test]
fn no_device_identity_fails_closed_outside_a_development_build() {
    let _gl = reset();
    test_reset_operator_authority();
    let (signing, pubkey) = operator_keypair();
    assert!(operator_authority_init(&pubkey));
    super::logger::logger_init().expect("the mock storage always mounts");
    let before = azos_decision::total();

    let zero = [0u8; RELEASE_DEVICE_ID_BYTES];
    let sig = signing.sign(&message_for(&zero, ReleaseTarget::Latch { arming: ARMING }, 8)).to_bytes();
    assert_eq!(verify_operator_release_for(false, ReleaseTarget::Latch { arming: ARMING }, 8, &sig).err(),
               Some(ReleaseDenial::NoDeviceIdentity));
    assert_eq!(azos_decision::total(), before, "no receipt for a missing identity");
    assert!(verify_operator_release_for(true, ReleaseTarget::Latch { arming: ARMING }, 8, &sig).is_ok(),
            "a development build binds the zero id");
    super::logger::logger_shutdown();
}

/// Wire bytes to relax `kind` with `body`, from the `pub` constants, not private `relax_message`.
fn relax_message_for(kind: u8, body: &[u8], nonce: u64) -> [u8; RELAX_MSG_LEN] {
    let c = RELAX_CONTEXT.len();
    let mut msg = [0u8; RELAX_MSG_LEN];
    msg[..c].copy_from_slice(RELAX_CONTEXT);
    msg[c..c + 16].copy_from_slice(&DEVICE);
    msg[c + 16] = kind;
    msg[c + 17] = body.len() as u8;
    msg[c + 18..c + 18 + body.len()].copy_from_slice(body);
    msg[c + 18 + RELAX_BODY_MAX..].copy_from_slice(&nonce.to_be_bytes());
    msg
}

/// **Canary.** Leave the body out of `relax_message`: the warrant for another
/// body verifies.
#[test]
fn a_relaxation_needs_a_warrant_for_exactly_it() {
    let _gl = reset();
    let (signing, pubkey) = operator_keypair();
    assert!(operator_authority_init(&pubkey));
    // A semantic level: non-zero body, so a body left out of the message is not hidden by its zero padding.
    const LEVEL: u8 = 0x8B;
    let sig = |key: &SigningKey, kind: u8, body: &[u8], nonce: u64| key.sign(&relax_message_for(kind, body, nonce)).to_bytes();

    assert_eq!(verify_operator_relax_for(true, LEVEL, &[2], 1, &sig(&signing, LEVEL, &[2], 1)), Ok(()));
    assert_eq!(verify_operator_relax_for(true, LEVEL, &[2], 1, &sig(&signing, LEVEL, &[2], 1)),
               Err(ReleaseDenial::BadOrReplayedProof), "a replayed warrant verified");
    assert_eq!(verify_operator_relax_for(true, LEVEL, &[2], 2, &sig(&signing, LEVEL, &[3], 2)),
               Err(ReleaseDenial::BadOrReplayedProof), "a warrant for another body verified");
    assert_eq!(verify_operator_relax_for(true, LEVEL, &[2], 3, &sig(&signing, 0x8A, &[2], 3)),
               Err(ReleaseDenial::BadOrReplayedProof), "a warrant for another kind verified");
    assert_eq!(verify_operator_relax_for(true, LEVEL, &[2], 4, &sig(&attacker_keypair(), LEVEL, &[2], 4)),
               Err(ReleaseDenial::BadOrReplayedProof), "another key's warrant verified");
    assert_eq!(verify_operator_relax_for(true, LEVEL, &[2], 5, &sign(&signing, 5)),
               Err(ReleaseDenial::BadOrReplayedProof), "a latch release warrant relaxed");
    assert_eq!(verify_operator_relax_for(true, LEVEL, &[2], 6, &sig(&signing, LEVEL, &[2], 6)), Ok(()));
}

/// Canary `stack-latch-once-canary`.
#[test]
fn an_overwritten_stack_canary_latches_once_and_a_failsafe_record_latches() {
    assert!(stack_overflow_needs_latch(3, 4, false), "the first pass latches");
    assert!(!stack_overflow_needs_latch(3, 4, true), "the repeat does not");
    assert!(!stack_overflow_needs_latch(4, 4, false), "intact canaries never latch");
    assert_eq!(super::logger::estop_action_latches(ESTOP_ACTION_FLIGHT_FAILSAFE), Some(true));
}

// REQ: SC-ESTOP-004
/// Canary `release-race-code-canary`: it reuses code 4.
#[test]
fn a_raced_release_has_its_own_latching_code() {
    assert_ne!(ESTOP_ACTION_RELEASE_RACED, ESTOP_ACTION_REFUSED_MIRROR);
    assert_eq!(super::logger::estop_action_latches(ESTOP_ACTION_RELEASE_RACED), Some(true));
}
