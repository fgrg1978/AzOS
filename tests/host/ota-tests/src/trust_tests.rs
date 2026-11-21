// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The update key set as the device holds it (`trust.rs`, Kconfig
//! `KEY_ROTATION`): the same tests run with the feature `key-rotation` on and
//! off (`cargo test` and `cargo test --features key-rotation`), each with the
//! behaviour its build has. The set itself is `azos_crypto::keyset`
//! (crypto-tests); what is here is what the device does with it.
//!
//! Canaries: `trust-canary-off-applies` reads rotation as built in in the off
//! build, `keyset-canary-bootmeta-floor` lets a cut chain stand in the on build.

use crate::pure::{parse_boot_meta, serialize_boot_meta, BootMeta};
use crate::trust;
use azos_crypto::keyset::{genesis, record_hash, KeySet, Op, RECORD_DOMAIN};
#[cfg(not(feature = "key-rotation"))]
use azos_crypto::keyset::Refusal;
use azos_crypto::sig::{key_id, TrustedKeys, KEY_LEN};
use ed25519_dalek::{Signer, SigningKey};

pub(crate) fn sk(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

pub(crate) fn pk(n: u8) -> [u8; KEY_LEN] {
    sk(n).verifying_key().to_bytes()
}

pub(crate) const A: u8 = 0x42;
pub(crate) const B: u8 = 0x44;
/// The root key: the only signer of records.
pub(crate) const R: u8 = 0x52;

thread_local! {
    /// The hash of the record the test built last for each sequence number: what the next number links to.
    static BUILT: std::cell::RefCell<std::collections::HashMap<u32, [u8; 32]>> = Default::default();
    /// The module key the test's set embeds (zero: none): the genesis value binds it.
    static MODULE_ANCHOR: std::cell::Cell<[u8; KEY_LEN]> = const { std::cell::Cell::new([0; KEY_LEN]) };
}

/// A record signed by the root key (`_signer` names who the test thinks of as the author), linked
/// to the record the test built before it (the genesis value for the first).
pub(crate) fn record(_signer: u8, seq: u32, op: Op, epoch: u32, operand: &[u8]) -> Vec<u8> {
    record_of_role(0, seq, op, epoch, operand)
}

/// [`record`] for the keys of the role byte `role`.
pub(crate) fn record_of_role(role: u8, seq: u32, op: Op, epoch: u32, operand: &[u8]) -> Vec<u8> {
    let prev = if seq == 1 {
        genesis(&pk(A), &MODULE_ANCHOR.with(std::cell::Cell::get), &pk(R))
    } else {
        BUILT.with(|b| b.borrow().get(&(seq - 1)).copied().unwrap_or([0; 32]))
    };
    let mut v = b"KSET".to_vec();
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&64u16.to_le_bytes());
    v.extend_from_slice(&key_id(1, &pk(R)));
    v.extend_from_slice(&seq.to_le_bytes());
    v.extend_from_slice(&[op as u8, role]);
    v.extend_from_slice(&azos_crypto::keyset::RECORD_FORMAT.to_le_bytes());
    v.extend_from_slice(&epoch.to_le_bytes());
    v.extend_from_slice(&prev);
    v.extend_from_slice(operand);
    let mut msg = RECORD_DOMAIN.to_vec();
    msg.extend_from_slice(&v);
    v.extend_from_slice(&sk(R).sign(&msg).to_bytes());
    BUILT.with(|b| b.borrow_mut().insert(seq, record_hash(&v)));
    v
}

/// No recovery signature on the volume, secure boot not enforced: the rule has nothing to keep.
pub(crate) fn no_r() -> trust::RecoveryRule<'static> {
    trust::RecoveryRule::new(&[], 0, false)
}

fn can_sign<K: TrustedKeys>(keys: &K, who: u8) -> bool {
    keys.key_by_id(&key_id(1, &pk(who))).is_some()
}

#[test]
fn the_volumes_key_epoch_is_a_bootmeta_field_written_only_once_raised() {
    let mut buf = [0u8; 512];
    let n = serialize_boot_meta(&BootMeta::default(), &mut buf);
    assert!(!String::from_utf8_lossy(&buf[..n]).contains("min_key_epoch"), "a device that never rotated writes the same record");
    let mut m = BootMeta::default();
    m.min_key_epoch = 7;
    let n = serialize_boot_meta(&m, &mut buf);
    assert_eq!(parse_boot_meta(&buf[..n]).min_key_epoch, 7);
    assert_eq!(parse_boot_meta(b"active_slot=b\n").min_key_epoch, 0);
}

/// Rotation off: the embedded key is the whole trust, whatever the volume
/// holds. **Canary:** `trust-canary-off-applies`.
#[cfg(not(feature = "key-rotation"))]
#[test]
fn with_rotation_off_a_chain_is_ignored_and_a_record_is_refused() {
    let chain = record(A, 1, Op::Rotate, 1, &pk(B));
    let mut seen = 0;
    let r = trust::replay::<4>(&KeySet::anchor(&pk(A), &pk(R)), &chain, 3, &no_r(), |_| seen += 1);
    assert_eq!((r.applied, seen), (0, 0), "nothing of the chain is read");
    assert_eq!(r.stopped, Some((0, Refusal::Disabled)), "and it is said to be ignored");
    assert!(can_sign(&r.set, A) && !can_sign(&r.set, B), "the genesis key stands, the volume's floor does not retire it");
    assert_eq!(r.set.floor(), 0);
    let mut set = KeySet::<4>::anchor(&pk(A), &pk(R));
    let o = trust::apply(&mut set, &chain, &no_r());
    assert_eq!(o.result, Err(Refusal::Disabled));
    assert!(can_sign(&set, A) && !can_sign(&set, B) && set.seq() == 0);
    // No chain, nothing to say.
    assert_eq!(trust::replay::<4>(&KeySet::anchor(&pk(A), &pk(R)), &[], 0, &no_r(), |_| {}).stopped, None);
    assert!(!trust::ROTATION);
}

/// Rotation on: the chain leads to the set, and the volume's raise-only floor
/// holds when the chain is cut. **Canary:** `keyset-canary-bootmeta-floor`.
#[cfg(feature = "key-rotation")]
#[test]
fn with_rotation_on_the_chain_leads_to_the_set_and_the_volumes_floor_holds() {
    assert!(trust::ROTATION);
    let chain = record(A, 1, Op::Rotate, 1, &pk(B));
    let r = trust::replay::<4>(&KeySet::anchor(&pk(A), &pk(R)), &chain, 0, &no_r(), |_| {});
    assert_eq!((r.applied, r.stopped), (1, None));
    assert!(can_sign(&r.set, B) && !can_sign(&r.set, A), "rotated: the new key signs, the old does not");
    assert_eq!(r.set.floor(), 1);
    // The chain is lost, the volume remembers the floor the rotation raised it to.
    let r = trust::replay::<4>(&KeySet::anchor(&pk(A), &pk(R)), &[], 1, &no_r(), |_| {});
    assert!(!can_sign(&r.set, A), "a retired key stays retired when the chain is gone");
    assert!(r.set.is_empty(), "and the device trusts nothing until a chain that holds a current key returns");
    // Without a memory of it the genesis key would be back.
    assert!(can_sign(&trust::replay::<4>(&KeySet::anchor(&pk(A), &pk(R)), &[], 0, &no_r(), |_| {}).set, A));
}

#[cfg(feature = "key-rotation")]
#[test]
fn with_rotation_on_a_record_is_applied_and_the_chain_file_is_bounded() {
    use crate::trust::CHAIN_MAX;
    let mut set = KeySet::<4>::anchor(&pk(A), &pk(R));
    let o = trust::apply(&mut set, &record(A, 1, Op::Add, 0, &pk(B)), &no_r());
    assert_eq!(o.result, Ok(()));
    assert!(can_sign(&set, A) && can_sign(&set, B));
    assert!(trust::chain_has_room(CHAIN_MAX - 148, 148));
    assert!(!trust::chain_has_room(CHAIN_MAX - 147, 148));
}

/// What the update paths do with the set: a manifest signed by a rotated-in
/// key stages, one by a retired key does not, and the kernel signature that
/// travels in it must be a current key's too.
#[test]
fn the_update_paths_follow_the_set() {
    crate::update_tests::staging_follows_the_key_set();
}

// ── The chain on the volume (KEYSET.A / KEYSET.B) ───────────────────────────

#[cfg(feature = "key-rotation")]
mod chain {
    use super::*;
    use crate::trust::{floors_to_hold, persist_plan, replay_mirrors, RecoveryRule};
    use azos_crypto::sig::{manifest_message, RsigKind, SigAlg};
    use azos_crypto::sha256::sha256;

    fn mirrors(files: [&[u8]; 2], floor: u32, seq: u32) -> crate::trust::Mirrors<4> {
        replay_mirrors::<4>(&KeySet::anchor(&pk(A), &pk(R)), files, floor, seq, &no_r(), |_| {})
    }

    fn rsig_by(who: u8) -> Vec<u8> {
        let msg = manifest_message(RsigKind::Kernel, SigAlg::Ed25519, 1, 3, &sha256(b"rec"));
        let mut v = b"RSIG".to_vec();
        v.extend_from_slice(&1u16.to_le_bytes());
        v.extend_from_slice(&64u16.to_le_bytes());
        v.extend_from_slice(&key_id(1, &pk(who)));
        v.extend_from_slice(&3u32.to_le_bytes());
        v.extend_from_slice(&1u32.to_le_bytes());
        v.extend_from_slice(&sk(who).sign(&msg).to_bytes());
        v
    }

    /// A record is written whole to the mirror that is not kept: whatever byte a power cut stops the
    /// write at, the device boots on the chain it had, or on the one it gets, and some key verifies.
    /// The floor BOOTMETA holds already retired the genesis key. **Canary:** `trust-canary-truncating-persist`
    /// rewrites the kept mirror in place and the cut at byte 0 leaves nothing.
    #[test]
    fn a_cut_at_every_byte_of_a_persist_leaves_a_chain_that_verifies() {
        let old = record(A, 1, Op::Rotate, 1, &pk(B));
        let new = record(A, 2, Op::Add, 1, &pk(0x43));
        let before = mirrors([&old, &[]], 1, 1);
        assert_eq!((before.source, before.good_len), (0, old.len()));
        let target = persist_plan(&before, new.len()).expect("room");
        let mut content = old.clone();
        content.extend_from_slice(&new);
        for k in 0..=content.len() {
            let mut files: [Vec<u8>; 2] = [old.clone(), Vec::new()];
            files[target] = content[..k].to_vec();
            let m = mirrors([&files[0], &files[1]], 1, 1);
            assert!(!m.cut, "cut at {k}");
            assert!(can_sign(&m.replay.set, B), "the rotated-in key verifies after a cut at byte {k}");
            let want = if k == content.len() { 2 } else { 1 };
            assert_eq!(m.replay.set.seq(), want, "cut at {k}");
        }
    }

    /// A record from another chain, appended to a volume's chain file, is not applied: the replay stops
    /// at the last record that links, the file's good length ends there, and applying it is refused.
    /// **Canary:** `keyset-canary-prev-ignored`.
    #[test]
    fn a_record_from_another_chain_in_the_file_is_not_applied() {
        use azos_crypto::keyset::Refusal;
        let first = record(A, 1, Op::Add, 0, &pk(B));
        let own_second = record(A, 2, Op::Add, 0, &pk(0x43));
        // The other chain's second record: the root signed it, its number is the next, it links elsewhere.
        let _other_first = record(A, 1, Op::Add, 0, &pk(0x45));
        let foreign = record(A, 2, Op::Add, 0, &pk(0x66));
        let mut file = first.clone();
        file.extend_from_slice(&foreign);
        let m = mirrors([&file, &[]], 0, 0);
        assert_eq!((m.replay.set.seq(), m.good_len, m.replay.stopped), (1, first.len(), Some((first.len(), Refusal::Prev))));
        assert!(!can_sign(&m.replay.set, 0x66));
        let mut set = m.replay.set;
        assert_eq!(trust::apply(&mut set, &foreign, &no_r()).result, Err(Refusal::Prev));
        assert_eq!(trust::apply(&mut set, &own_second, &no_r()).result, Ok(()));
    }

    /// A partial tail is dropped, not built on: the next record goes where the good bytes end.
    /// **Canary:** `trust-canary-tail-append`.
    #[test]
    fn a_partial_tail_is_not_built_on() {
        let old = record(A, 1, Op::Add, 0, &pk(B));
        let mut torn = old.clone();
        torn.extend_from_slice(&[7u8; 40]);
        let m = mirrors([&torn, &[]], 0, 0);
        assert_eq!(m.good_len, old.len());
        assert_eq!(m.replay.set.seq(), 1);
    }

    /// A chain that replays to less than BOOTMETA remembers was cut: the set it leads to takes no record.
    /// **Canary:** `trust-canary-cut-chain`.
    #[test]
    fn a_chain_shorter_than_the_volume_remembers_is_cut() {
        let add = record(A, 1, Op::Add, 0, &pk(B));
        let mut full = add.clone();
        full.extend_from_slice(&record(A, 2, Op::Revoke, 0, &key_id(1, &pk(B))));
        assert!(!mirrors([&full, &[]], 0, 2).cut, "whole");
        assert!(mirrors([&add, &[]], 0, 2).cut, "the revoke was cut away");
        assert!(!mirrors([&add, &full], 0, 2).cut, "the other mirror is whole");
    }

    /// An enforced boot that finds the chain cut holds no key: the shorter chain's set, the embedded
    /// keys here, would trust the key the cut-off record revoked. Unenforced, the replay's set stands.
    /// **Canary:** `trust-canary-cut-keeps-set`.
    #[test]
    fn enforced_cut_leaves_no_key() {
        use crate::trust::{in_force_after_load, refused_before_apply, InForce};
        let add = record(A, 1, Op::Add, 0, &pk(B));
        let cut = mirrors([&add, &[]], 0, 2);
        let held = in_force_after_load(&cut, true);
        assert!(matches!(held, InForce::Cut), "enforced: nothing in force");
        assert!(held.keys(|| cut.replay.set).is_empty());
        assert_eq!(refused_before_apply(&held, &cut), Some(azos_crypto::keyset::Refusal::Cut));
        assert!(matches!(in_force_after_load(&cut, false), InForce::Set(_)), "unenforced: the replay's set");
        assert!(matches!(in_force_after_load(&mirrors([&add, &[]], 0, 1), true), InForce::Set(_)), "not cut");
    }

    /// The boot's replay asks BOOTMETA to hold what the chain reaches. **Canary:** `trust-canary-load-floors`.
    #[test]
    fn the_floors_a_chain_reaches_are_held() {
        let m = mirrors([&record(A, 1, Op::Rotate, 1, &pk(B)), &[]], 0, 0);
        assert_eq!(floors_to_hold(&m.replay.set), (1, 1));
    }

    /// A record that retires a key, admitted in a build that does not enforce secure boot with no recovery
    /// signature to check it against, says so in its decision record (`op` carries `RECOVERY_UNCHECKED`), at
    /// the boot's replay and at the console; an ADD, which retires nothing, does not.
    /// **Canary:** `trust-canary-unchecked-unrecorded`.
    #[test]
    fn a_record_admitted_without_a_recovery_check_says_so_in_its_decision_record() {
        use crate::trust::{Judged, RECOVERY_UNCHECKED};
        let add = record(A, 1, Op::Add, 0, &pk(0x43));
        let rotate = record(A, 2, Op::Rotate, 1, &pk(B));
        let mut file = add.clone();
        file.extend_from_slice(&rotate);
        let dev = RecoveryRule::new(&[], 0, false);
        let mut seen: Vec<Judged> = Vec::new();
        let m = replay_mirrors::<4>(&KeySet::anchor(&pk(A), &pk(R)), [&file, &[]], 0, 0, &dev, |j| seen.push(*j));
        assert_eq!((m.replay.set.seq(), seen.len()), (2, 2));
        assert!(!seen[0].recovery_unchecked && seen[0].numbers()[0] == 1, "an ADD retires nothing");
        assert!(seen[1].recovery_unchecked, "the rotation was admitted unchecked");
        assert_eq!(seen[1].numbers()[0], 2 | RECOVERY_UNCHECKED);
        assert_eq!(seen[1].outcome.result, Ok(()));
        // The console: the same record applied to the set before it.
        let dev = RecoveryRule::new(&[], 0, false);
        let mut set = mirrors([&add, &[]], 0, 0).replay.set;
        let o = trust::apply(&mut set, &rotate, &dev);
        assert!(dev.judged(o).recovery_unchecked);
        // Enforced, the same record is refused, and a refusal carries no mark.
        let enforced = RecoveryRule::new(&[], 0, true);
        let mut set = mirrors([&add, &[]], 0, 0).replay.set;
        let j = enforced.judged(trust::apply(&mut set, &rotate, &enforced));
        assert!(j.outcome.result.is_err() && !j.recovery_unchecked);
    }

    /// After a boot that found the chain claimed, nothing verifies and a record is refused as `Busy`, the
    /// reason, not as the `Storage` an empty set and the mirrors' set disagreeing would read as.
    /// **Canary:** `trust-canary-busy-storage`.
    #[test]
    fn after_a_busy_boot_a_record_is_refused_as_busy() {
        use crate::trust::{refused_before_apply, InForce};
        use azos_crypto::keyset::Refusal;
        let chain = record(A, 1, Op::Add, 0, &pk(B));
        let m = mirrors([&chain, &[]], 0, 0);
        let none = mirrors([&[], &[]], 0, 0);
        assert_eq!(refused_before_apply(&InForce::Busy, &m), Some(Refusal::Busy));
        assert_eq!(refused_before_apply(&InForce::Busy, &none), Some(Refusal::Busy));
        assert!(InForce::<4>::Busy.keys(|| m.replay.set).is_empty());
        assert_eq!(refused_before_apply(&InForce::Unloaded, &m), None);
        assert_eq!(refused_before_apply(&InForce::Set(m.replay.set), &m), None);
        assert_eq!(refused_before_apply(&InForce::Set(none.replay.set), &m), Some(Refusal::Storage));
        assert_eq!(refused_before_apply(&InForce::Set(m.replay.set), &mirrors([&chain, &[]], 0, 2)), Some(Refusal::Cut));
    }

    /// A record that would leave the recovery slot's key retired is refused. **Canary:** `trust-canary-recovery-key`.
    #[test]
    fn a_record_cannot_retire_the_key_the_recovery_slot_is_signed_with() {
        use azos_crypto::keyset::Refusal;
        let rotate = record(A, 1, Op::Rotate, 1, &pk(B));
        let (by_a, by_b) = (rsig_by(A), rsig_by(B));
        let rule = |r_sig| RecoveryRule::new(r_sig, 0, true);
        let apply = |r_sig| trust::apply(&mut KeySet::<4>::anchor(&pk(A), &pk(R)), &rotate, &rule(r_sig)).result;
        assert_eq!(apply(&by_a), Err(Refusal::RecoverySlot), "signed by the key it retires");
        assert_eq!(apply(&by_b), Ok(()), "re-signed by the new key");
        assert_eq!(trust::apply(&mut KeySet::<4>::anchor(&pk(A), &pk(R)), &record(A, 1, Op::Add, 0, &pk(B)), &rule(&by_a)).result, Ok(()));
    }

    /// A rotation of the module keys retires no update key, so the recovery slot's rule lets it pass even
    /// where it refuses an update rotation; the set's module keys are the new one alone.
    #[test]
    fn a_module_rotation_spares_recovery() {
        use azos_crypto::keyset::Role;
        MODULE_ANCHOR.with(|m| m.set(pk(0x4d)));
        let module = record_of_role(Role::Module as u8, 1, Op::Rotate, 1, &pk(B));
        let mut set = KeySet::<4>::anchors(&pk(A), &pk(0x4d), &pk(R));
        let by_a = rsig_by(A);
        assert_eq!(trust::apply(&mut set, &module, &RecoveryRule::new(&by_a, 0, true)).result, Ok(()));
        assert!(can_sign(&set, A) && !can_sign(&set, B), "the update keys are unchanged");
        assert!(can_sign(&set.of(Role::Module), B) && !can_sign(&set.of(Role::Module), 0x4d));
    }

    /// A chain copied to the volume is judged at boot as the console judges a record: the replay stops at the
    /// rotation that would retire the recovery slot's signer, the set stands at the record before it, and
    /// the next record is written where it stopped. **Canary:** `trust-canary-replay-skips-recovery`.
    #[test]
    fn a_copied_chain_that_retires_the_recovery_signer_is_refused_at_boot() {
        use azos_crypto::keyset::Refusal;
        let add = record(A, 1, Op::Add, 0, &pk(0x43));
        let mut file = add.clone();
        file.extend_from_slice(&record(A, 2, Op::Rotate, 1, &pk(B)));
        let by_a = rsig_by(A);
        let m = replay_mirrors::<4>(&KeySet::anchor(&pk(A), &pk(R)), [&file, &[]], 0, 0, &RecoveryRule::new(&by_a, 0, true), |_| {});
        assert_eq!(m.replay.stopped, Some((add.len(), Refusal::RecoverySlot)));
        assert_eq!((m.replay.set.seq(), m.replay.set.floor(), m.good_len), (1, 0, add.len()));
        assert!(can_sign(&m.replay.set, A) && !can_sign(&m.replay.set, B), "the genesis key still signs, recovery still boots");
        assert_eq!(floors_to_hold(&m.replay.set), (0, 1), "the floor stays where it was");
    }

    /// A rotation BOOTMETA already remembers is not judged again: a recovery signature damaged or
    /// replaced since cannot take the device back below a floor it runs on. **Canary:** `trust-canary-recovery-rejudged`.
    #[test]
    fn a_rotation_the_device_already_runs_on_is_not_judged_again() {
        let file = record(A, 1, Op::Rotate, 1, &pk(B));
        let by_a = rsig_by(A);
        for r_sig in [&by_a[..], &[], &[7u8; 40]] {
            let m = replay_mirrors::<4>(&KeySet::anchor(&pk(A), &pk(R)), [&file, &[]], 1, 1, &RecoveryRule::new(r_sig, 1, true), |_| {});
            assert_eq!((m.replay.stopped, m.replay.set.seq(), m.cut), (None, 1, false));
            assert!(can_sign(&m.replay.set, B));
        }
    }

    /// A recovery signature that is missing, does not parse or names a key the set does not trust cannot
    /// say which key to keep: a record that retires none passes; one that retires any is refused when
    /// secure boot is enforced, and passes, said, when it is not. **Canary:** `trust-canary-recovery-unknown`.
    #[test]
    fn without_a_recovery_signature_an_enforced_build_refuses_a_record_that_retires_a_key() {
        use azos_crypto::keyset::Refusal;
        let rotate = record(A, 1, Op::Rotate, 1, &pk(B));
        let add = record(A, 1, Op::Add, 0, &pk(B));
        let stranger = rsig_by(0x77);
        for r_sig in [&[][..], &[7u8; 40], &stranger] {
            let enforced = RecoveryRule::new(r_sig, 0, true);
            let anchor = || KeySet::<4>::anchor(&pk(A), &pk(R));
            assert_eq!(trust::apply(&mut anchor(), &rotate, &enforced).result, Err(Refusal::RecoverySlot));
            assert_eq!(trust::apply(&mut anchor(), &add, &enforced).result, Ok(()), "an ADD retires nothing");
            assert!(!enforced.passed_unprotected());
            let dev = RecoveryRule::new(r_sig, 0, false);
            assert_eq!(trust::apply(&mut anchor(), &add, &dev).result, Ok(()));
            assert!(!dev.passed_unprotected(), "nothing to say for a record that retires no key");
            assert_eq!(trust::apply(&mut anchor(), &rotate, &dev).result, Ok(()));
            assert!(dev.passed_unprotected(), "said when it passes unchecked");
        }
    }
}
