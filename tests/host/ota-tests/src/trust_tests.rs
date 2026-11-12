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
use azos_crypto::keyset::{KeySet, Op, RECORD_DOMAIN};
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

/// A record signed by the root key (`_signer` names who the test thinks of as the author).
pub(crate) fn record(_signer: u8, seq: u32, op: Op, epoch: u32, operand: &[u8]) -> Vec<u8> {
    let mut v = b"KSET".to_vec();
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&64u16.to_le_bytes());
    v.extend_from_slice(&key_id(1, &pk(R)));
    v.extend_from_slice(&seq.to_le_bytes());
    v.extend_from_slice(&[op as u8, 0, 0, 0]);
    v.extend_from_slice(&epoch.to_le_bytes());
    v.extend_from_slice(operand);
    let mut msg = RECORD_DOMAIN.to_vec();
    msg.extend_from_slice(&v);
    v.extend_from_slice(&sk(R).sign(&msg).to_bytes());
    v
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
    let r = trust::replay::<4>(&pk(A), &pk(R), &chain, 3, |_| seen += 1);
    assert_eq!((r.applied, seen), (0, 0), "nothing of the chain is read");
    assert_eq!(r.stopped, Some((0, Refusal::Disabled)), "and it is said to be ignored");
    assert!(can_sign(&r.set, A) && !can_sign(&r.set, B), "the genesis key stands, the volume's floor does not retire it");
    assert_eq!(r.set.floor(), 0);
    let mut set = KeySet::<4>::anchor(&pk(A), &pk(R));
    let o = trust::apply(&mut set, &chain);
    assert_eq!(o.result, Err(Refusal::Disabled));
    assert!(can_sign(&set, A) && !can_sign(&set, B) && set.seq() == 0);
    // No chain, nothing to say.
    assert_eq!(trust::replay::<4>(&pk(A), &pk(R), &[], 0, |_| {}).stopped, None);
    assert!(!trust::ROTATION);
}

/// Rotation on: the chain leads to the set, and the volume's raise-only floor
/// holds when the chain is cut. **Canary:** `keyset-canary-bootmeta-floor`.
#[cfg(feature = "key-rotation")]
#[test]
fn with_rotation_on_the_chain_leads_to_the_set_and_the_volumes_floor_holds() {
    assert!(trust::ROTATION);
    let chain = record(A, 1, Op::Rotate, 1, &pk(B));
    let r = trust::replay::<4>(&pk(A), &pk(R), &chain, 0, |_| {});
    assert_eq!((r.applied, r.stopped), (1, None));
    assert!(can_sign(&r.set, B) && !can_sign(&r.set, A), "rotated: the new key signs, the old does not");
    assert_eq!(r.set.floor(), 1);
    // The chain is lost, the volume remembers the floor the rotation raised it to.
    let r = trust::replay::<4>(&pk(A), &pk(R), &[], 1, |_| {});
    assert!(!can_sign(&r.set, A), "a retired key stays retired when the chain is gone");
    assert!(r.set.is_empty(), "and the device trusts nothing until a chain that holds a current key returns");
    // Without a memory of it the genesis key would be back.
    assert!(can_sign(&trust::replay::<4>(&pk(A), &pk(R), &[], 0, |_| {}).set, A));
}

#[cfg(feature = "key-rotation")]
#[test]
fn with_rotation_on_a_record_is_applied_and_the_chain_file_is_bounded() {
    use crate::trust::CHAIN_MAX;
    let mut set = KeySet::<4>::anchor(&pk(A), &pk(R));
    let o = trust::apply(&mut set, &record(A, 1, Op::Add, 0, &pk(B)));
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
