// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `azos_crypto::keyset`: the update key set. Each rule has a canary feature of
//! this crate that skips exactly it (`keyset-canary-*`), and the test that
//! states the rule goes red.

use azos_crypto::keyset::{genesis, record_hash, wire_len, KeySet, Op, Refusal, Role, RECORD_DOMAIN, RECORD_FIXED_LEN, RECORD_FORMAT};
use azos_crypto::sha256::sha256;
use azos_crypto::sig::{key_id, manifest_message, Rsig, RsigKind, SigAlg, TrustedKeys, KEY_LEN};
use ed25519_dalek::{Signer, SigningKey};

fn sk(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn pk(n: u8) -> [u8; KEY_LEN] {
    sk(n).verifying_key().to_bytes()
}

fn id(n: u8) -> [u8; 32] {
    key_id(1, &pk(n))
}

const A: u8 = 0x41;
const B: u8 = 0x42;
const C: u8 = 0x43;
const EVIL: u8 = 0x66;
/// The root key: the only signer of records.
const R: u8 = 0x52;

/// Who signs a record the test means to be valid: the root, whatever signer the
/// call names (the tests keep the names for what a record is about); a stranger stays one.
fn who(s: u8) -> u8 {
    if s == EVIL { s } else { R }
}

thread_local! {
    /// The hash of the record the test built last for each sequence number: what the next number links to.
    static BUILT: std::cell::RefCell<std::collections::HashMap<u32, [u8; 32]>> = Default::default();
    /// The module key of the set the test's chain starts from ([`module_set`] sets it; zero: none).
    static MODULE_ANCHOR: std::cell::Cell<[u8; KEY_LEN]> = const { std::cell::Cell::new([0; KEY_LEN]) };
}

/// The genesis value of a set anchored at `A`, with this test's module key, under root `R`.
fn genesis_of_test() -> [u8; 32] {
    genesis(&pk(A), &MODULE_ANCHOR.with(std::cell::Cell::get), &pk(R))
}

/// The `prev` of the record numbered `seq` in the chain this test is building from anchor `A`
/// (the hash of the record it built at `seq - 1`; zero when it built none).
fn prev_of(seq: u32) -> [u8; 32] {
    if seq == 1 {
        return genesis_of_test();
    }
    BUILT.with(|b| b.borrow().get(&seq.wrapping_sub(1)).copied().unwrap_or([0; 32]))
}

/// A record signed by `signer`, naming `named` as its signer in the head, linked to the record the
/// test built before it.
fn record_as(signer: u8, named: u8, seq: u32, op: Op, epoch: u32, operand: &[u8]) -> Vec<u8> {
    let rec = record_linked(signer, named, &prev_of(seq), seq, op, epoch, operand);
    BUILT.with(|b| b.borrow_mut().insert(seq, record_hash(&rec)));
    rec
}

/// A record with an explicit `prev`.
fn record_linked(signer: u8, named: u8, prev: &[u8; 32], seq: u32, op: Op, epoch: u32, operand: &[u8]) -> Vec<u8> {
    record_of_role(signer, named, prev, seq, op, 0, epoch, operand)
}

/// A record of the key role byte `role`.
#[allow(clippy::too_many_arguments)]
fn record_of_role(signer: u8, named: u8, prev: &[u8; 32], seq: u32, op: Op, role: u8, epoch: u32, operand: &[u8]) -> Vec<u8> {
    record_of_format(signer, named, prev, seq, op, role, RECORD_FORMAT, epoch, operand)
}

/// A record whose format bytes (46..48) say `format`.
#[allow(clippy::too_many_arguments)]
fn record_of_format(signer: u8, named: u8, prev: &[u8; 32], seq: u32, op: Op, role: u8, format: u16, epoch: u32, operand: &[u8]) -> Vec<u8> {
    let mut v = b"KSET".to_vec();
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&64u16.to_le_bytes());
    v.extend_from_slice(&id(named));
    v.extend_from_slice(&seq.to_le_bytes());
    v.extend_from_slice(&[op as u8, role]);
    v.extend_from_slice(&format.to_le_bytes());
    v.extend_from_slice(&epoch.to_le_bytes());
    v.extend_from_slice(prev);
    v.extend_from_slice(operand);
    let mut msg = RECORD_DOMAIN.to_vec();
    msg.extend_from_slice(&v);
    v.extend_from_slice(&sk(signer).sign(&msg).to_bytes());
    v
}

fn record(signer: u8, seq: u32, op: Op, epoch: u32, operand: &[u8]) -> Vec<u8> {
    record_as(who(signer), who(signer), seq, op, epoch, operand)
}

fn add(signer: u8, seq: u32, key: u8, epoch: u32) -> Vec<u8> {
    record(signer, seq, Op::Add, epoch, &pk(key))
}

fn rotate(signer: u8, seq: u32, key: u8, epoch: u32) -> Vec<u8> {
    record(signer, seq, Op::Rotate, epoch, &pk(key))
}

fn revoke(signer: u8, seq: u32, key: u8) -> Vec<u8> {
    record(signer, seq, Op::Revoke, 0, &id(key))
}

fn raise(signer: u8, seq: u32, epoch: u32) -> Vec<u8> {
    record(signer, seq, Op::Raise, epoch, &[])
}

/// An `RSIG` of `kind` by key `who`.
fn rsig(who: u8, kind: RsigKind) -> Vec<u8> {
    let payload = b"the signed payload";
    let msg = manifest_message(kind, SigAlg::Ed25519, 3, payload.len() as u32, &sha256(payload));
    let mut v = b"RSIG".to_vec();
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&64u16.to_le_bytes());
    v.extend_from_slice(&id(who));
    v.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    v.extend_from_slice(&3u32.to_le_bytes());
    v.extend_from_slice(&sk(who).sign(&msg).to_bytes());
    v
}

fn trusts<K: TrustedKeys>(keys: &K, who: u8) -> bool {
    let f = rsig(who, RsigKind::Kernel);
    Rsig::parse(&f).unwrap().verify(keys, RsigKind::Kernel, &sha256(b"the signed payload"))
}

fn set<const N: usize>() -> KeySet<N> {
    KeySet::anchor(&pk(A), &pk(R))
}

fn applied<const N: usize>(s: &mut KeySet<N>, rec: &[u8]) {
    let o = s.apply(rec);
    assert_eq!(o.result, Ok(()), "{o:?}");
}

fn refused<const N: usize>(s: &mut KeySet<N>, rec: &[u8], why: Refusal) {
    let (floor, seq) = (s.floor(), s.seq());
    assert_eq!(s.apply(rec).result, Err(why));
    assert_eq!((s.floor(), s.seq()), (floor, seq), "a refused record changes nothing");
}

#[test]
fn the_anchor_is_the_embedded_key_at_epoch_zero() {
    let s = set::<4>();
    assert!(trusts(&s, A) && !trusts(&s, B));
    assert_eq!((s.floor(), s.seq(), s.verifying()), (0, 0, 1));
    assert!(KeySet::<4>::anchor(&[0; KEY_LEN], &pk(R)).is_empty(), "no embedded key, no trust");
    // The array anchor (rotation off) answers the same questions.
    assert!(trusts(&pk(A), A) && !trusts(&pk(A), B) && !trusts(&[0u8; KEY_LEN], A));
}

/// Rotation: one signed record adds the new key and retires the old.
/// **Canary:** `keyset-canary-epoch-ignored` (the floor is not asked) leaves the
/// old key verifying.
#[test]
fn a_rotation_adds_the_new_key_and_retires_the_old() {
    let mut s = set::<4>();
    applied(&mut s, &rotate(A, 1, B, 1));
    assert!(trusts(&s, B), "the new key verifies");
    assert!(!trusts(&s, A), "the old key is below the floor");
    assert_eq!((s.floor(), s.seq(), s.verifying()), (1, 1, 1));
    // The retired key can no longer change the set.
    refused(&mut s, &record_as(A, A, 2, Op::Add, 1, &pk(C)), Refusal::Signer);
    applied(&mut s, &add(A, 2, C, 1));
    assert!(trusts(&s, C));
}

#[test]
fn an_added_key_serves_beside_the_old_one_until_the_floor_rises() {
    let mut s = set::<4>();
    applied(&mut s, &add(A, 1, B, 1));
    assert!(trusts(&s, A) && trusts(&s, B), "overlap: both verify");
    applied(&mut s, &raise(B, 2, 1));
    assert!(!trusts(&s, A) && trusts(&s, B), "the raise retires what is below it");
    // The signature names its key: B's signature is not found under A's id.
    let f = rsig(B, RsigKind::Kernel);
    let r = Rsig::parse(&f).unwrap();
    assert!(r.names_key(&s));
}

/// Revocation removes a key id; the key cannot return. **Canary:**
/// `keyset-canary-revoked-accepted` keeps verifying a revoked key.
#[test]
fn a_revoked_key_verifies_no_more_and_cannot_be_added_back() {
    let mut s = set::<4>();
    applied(&mut s, &add(A, 1, B, 0));
    assert!(trusts(&s, B));
    applied(&mut s, &revoke(A, 2, B));
    assert!(!trusts(&s, B), "revoked");
    assert!(trusts(&s, A), "the others are untouched");
    refused(&mut s, &add(A, 3, B, 0), Refusal::Duplicate);
    refused(&mut s, &revoke(A, 3, B), Refusal::Unknown);
    refused(&mut s, &revoke(A, 3, EVIL), Refusal::Unknown);
    // A revoked key does not sign records.
    refused(&mut s, &record_as(B, B, 3, Op::Add, 0, &pk(C)), Refusal::Signer);
}

/// Records apply in sequence and only by a verifying key that signed them.
/// **Canaries:** `keyset-canary-seq-ignored` (a replay is applied),
/// `keyset-canary-record-signature` (a named signer is enough).
#[test]
fn a_record_is_the_next_in_sequence_and_signed_by_a_verifying_key() {
    let mut s = set::<4>();
    let first = add(A, 1, B, 0);
    applied(&mut s, &first);
    refused(&mut s, &first, Refusal::Sequence);
    refused(&mut s, &add(A, 3, C, 0), Refusal::Sequence);
    refused(&mut s, &add(A, 0, C, 0), Refusal::Sequence);
    // A stranger naming itself, and a stranger naming the owner.
    refused(&mut s, &add(EVIL, 2, C, 0), Refusal::Signer);
    refused(&mut s, &record_as(EVIL, R, 2, Op::Add, 0, &pk(C)), Refusal::Signature);
    // One bit of the signature.
    let mut bad = add(A, 2, C, 0);
    let n = bad.len();
    bad[n - 1] ^= 1;
    refused(&mut s, &bad, Refusal::Signature);
    applied(&mut s, &add(A, 2, C, 0));
}

/// Only the root key signs records: a key that verifies updates, the genesis key
/// included, cannot change the set, and a build with no root key accepts none.
/// **Canary:** `keyset-canary-root-only`.
#[test]
fn a_verifying_key_cannot_sign_a_record() {
    let mut s = set::<4>();
    refused(&mut s, &record_as(A, A, 1, Op::Add, 0, &pk(B)), Refusal::Signer);
    refused(&mut s, &record_as(A, A, 1, Op::Rotate, 1, &pk(B)), Refusal::Signer);
    applied(&mut s, &add(A, 1, B, 0));
    refused(&mut s, &record_as(B, B, 2, Op::Revoke, 0, &id(A)), Refusal::Signer);
    // The root's id with a verifying key's signature.
    refused(&mut s, &record_as(A, R, 2, Op::Raise, 1, &[]), Refusal::Signature);
    // No root embedded: nothing is accepted, not even a record signed by the key a root would be.
    let mut none = KeySet::<4>::anchor(&pk(A), &[0; KEY_LEN]);
    refused(&mut none, &record_as(R, R, 1, Op::Add, 0, &pk(B)), Refusal::Signer);
}

/// The set is never left empty. **Canary:** `keyset-canary-last-key`.
#[test]
fn a_record_can_never_leave_no_verifying_key() {
    let mut s = set::<4>();
    refused(&mut s, &revoke(A, 1, A), Refusal::LastKey);
    refused(&mut s, &raise(A, 1, 1), Refusal::LastKey);
    applied(&mut s, &rotate(A, 1, A, 1)); // the genesis key renewed at epoch 1: its old entry leaves with the raise
    assert!(trusts(&s, A));
}

/// A rotation frees the slots the retired keys held.
#[test]
fn the_set_holds_at_most_n_keys_and_a_rotation_frees_the_retired() {
    let mut s = set::<2>();
    applied(&mut s, &add(A, 1, B, 3));
    refused(&mut s, &add(A, 2, C, 3), Refusal::Full);
    applied(&mut s, &rotate(A, 2, C, 4));
    assert!(trusts(&s, C) && !trusts(&s, A) && !trusts(&s, B));
    assert_eq!(s.floor(), 4);
}

#[test]
fn the_epoch_of_each_op_is_checked_against_the_floor() {
    let mut s = set::<4>();
    applied(&mut s, &add(A, 1, B, 5));
    applied(&mut s, &raise(A, 2, 3));
    assert!(!trusts(&s, A) && trusts(&s, B));
    refused(&mut s, &add(B, 3, C, 2), Refusal::Epoch);
    refused(&mut s, &rotate(B, 3, C, 3), Refusal::Epoch);
    refused(&mut s, &raise(B, 3, 3), Refusal::Epoch);
    refused(&mut s, &raise(B, 3, 2), Refusal::Epoch);
    refused(&mut s, &record(B, 3, Op::Revoke, 7, &id(B)), Refusal::Epoch);
    applied(&mut s, &add(B, 3, C, 3));
}

#[test]
fn a_record_that_is_not_one_is_refused_and_changes_nothing() {
    let good = add(A, 1, B, 0);
    assert_eq!(wire_len(&good), Ok(good.len()));
    assert_eq!(good.len(), RECORD_FIXED_LEN + 32 + 64);
    assert_eq!(RECORD_FIXED_LEN, 84);
    let mut cases: Vec<(&str, Vec<u8>, Refusal)> = Vec::new();
    let mutate = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut r = good.clone();
        f(&mut r);
        r
    };
    cases.push(("magic", mutate(&|r| r[0] = b'X'), Refusal::Format));
    cases.push(("format", mutate(&|r| r[46] = 2), Refusal::Format));
    cases.push(("role", mutate(&|r| r[45] = 2), Refusal::Format));
    cases.push(("op", mutate(&|r| r[44] = 9), Refusal::Format));
    cases.push(("algorithm", mutate(&|r| r[4] = 2), Refusal::Algorithm));
    cases.push(("sig_len", mutate(&|r| r[6] = 63), Refusal::Format));
    cases.push(("cut", mutate(&|r| {
        r.pop();
    }), Refusal::Truncated));
    cases.push(("head only", good[..RECORD_FIXED_LEN - 1].to_vec(), Refusal::Truncated));
    cases.push(("trailing", mutate(&|r| r.push(0)), Refusal::Format));
    for (what, rec, why) in cases {
        let mut s = set::<4>();
        assert_eq!(s.apply(&rec).result, Err(why), "{what}");
        assert_eq!((s.floor(), s.seq(), s.verifying()), (0, 0, 1), "{what}");
    }
}

#[test]
fn the_lookup_finds_the_named_key_among_many_and_an_unnamed_signature_tries_each() {
    let mut s = set::<4>();
    applied(&mut s, &add(A, 1, B, 0));
    applied(&mut s, &add(A, 2, C, 0));
    for who in [A, B, C] {
        assert!(trusts(&s, who), "{who:#x}");
    }
    assert!(!trusts(&s, EVIL));
    let sig = sk(C).sign(b"msg").to_bytes();
    assert!(s.verify_any(SigAlg::Ed25519, b"msg", &sig));
    assert!(!s.verify_any(SigAlg::Ed25519, b"other", &sig));
    applied(&mut s, &revoke(A, 3, C));
    assert!(!s.verify_any(SigAlg::Ed25519, b"msg", &sig), "a revoked key signs nothing, named or not");
}

fn chain(recs: &[Vec<u8>]) -> Vec<u8> {
    recs.concat()
}

#[test]
fn a_chain_replays_to_the_set_its_records_lead_to() {
    let c = chain(&[add(A, 1, B, 1), rotate(B, 2, C, 2)]);
    let mut seen = Vec::new();
    let r = KeySet::<4>::replay(&pk(A), &pk(R), &c, 0, |o| seen.push(*o));
    assert_eq!((r.applied, r.stopped), (2, None));
    assert!(trusts(&r.set, C) && !trusts(&r.set, A) && !trusts(&r.set, B));
    assert_eq!((r.set.floor(), r.set.seq()), (2, 2));
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|o| o.result.is_ok()));
    // The numbers of a decision record: the op, the key, the floor after it.
    let id8 = u64::from_le_bytes(id(B)[..8].try_into().unwrap());
    assert_eq!(seen[0].numbers(), [1, id8, 0]);
    assert_eq!(seen[1].numbers()[0], 2);
    assert_eq!(seen[1].numbers()[2], 2);
}

/// What the volume's raise-only `min_key_epoch` is for: a chain cut after a
/// rotation (or lost) must not bring the retired key back. **Canary:**
/// `keyset-canary-bootmeta-floor` lets the cut chain stand.
#[test]
fn a_cut_chain_keeps_the_floor_the_volume_remembers() {
    let full = chain(&[add(A, 1, B, 1), rotate(B, 2, C, 2)]);
    let cut = &full[..add(A, 1, B, 1).len()];
    // Nothing remembered: the cut chain is all the device has, and the genesis key is back.
    let r = KeySet::<4>::replay(&pk(A), &pk(R), cut, 0, |_| {});
    assert!(trusts(&r.set, A) && trusts(&r.set, B));
    // The volume remembers floor 2: both keys of the cut chain are below it.
    let r = KeySet::<4>::replay(&pk(A), &pk(R), cut, 2, |_| {});
    assert!(r.set.is_empty(), "no key of the cut chain is at the floor the volume holds");
    assert!(!trusts(&r.set, A) && !trusts(&r.set, B));
    // And the whole chain, with the same memory, is unaffected.
    let r = KeySet::<4>::replay(&pk(A), &pk(R), &full, 2, |_| {});
    assert!(trusts(&r.set, C));
    // A key added at or above the floor before the cut still verifies.
    let c = chain(&[add(A, 1, B, 1), add(A, 2, C, 2)]);
    let r = KeySet::<4>::replay(&pk(A), &pk(R), &c, 2, |_| {});
    assert!(trusts(&r.set, C) && !trusts(&r.set, A) && !trusts(&r.set, B));
}

#[test]
fn a_replay_stops_at_the_first_bad_record_and_says_where_and_why() {
    let first = add(A, 1, B, 1);
    let forged = record_as(EVIL, R, 2, Op::Add, 1, &pk(C));
    let c = chain(&[first.clone(), forged, add(A, 3, C, 1)]);
    let mut last = None;
    let r = KeySet::<4>::replay(&pk(A), &pk(R), &c, 0, |o| last = Some(*o));
    assert_eq!((r.applied, r.stopped), (1, Some((first.len(), Refusal::Signature))));
    assert!(trusts(&r.set, A) && trusts(&r.set, B) && !trusts(&r.set, C), "the later record is not applied");
    assert_eq!(last.unwrap().result, Err(Refusal::Signature));
    assert_eq!(last.unwrap().numbers()[2], Refusal::Signature.code());

    let tail = chain(&[first.clone(), vec![1, 2, 3]]);
    assert_eq!(KeySet::<4>::replay(&pk(A), &pk(R), &tail, 0, |_| {}).stopped, Some((first.len(), Refusal::Truncated)));
    let junk = chain(&[first.clone(), vec![0; RECORD_FIXED_LEN + 8]]);
    assert_eq!(KeySet::<4>::replay(&pk(A), &pk(R), &junk, 0, |_| {}).stopped, Some((first.len(), Refusal::Format)));
    assert_eq!(KeySet::<4>::replay(&pk(A), &pk(R), &[], 0, |_| {}).applied, 0);
}

/// The record tool (`tools/sign/keyset_record.py`) writes what the device parses:
/// its ADD record of fixed keys equals the bytes built here, and applies.
#[test]
fn the_signing_tool_writes_the_records_the_device_reads() {
    let hex = include_str!("../fixtures/keyset_record.hex").trim();
    let tool: Vec<u8> = (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
    assert_eq!(tool, add(A, 1, B, 1), "the tool and the device read the same layout and sign the same message");
    let mut s = set::<4>();
    applied(&mut s, &tool);
    assert!(trusts(&s, B));
}

/// ROTATE raises the floor before it looks for a duplicate, so it can bring back a
/// key whose tombstone the new floor drops. **Canary:** `keyset-canary-rotate-order`.
#[test]
fn a_rotation_can_re_add_a_key_its_floor_drops_the_tombstone_of() {
    let mut s = set::<4>();
    applied(&mut s, &add(A, 1, B, 0));
    applied(&mut s, &revoke(A, 2, B));
    refused(&mut s, &add(A, 3, B, 1), Refusal::Duplicate);
    applied(&mut s, &rotate(A, 3, B, 1));
    assert!(trusts(&s, B) && !trusts(&s, A));
}

/// A record is bound to its place in one chain: one signed for another chain (or another device's
/// anchor) is refused even though the root signed it and its number is the next. **Canary:**
/// `keyset-canary-prev-ignored` applies the spliced record.
#[test]
fn a_record_spliced_from_another_chain_is_refused() {
    let mut s = set::<4>();
    let first = add(A, 1, B, 1);
    applied(&mut s, &first);
    // Another chain's second record: right number, right signer, linked to some other first record.
    let other_first = add(A, 1, C, 1);
    assert_ne!(other_first, first);
    let spliced = record_linked(R, R, &record_hash(&other_first), 2, Op::Add, 1, &pk(EVIL));
    refused(&mut s, &spliced, Refusal::Prev);
    assert!(!trusts(&s, EVIL));
    // The genuine successor still applies.
    applied(&mut s, &record_linked(R, R, &record_hash(&first), 2, Op::Add, 1, &pk(C)));

    // Another device: a first record signed for an anchor that is not this one's.
    let foreign = record_linked(R, R, &genesis(&pk(EVIL), &[0; KEY_LEN], &pk(R)), 1, Op::Add, 1, &pk(B));
    refused(&mut set::<4>(), &foreign, Refusal::Prev);
    let other_root = record_linked(R, R, &genesis(&pk(A), &[0; KEY_LEN], &pk(EVIL)), 1, Op::Add, 1, &pk(B));
    refused(&mut set::<4>(), &other_root, Refusal::Prev);
    // A first record that links to nothing (all zero) is not the genesis either.
    refused(&mut set::<4>(), &record_linked(R, R, &[0; 32], 1, Op::Add, 1, &pk(B)), Refusal::Prev);
    // And the hash covers the whole record: a record chained to another one's body is not the same link.
    let mut tampered = first.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert_ne!(record_hash(&tampered), record_hash(&first));
}

/// A chain whose records are out of order stops where the order breaks, and a record moved out of
/// its place does not apply: the sequence number catches a move across numbers, the hash a splice
/// that keeps the number.
#[test]
fn a_reordered_chain_is_refused() {
    let r1 = add(A, 1, B, 1);
    let r2 = add(A, 2, C, 1);
    let good = chain(&[r1.clone(), r2.clone()]);
    let ok = KeySet::<4>::replay(&pk(A), &pk(R), &good, 0, |_| {});
    assert_eq!((ok.applied, ok.stopped), (2, None));
    let swapped = chain(&[r2.clone(), r1.clone()]);
    let r = KeySet::<4>::replay(&pk(A), &pk(R), &swapped, 0, |_| {});
    assert_eq!((r.applied, r.stopped), (0, Some((0, Refusal::Sequence))));
    assert_eq!(r.set.seq(), 0);
    // Two chains of the same length from the same anchor: the second records are exchanged.
    let x1 = add(A, 1, B, 1);
    let x2 = record_linked(R, R, &record_hash(&x1), 2, Op::Add, 1, &pk(C));
    let y1 = add(A, 1, C, 1);
    let y2 = record_linked(R, R, &record_hash(&y1), 2, Op::Add, 1, &pk(B));
    let mixed = chain(&[x1.clone(), y2]);
    let r = KeySet::<4>::replay(&pk(A), &pk(R), &mixed, 0, |_| {});
    assert_eq!((r.applied, r.stopped), (1, Some((x1.len(), Refusal::Prev))));
    let both = chain(&[x1, x2]);
    assert_eq!(KeySet::<4>::replay(&pk(A), &pk(R), &both, 0, |_| {}).stopped, None);
}

/// A correct chain of every op passes, and the head after each record is the hash of that record.
#[test]
fn a_correct_chain_passes_and_its_head_is_the_last_records_hash() {
    let recs = [add(A, 1, B, 1), revoke(A, 2, B), add(A, 3, C, 1), raise(A, 4, 1)];
    let mut s = set::<4>();
    assert_eq!(*s.head(), genesis(&pk(A), &[0; KEY_LEN], &pk(R)));
    for r in &recs {
        applied(&mut s, r);
        assert_eq!(*s.head(), record_hash(r));
    }
    let r = KeySet::<4>::replay(&pk(A), &pk(R), &chain(&recs), 0, |_| {});
    assert_eq!((r.applied, r.stopped, r.set.seq()), (4, None, 4));
}

/// The module key: a role of its own beside the update key.
const M: u8 = 0x4d;
const M2: u8 = 0x4e;

/// A record of the module role, linked into the chain the test builds.
fn module_record(seq: u32, op: Op, epoch: u32, operand: &[u8]) -> Vec<u8> {
    let rec = record_of_role(R, R, &prev_of(seq), seq, op, Role::Module as u8, epoch, operand);
    BUILT.with(|b| b.borrow_mut().insert(seq, record_hash(&rec)));
    rec
}

fn module_set() -> KeySet<4> {
    MODULE_ANCHOR.with(|m| m.set(pk(M)));
    KeySet::anchors(&pk(A), &pk(M), &pk(R))
}

/// The genesis value binds the module key: a first record signed for a device with another module
/// key, or with none, is refused there. **Canary:** `keyset-canary-genesis-module`.
#[test]
fn genesis_binds_the_module_key() {
    let none = [0; KEY_LEN];
    assert_ne!(genesis(&pk(A), &pk(M), &pk(R)), genesis(&pk(A), &pk(M2), &pk(R)));
    assert_ne!(genesis(&pk(A), &pk(M), &pk(R)), genesis(&pk(A), &none, &pk(R)));
    let mut s = module_set();
    let first = add(A, 1, B, 1);
    applied(&mut s, &first);
    refused(&mut KeySet::<4>::anchors(&pk(A), &pk(M2), &pk(R)), &first, Refusal::Prev);
    refused(&mut KeySet::<4>::anchor(&pk(A), &pk(R)), &first, Refusal::Prev);
}

/// A record of another layout (format bytes not [`RECORD_FORMAT`], zero too) is refused before its
/// length is read from it, signed and linked though it is. **Canary:** `keyset-canary-format-ignored`.
#[test]
fn unknown_record_format_refused() {
    let mut s = set::<4>();
    for format in [RECORD_FORMAT + 1, 0] {
        let later = record_of_format(R, R, &prev_of(1), 1, Op::Add, 0, format, 1, &pk(B));
        assert_eq!(wire_len(&later), Err(Refusal::Format), "format {format}");
        refused(&mut s, &later, Refusal::Format);
    }
    assert!(!trusts(&s, B));
    applied(&mut s, &add(A, 1, B, 1));
}

/// The genesis value hashes the module key the set holds: one with the update key's bytes, or one
/// a set of a single entry has no room for, is none, as in a build that embeds none.
/// **Canary:** `keyset-canary-genesis-raw`.
#[test]
fn genesis_uses_held_module_key() {
    let none = *KeySet::<4>::anchor(&pk(A), &pk(R)).head();
    assert_eq!(*KeySet::<4>::anchors(&pk(A), &pk(A), &pk(R)).head(), none, "the update key's bytes");
    assert_eq!(*KeySet::<1>::anchors(&pk(A), &pk(M), &pk(R)).head(), *KeySet::<1>::anchor(&pk(A), &pk(R)).head(), "no room");
    assert_ne!(*KeySet::<4>::anchors(&pk(A), &pk(M), &pk(R)).head(), none);
}

/// The record tool's first record for a device with a module key binds that key, as the device does.
#[test]
fn tool_record_binds_module_key() {
    let hex = include_str!("../fixtures/keyset_record_module.hex").trim();
    let tool: Vec<u8> = (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
    let mut s = module_set();
    assert_eq!(tool, add(A, 1, B, 1), "the tool and the device hash the same genesis");
    applied(&mut s, &tool);
    assert!(trusts(&s, B));
}

/// An update key verifies no module and a module key no kernel.
/// **Canary:** `keyset-canary-role-ignored`.
#[test]
fn each_role_verifies_its_own() {
    let s = module_set();
    assert!(trusts(&s, A) && !trusts(&s, M), "the set's update keys: A, never the module key");
    assert!(trusts(&s.of(Role::Module), M) && !trusts(&s.of(Role::Module), A), "the module keys: M, never A");
    assert_eq!((s.verifying(), s.verifying_of(Role::Module)), (1, 1));
    assert!(!trusts(&KeySet::<4>::anchors(&pk(A), &pk(A), &pk(R)).of(Role::Module), A), "a key of two roles is none");
    assert!(KeySet::<4>::anchors(&pk(A), &[0; KEY_LEN], &pk(R)).of(Role::Module).is_empty());
}

/// Each role has its floor: rotating one role retires none of the other.
#[test]
fn rotation_keeps_the_other_role() {
    let mut s = module_set();
    applied(&mut s, &rotate(A, 1, B, 1));
    assert!(trusts(&s, B) && !trusts(&s, A));
    assert!(trusts(&s.of(Role::Module), M), "the module key outlives the update rotation");
    assert_eq!((s.floor(), s.floor_of(Role::Module)), (1, 0));
    applied(&mut s, &module_record(2, Op::Rotate, 3, &pk(M2)));
    assert!(trusts(&s.of(Role::Module), M2) && !trusts(&s.of(Role::Module), M));
    assert!(trusts(&s, B) && !trusts(&s, M2), "the update key outlives the module rotation");
    assert_eq!((s.floor(), s.floor_of(Role::Module)), (1, 3));
    applied(&mut s, &module_record(3, Op::Raise, 4, &[]));
    assert!(s.of(Role::Module).is_empty() && trusts(&s, B));
}

/// One key's bytes serve one role, a revoke names its key's role, and the module role may be left
/// empty (it admits no module) while the update role may not.
#[test]
fn roles_do_not_share_keys() {
    let mut s = module_set();
    refused(&mut s, &module_record(1, Op::Add, 0, &pk(A)), Refusal::Duplicate);
    refused(&mut s, &revoke(A, 1, M), Refusal::Unknown);
    applied(&mut s, &module_record(1, Op::Revoke, 0, &id(M)));
    assert!(s.of(Role::Module).is_empty() && trusts(&s, A));
    refused(&mut s, &module_record(2, Op::Revoke, 0, &id(A)), Refusal::Unknown);
    let mut bad = add(A, 2, B, 1);
    bad[45] = 2;
    assert_eq!(wire_len(&bad), Err(Refusal::Format), "an unknown role");
}
