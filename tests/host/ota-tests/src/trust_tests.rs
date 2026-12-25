// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Device side of the update key set (`KEY_ROTATION`): the same tests run with
//! `key-rotation` on and off, each as that build behaves.
//! Canaries: `trust-canary-off-applies` reads rotation as built in when it is off;
//! `keyset-canary-bootmeta-floor` lets a cut chain stand when it is on.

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
    /// Last built record hash per sequence: what the next record links to.
    static BUILT: std::cell::RefCell<std::collections::HashMap<u32, [u8; 32]>> = Default::default();
    /// The module key the test's set embeds (zero: none): the genesis value binds it.
    static MODULE_ANCHOR: std::cell::Cell<[u8; KEY_LEN]> = const { std::cell::Cell::new([0; KEY_LEN]) };
}

/// Signed by the root. `_signer` is who the test means, not who signs. Links to the previous record.
pub(crate) fn record(_signer: u8, seq: u32, op: Op, epoch: u32, operand: &[u8]) -> Vec<u8> {
    record_of_role(0, seq, op, epoch, operand)
}

/// [`record`] for role byte `role`.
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
    let n = serialize_boot_meta(&BootMeta::default(), b"", &mut buf);
    assert!(!String::from_utf8_lossy(&buf[..n]).contains("min_key_epoch"), "a device that never rotated writes the same record");
    let mut m = BootMeta::default();
    m.min_key_epoch = 7;
    let n = serialize_boot_meta(&m, b"", &mut buf);
    assert_eq!(parse_boot_meta(&buf[..n]).min_key_epoch, 7);
    assert_eq!(parse_boot_meta(b"active_slot=b\n").min_key_epoch, 0);
}

/// Rotation off: the embedded key is the whole trust. **Canary:** `trust-canary-off-applies`.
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
    assert_eq!(trust::replay::<4>(&KeySet::anchor(&pk(A), &pk(R)), &[], 0, &no_r(), |_| {}).stopped, None);
    assert!(!trust::ROTATION);
}

/// Chain leads to the set; a cut chain keeps the volume floor. **Canary:** `keyset-canary-bootmeta-floor`.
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
    let add = record(A, 1, Op::Add, 0, &pk(B));
    let o = trust::apply(&mut set, &add, &no_r());
    assert_eq!(o.result, Ok(()));
    assert!(can_sign(&set, A) && can_sign(&set, B));
    let exact = CHAIN_MAX - add.len();
    assert!(trust::chain_has_room(exact, add.len()));
    assert!(!trust::chain_has_room(exact + 1, add.len()));
}

/// A manifest signed by a rotated-in key stages; a retired key does not, nor does its kernel signature.
#[test]
fn the_update_paths_follow_the_set() {
    crate::update_tests::staging_follows_the_key_set();
}

#[cfg(feature = "key-rotation")]
mod chain {
    use super::*;
    use crate::trust::{floors_to_hold, persist_plan, replay_mirrors, RecoveryRule};
    use azos_crypto::sig::RsigKind;

    fn mirrors(files: [&[u8]; 2], floor: u32, seq: u32) -> crate::trust::Mirrors<4> {
        replay_mirrors::<4>(&KeySet::anchor(&pk(A), &pk(R)), files, floor, seq, &no_r(), |_| {})
    }

    fn rsig_by(who: u8) -> Vec<u8> {
        let image = b"rec";
        crate::stream_tests::sidecar(&sk(who), RsigKind::Kernel, 1, image, image.len())
    }

    /// Written whole to the mirror that is not kept: any power-cut prefix still boots a verifying key.
    /// BOOTMETA's floor already retired genesis. **Canary:** `trust-canary-truncating-persist`
    /// rewrites the kept mirror in place; a cut at byte 0 leaves nothing.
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

    /// A foreign record appended to the file is not applied: replay stops at the last link.
    /// **Canary:** `keyset-canary-prev-ignored`.
    #[test]
    fn a_record_from_another_chain_in_the_file_is_not_applied() {
        use azos_crypto::keyset::Refusal;
        let first = record(A, 1, Op::Add, 0, &pk(B));
        let own_second = record(A, 2, Op::Add, 0, &pk(0x43));
        // Other chain's next record: root-signed, next sequence, links elsewhere.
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

    /// A partial tail is dropped, not built on. **Canary:** `trust-canary-tail-append`.
    #[test]
    fn a_partial_tail_is_not_built_on() {
        let old = record(A, 1, Op::Add, 0, &pk(B));
        let mut torn = old.clone();
        torn.extend_from_slice(&[7u8; 40]);
        let m = mirrors([&torn, &[]], 0, 0);
        assert_eq!(m.good_len, old.len());
        assert_eq!(m.replay.set.seq(), 1);
    }

    /// A mirror that cannot be read hides records unless the floors vouch for the other.
    /// **Canary:** `trust-canary-unreadable-absent`.
    #[test]
    fn unreadable_mirror_is_not_absent() {
        use crate::trust::unproven;
        let old = record(A, 1, Op::Add, 0, &pk(B));
        let mut torn = old.clone();
        torn.extend_from_slice(&[7u8; 40]);
        let (none, whole, short) = (mirrors([&[], &[]], 0, 0), mirrors([&old, &[]], 0, 1), mirrors([&torn, &[]], 0, 1));
        assert!(unproven(&none, true, true), "nothing says there was no record");
        assert!(!unproven(&none, false, true), "a device without records");
        assert!(!unproven(&whole, true, true), "the other mirror reaches the floor");
        assert!(unproven(&whole, true, false), "with the floors lost too, nothing vouches for it");
        assert!(!unproven(&whole, false, false) && !unproven(&none, false, false));
        assert!(unproven(&short, false, false), "a chain that stops early beside lost floors");
        assert!(!unproven(&short, false, true), "a torn tail the floors know nothing of");
    }

    /// A volume with a chain of one record and the second about to be applied, the floors not raised yet.
    fn one_applied() -> ([Vec<u8>; 2], Vec<u8>, Vec<u8>) {
        let old = record(A, 1, Op::Rotate, 1, &pk(B));
        let new = record(A, 2, Op::Add, 1, &pk(0x43));
        let whole = [&old[..], &new[..]].concat();
        ([old.clone(), old], new, whole)
    }

    /// A volume: `store(write, bytes)` is what the n-th mirror write leaves, and whether it said it worked; `append` is how
    /// many bytes of a record written in place land.
    struct Volume<'a, S> {
        files: &'a mut [Vec<u8>; 2],
        store: S,
        writes: usize,
        append: usize,
    }

    impl<S: Fn(usize, &[u8]) -> (Vec<u8>, bool)> trust::MirrorFiles for Volume<'_, S> {
        fn write(&mut self, i: usize, bytes: &[u8]) -> bool {
            let (left, ok) = (self.store)(self.writes, bytes);
            self.writes += 1;
            self.files[i] = left;
            ok
        }
        fn append(&mut self, i: usize, at: usize, rec: &[u8]) -> bool {
            let n = rec.len().min(self.append);
            let file = &mut self.files[i];
            file.resize(file.len().max(at + n), 0);
            file[at..at + n].copy_from_slice(&rec[..n]);
            n == rec.len()
        }
        fn read(&mut self, i: usize, out: &mut [u8]) -> Option<usize> {
            let file = &self.files[i];
            out[..file.len()].copy_from_slice(file);
            Some(file.len())
        }
    }

    /// `rec`, a record that adds trust, applied to `files`.
    fn persist(files: &mut [Vec<u8>; 2], rec: &[u8], store: impl Fn(usize, &[u8]) -> (Vec<u8>, bool)) -> Result<bool, azos_crypto::keyset::Refusal> {
        persist_op(files, rec, Op::Add, store, usize::MAX)
    }

    fn persist_op(
        files: &mut [Vec<u8>; 2], rec: &[u8], op: Op, store: impl Fn(usize, &[u8]) -> (Vec<u8>, bool), append: usize,
    ) -> Result<bool, azos_crypto::keyset::Refusal> {
        let m = mirrors([&files[0], &files[1]], 0, 1);
        let mut chain = Box::new([[0u8; trust::CHAIN_MAX]; 2]);
        for (buf, file) in chain.iter_mut().zip(files.iter()) {
            buf[..file.len()].copy_from_slice(file);
        }
        trust::persist_mirrors(&mut chain, &m, rec, op as u8, &mut Volume { files, store, writes: 0, append })
    }

    fn unwritable(_: usize, _: &[u8]) -> (Vec<u8>, bool) {
        (Vec::new(), false)
    }

    /// One mirror cannot be written: a revocation is appended to the healthy one, and a cut at any byte of it leaves the
    /// chain it had or the one it gets. **Canary:** `trust-canary-lone-mirror-refuses`.
    #[test]
    fn revocation_lands_on_healthy_mirror() {
        let add = record(A, 1, Op::Add, 0, &pk(B));
        let revoke = record(A, 2, Op::Revoke, 0, &key_id(1, &pk(B)));
        for healthy in [0, 1] {
            for landed in 0..=revoke.len() {
                let mut files = [Vec::new(), Vec::new()];
                files[healthy] = add.clone();
                let done = persist_op(&mut files, &revoke, Op::Revoke, unwritable, landed);
                let whole = landed == revoke.len();
                assert_eq!(done, if whole { Ok(false) } else { Err(azos_crypto::keyset::Refusal::Storage) }, "{landed} bytes");
                let m = mirrors([&files[0], &files[1]], 0, 1);
                assert!(!m.cut, "{landed} bytes");
                assert_eq!((m.replay.set.seq(), can_sign(&m.replay.set, B)), if whole { (2, false) } else { (1, true) });
            }
            let mut files = [Vec::new(), Vec::new()];
            files[healthy] = [&add[..], &[7; 300]].concat();
            assert_eq!(persist_op(&mut files, &revoke, Op::Revoke, unwritable, usize::MAX), Ok(false));
            assert_eq!(mirrors([&files[0], &files[1]], 0, 2).replay.set.seq(), 2, "over a partial tail");
        }
    }

    /// A record that adds trust can wait for a volume that takes both mirrors. **Canary:** `trust-canary-lone-mirror-adds`.
    #[test]
    fn added_trust_needs_both_mirrors() {
        for op in [Op::Add, Op::Rotate] {
            let (files, new, _) = one_applied();
            let mut left = files.clone();
            assert_eq!(persist_op(&mut left, &new, op, unwritable, usize::MAX), Err(azos_crypto::keyset::Refusal::Storage));
            assert_eq!(left[0], files[0], "the healthy mirror was not touched");
        }
        assert!(trust::takes_trust_away(Op::Raise as u8) && trust::takes_trust_away(Op::Revoke as u8));
        assert!(![0, Op::Add as u8, Op::Rotate as u8, 9].into_iter().any(trust::takes_trust_away));
    }

    #[test]
    fn one_mirror_is_recorded() {
        use crate::trust::{Judged, ONE_MIRROR, RECOVERY_UNCHECKED};
        use azos_crypto::keyset::Outcome;
        let revoked = Judged::plain(Outcome { op: 3, seq: 2, key8: 0, floor: 0, result: Ok(()) });
        assert_eq!(revoked.numbers()[0], 3);
        assert_eq!(Judged { one_mirror: true, ..revoked }.numbers()[0], 3 | ONE_MIRROR);
        assert_eq!(Judged { one_mirror: true, recovery_unchecked: true, ..revoked }.numbers()[0], 3 | ONE_MIRROR | RECOVERY_UNCHECKED);
    }

    /// Once a record is applied, either mirror may be damaged, deleted or unreadable: the other reaches the floors.
    /// **Canary:** `trust-canary-one-mirror`.
    #[test]
    fn either_mirror_lost_keeps_chain() {
        use crate::trust::{in_force_after_load, unproven, InForce};
        for kept in [0, 1] {
            let (mut files, new, whole) = one_applied();
            files[1 - kept].clear();
            assert_eq!(persist(&mut files, &new, |_, b| (b.to_vec(), true)), Ok(true));
            assert_eq!(files, [whole.clone(), whole.clone()]);
            for lost in [0, 1] {
                let mut torn = whole.clone();
                torn[20] ^= 1;
                for damage in [torn, whole[..whole.len() - 1].to_vec(), Vec::new()] {
                    let unreadable = damage.is_empty();
                    let mut left = [&files[0][..], &files[1][..]];
                    left[lost] = &damage;
                    let m = mirrors(left, 1, 2);
                    assert!(!m.cut && !unproven(&m, unreadable, true), "mirror {lost} lost");
                    let InForce::Set(set) = in_force_after_load(&m, true) else { panic!("an enforced build keeps its keys") };
                    assert!(can_sign(&set, B) && can_sign(&set, 0x43));
                }
            }
        }
    }

    /// Power fails between the two mirrors, or at any byte of the second: the record stands, and the boot gives the
    /// second mirror the same chain. **Canary:** `trust-canary-mirror-left-behind`.
    #[test]
    fn cut_between_mirrors_is_levelled() {
        use crate::trust::mirror_behind;
        let (_, new, whole) = one_applied();
        // Before the second write, then after each byte of it.
        for cut in core::iter::once(None).chain((0..=whole.len()).map(Some)) {
            let (mut files, ..) = one_applied();
            let before = files.clone();
            let done = persist(&mut files, &new, |n, b| match (n, cut) {
                (0, _) => (b.to_vec(), true),
                (_, Some(k)) => (b[..k].to_vec(), false),
                (_, None) => (before[0].clone(), false),
            });
            assert_eq!(done, Ok(false), "the first mirror holds the record");
            let m = mirrors([&files[0], &files[1]], 1, 1);
            assert!(!m.cut);
            assert_eq!(m.replay.set.seq(), 2, "cut at {cut:?}");
            let behind = mirror_behind(&m, [&files[0], &files[1]], false, true);
            assert_eq!(behind.is_some(), cut != Some(whole.len()), "cut at {cut:?}");
            if let Some(i) = behind {
                files[i] = files[m.source][..m.good_len].to_vec();
            }
            assert_eq!(files, [whole.clone(), whole.clone()], "cut at {cut:?}");
        }
    }

    /// A first mirror that says it was written and does not read back leaves the kept one alone.
    /// **Canary:** `trust-canary-mirror-unread`.
    #[test]
    fn bad_first_mirror_spares_kept() {
        let stores: [fn(&[u8]) -> Vec<u8>; 3] = [|b| b[..b.len() - 1].to_vec(), |b| b.iter().map(|x| x ^ 1).collect(), |_| Vec::new()];
        for bad in stores {
            let (mut files, new, _) = one_applied();
            let before = files.clone();
            assert_eq!(persist(&mut files, &new, |_, b| (bad(b), true)), Err(azos_crypto::keyset::Refusal::Storage));
            assert_eq!(files.iter().filter(|f| **f == before[0]).count(), 1, "the kept mirror was not touched");
            assert!(can_sign(&mirrors([&files[0], &files[1]], 1, 1).replay.set, B));
        }
    }

    /// No mirror is written again from a chain that may not be the longest one.
    #[test]
    fn doubtful_chain_levels_nothing() {
        use crate::trust::mirror_behind;
        let ([old, _], _, whole) = one_applied();
        let ask = |files: [&[u8]; 2], seq, unreadable, floors_known| mirror_behind(&mirrors(files, 1, seq), files, unreadable, floors_known);
        assert_eq!(ask([&old, &[]], 1, false, true), Some(1));
        assert_eq!(ask([&old, &[]], 1, true, true), None, "the other one could not be read");
        assert_eq!(ask([&old, &[]], 1, false, false), None, "no floor says the chain is whole");
        assert_eq!(ask([&old, &[]], 2, false, true), None, "the chain is cut");
        assert_eq!(ask([&[], &[]], 0, false, true), None, "a device without records");
        let mut tail = old.clone();
        tail.extend_from_slice(&[7; 40]);
        assert_eq!(ask([&old, &tail], 1, false, true), None, "it holds all of this one and a record this build may not know");
        assert_eq!(ask([&tail, &[]], 1, false, true), None, "the kept one stops early");
        assert_eq!(ask([&whole, &whole], 2, false, true), None, "level");
    }

    /// Shorter than BOOTMETA remembers means cut: that set takes no record. **Canary:** `trust-canary-cut-chain`.
    #[test]
    fn a_chain_shorter_than_the_volume_remembers_is_cut() {
        let add = record(A, 1, Op::Add, 0, &pk(B));
        let mut full = add.clone();
        full.extend_from_slice(&record(A, 2, Op::Revoke, 0, &key_id(1, &pk(B))));
        assert!(!mirrors([&full, &[]], 0, 2).cut, "whole");
        assert!(mirrors([&add, &[]], 0, 2).cut, "the revoke was cut away");
        assert!(!mirrors([&add, &full], 0, 2).cut, "the other mirror is whole");
    }

    /// Enforced and cut: no key, or the short chain would trust the revoked one. Unenforced keeps the set.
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

    /// BOOTMETA zeros do not lower hardware floors: the cut record is noticed, the retired key stays retired.
    /// **Mutants:** `ota-keyfloor-held-*`.
    #[test]
    fn rolled_back_key_floor_refused() {
        use crate::trust::replay_held;
        use azos_crypto::keyset::Role;
        let anchor = KeySet::anchor(&pk(A), &pk(R));
        let rotate = record(A, 1, Op::Rotate, 1, &pk(B));
        let (m, _, proven) = replay_held::<4>(&anchor, [&[], &[]], [0; 3], [1, 2, 1], &[], false, |_| {});
        assert!(m.cut, "the volume lost the record the hardware counted");
        assert!(!can_sign(&m.replay.set, A), "the key the hardware's epoch retired stays retired");
        assert_eq!((m.replay.set.floor_of(Role::Module), proven), (2, [1, 2, 0]));
        let (m, _, proven) = replay_held::<4>(&anchor, [&rotate, &[]], [0; 3], [1, 2, 1], &[], false, |_| {});
        assert!(!m.cut && can_sign(&m.replay.set, B));
        assert_eq!(proven, [1, 2, 1]);
    }

    /// A floor only BOOTMETA claims is not raised into hardware, so a volume cannot ratchet it.
    /// A record's own raise is what is proven. **Mutants:** `ota-keyfloor-proven-*`.
    #[test]
    fn only_chain_proves_key_floors() {
        use crate::trust::{proven_after, replay_held};
        let anchor = KeySet::anchor(&pk(A), &pk(R));
        let rotate = record(A, 1, Op::Rotate, 1, &pk(B));
        let (m, _, proven) = replay_held::<4>(&anchor, [&rotate, &[]], [5, 3, 1], [0; 3], &[], false, |_| {});
        assert_eq!((m.replay.set.floor(), proven), (5, [1, 0, 1]));
        let (m, rule, proven) = replay_held::<4>(&anchor, [&rotate, &[]], [0; 3], [0; 3], &[], false, |_| {});
        let mut set = m.replay.set;
        assert_eq!(trust::apply(&mut set, &record(A, 2, Op::Rotate, 2, &pk(0x45)), &rule).result, Ok(()));
        assert_eq!(proven_after(proven, &m.replay.set, &set), [2, 0, 2]);
    }

    /// The boot's replay asks BOOTMETA to hold what the chain reaches. **Canary:** `trust-canary-load-floors`.
    #[test]
    fn the_floors_a_chain_reaches_are_held() {
        let m = mirrors([&record(A, 1, Op::Rotate, 1, &pk(B)), &[]], 0, 0);
        assert_eq!(floors_to_hold(&m.replay.set), (1, 1));
    }

    /// A retiring record admitted with secure boot off and no recovery signature sets `RECOVERY_UNCHECKED`
    /// at replay and at the console. An ADD does not. **Canary:** `trust-canary-unchecked-unrecorded`.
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
        // Console path: the same record applied to the set it follows.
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

    /// After a busy boot nothing verifies and a record is `Busy`, not `Storage` (empty vs mirrors disagree).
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

    /// A module-key rotation retires no update key, so recovery allows it; the module set is the new key alone.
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

    /// Boot judges a copied chain like the console: stop at a rotation that retires the recovery signer.
    /// **Canary:** `trust-canary-replay-skips-recovery`.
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

    /// Already-remembered rotation is not judged again. **Canary:** `trust-canary-recovery-rejudged`.
    /// A damaged or replaced recovery signature cannot drop the device below that floor.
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

    /// Missing, unreadable, or untrusted recovery signature names no key to keep. A record that retires
    /// nothing passes; one that retires any is refused when enforced, and passes (said) when not.
    /// **Canary:** `trust-canary-recovery-unknown`.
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
