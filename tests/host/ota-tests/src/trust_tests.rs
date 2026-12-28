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

/// A build that retires no key while recovery does not start, and asks it at each boot again.
fn asking(enforced: bool) -> trust::RetireRules {
    trust::RetireRules { enforced, needs_recovery: true, each_boot: true }
}

/// The rules every level starts with.
fn default_rules(enforced: bool) -> trust::RetireRules {
    trust::RetireRules { enforced, needs_recovery: false, each_boot: false }
}

/// No recovery signature on the volume, secure boot not enforced: the rule has nothing to keep.
pub(crate) fn no_r() -> trust::RecoveryRule<'static> {
    rule_of(&[], 0, false)
}

/// The recovery image every signature of these tests is over.
const RECOVERY_IMAGE: &[u8] = b"rec";

fn hashed_recovery() -> Option<(azos_crypto::sha256::Digest, u32)> {
    Some((azos_crypto::sha256::sha256(RECOVERY_IMAGE), RECOVERY_IMAGE.len() as u32))
}

fn recovery(sig: &[u8]) -> trust::RecoveryFiles<'_> {
    trust::RecoveryFiles { sig, image: &hashed_recovery }
}

fn rule_of(sig: &[u8], admitted_seq: u32, enforced: bool) -> trust::RecoveryRule<'_> {
    trust::RecoveryRule::new(recovery(sig), admitted_seq, asking(enforced))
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
    use crate::trust::{floors_to_hold, persist_plan, replay_mirrors};
    use azos_crypto::sig::RsigKind;

    fn mirrors(files: [&[u8]; 2], floor: u32, seq: u32) -> crate::trust::Mirrors<4> {
        replay_mirrors::<4>(&KeySet::anchor(&pk(A), &pk(R)), files, floor, seq, &no_r(), |_| {})
    }

    fn rsig_by(who: u8) -> Vec<u8> {
        crate::stream_tests::sidecar(&sk(who), RsigKind::Recovery, 1, RECOVERY_IMAGE, RECOVERY_IMAGE.len())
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
        persist_told(files, rec, op, store, append, || true)
    }

    fn persist_told(
        files: &mut [Vec<u8>; 2], rec: &[u8], op: Op, store: impl Fn(usize, &[u8]) -> (Vec<u8>, bool), append: usize, tell: impl FnOnce() -> bool,
    ) -> Result<bool, azos_crypto::keyset::Refusal> {
        let m = mirrors([&files[0], &files[1]], 0, 1);
        let mut chain = Box::new([[0u8; trust::CHAIN_MAX]; 2]);
        for (buf, file) in chain.iter_mut().zip(files.iter()) {
            buf[..file.len()].copy_from_slice(file);
        }
        trust::persist_told(&mut chain, &m, rec, op as u8, &mut Volume { files, store, writes: 0, append }, tell)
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

    /// **The intent comes before the first write. Without it no trust is added, and a key is still taken away.**
    ///
    /// Mutants `key-change-untold-adds`, `key-change-untold-keeps-key`, `key-change-told-late`.
    #[test]
    fn untold_record_adds_no_trust() {
        let told = core::cell::Cell::new(false);
        let whole = |_: usize, b: &[u8]| {
            assert!(told.get(), "a mirror was written before the intent");
            (b.to_vec(), true)
        };
        let add = record(A, 1, Op::Add, 0, &pk(B));
        for (op, rec) in [
            (Op::Add, record(A, 2, Op::Add, 0, &pk(0x43))),
            (Op::Rotate, record(A, 2, Op::Rotate, 1, &pk(0x43))),
            (Op::Revoke, record(A, 2, Op::Revoke, 0, &key_id(1, &pk(B)))),
        ] {
            for kept in [true, false] {
                let mut files = [add.clone(), add.clone()];
                told.set(false);
                let done = persist_told(&mut files, &rec, op, whole, usize::MAX, || { told.set(true); kept });
                let goes_on = kept || matches!(op, Op::Revoke);
                assert_eq!(done, if goes_on { Ok(true) } else { Err(azos_crypto::keyset::Refusal::Storage) }, "op {}, kept {kept}", op as u8);
                assert_eq!(files[0] != add || files[1] != add, goes_on, "op {}, kept {kept}", op as u8);
            }
        }
    }

    /// **A boot says rightly whether a record cut at any byte of either mirror was applied, and says nothing of a chain that was
    /// not read whole or that went on.**
    ///
    /// Mutants `key-change-any-record`, `key-change-later-record`.
    #[test]
    fn cut_record_is_told_right() {
        use crate::trust::{in_force_after_load, is_last_record, record_id, InForce};
        let (_, new, whole) = one_applied();
        let id = record_id(&azos_crypto::sha256::sha256(&new));
        for cut in 0..2 * whole.len() {
            let (mut files, ..) = one_applied();
            let _ = persist(&mut files, &new, |n, b| match (n, cut.checked_sub(whole.len())) {
                (0, None) => (b[..cut].to_vec(), false),
                (0, Some(_)) => (b.to_vec(), true),
                (_, second) => (b[..second.unwrap()].to_vec(), false),
            });
            let held = in_force_after_load(&mirrors([&files[0], &files[1]], 1, 1), true);
            assert_eq!(is_last_record(&held, 2, id), Some(cut >= whole.len()), "cut at {cut}");
        }
        let held = in_force_after_load(&mirrors([&whole, &whole], 1, 1), true);
        assert_eq!(is_last_record(&held, 2, id ^ 1), Some(false), "another record");
        assert_eq!(is_last_record(&held, 1, id), None, "the chain went on");
        assert_eq!(is_last_record(&InForce::<4>::Cut, 2, id), None);
    }

    /// **Each record past the number the machine knew is told once, with its own hash, and nothing of a tail that is not whole. A
    /// disk that says it knew them all does not silence the TPM.**
    ///
    /// Mutants `key-chain-new-untold`, `key-chain-new-all-told`, `key-chain-new-disk-believed`, `key-chain-new-first-boot`.
    #[test]
    fn new_chain_records_are_told() {
        use crate::trust::{last_known, record_id, tell_new};
        let (old, new, whole) = one_applied();
        let id = |rec: &[u8]| record_id(&azos_crypto::sha256::sha256(rec));
        let both = [(Op::Rotate as u8, 1, id(&old[0])), (Op::Add as u8, 2, id(&new))];
        let cut = [&whole[..], &new[..40]].concat();
        for files in [[&whole[..], &old[1][..]], [&old[0][..], &whole[..]], [&cut[..], &old[1][..]]] {
            let m = mirrors(files, 0, 0);
            for known in 0..=3 {
                let mut told = vec![];
                tell_new(&m, files, known, &mut |op, seq, id| told.push((op, seq, id)));
                assert_eq!(told, both[(known as usize).min(2)..], "known {known}");
            }
        }
        for (stored, held, new_volume, known) in [
            (Some(1), 0, false, Some(1)),
            (Some(9), 1, false, Some(1)),
            (Some(0), 0, false, Some(0)),
            (Some(0), 0, true, None),
            (Some(0), 1, true, Some(1)),
            (None, 0, false, None),
            (None, 2, false, Some(2)),
        ] {
            assert_eq!(last_known(stored, held, new_volume), known, "{stored:?} {held} {new_volume}");
        }
    }

    /// The boot reads what is open before the recorder opens its file and tells it once the accounts are read; the console tells
    /// a record before and after.
    #[test]
    fn key_changes_are_wired() {
        let after = |src: &str, steps: &[&str]| {
            let mut from = 0;
            for step in steps {
                from += src[from..].find(step).unwrap_or_else(|| panic!("no {step} there")) + step.len();
            }
        };
        after(include_str!("../../../../kernel/src/boot/board.rs"), &["replay_boot(&mut files)", "if replay.may_hold_key_change {", "logger_seed_key_changes(open)", "logger::logger_init()"]);
        after(include_str!("../../../../kernel/src/boot/keys.rs"), &["== KeyAct::SshKeySet && !azos_syscall::first_user::has_ssh_key()", "logs nobody in any more", "super::accounts::settle();", "tell_cut_changes();"]);
        after(include_str!("../../../../kernel/src/boot/accounts.rs"), &["first_user::install_ssh_change(tell_ssh_change)", "first_user::install_ssh("]);
        after(include_str!("../../../../crates/core/ota/src/keyset_dev.rs"), &["trust::last_known(", "trust::tell_new(", "ota_raise_key_floors(", "key_floor::commit_keys("]);
        after(include_str!("../../../../kernel/src/boot/ota.rs"), &["KeyWhy::FoundNew", "&mut tell_new_record)"]);
        after(include_str!("../../../../crates/core/recovery/src/keys.rs"), &["key_change_begin(&change)", "azos_ota::key_set_apply(rec, &mut tell", "key_change_end(&change, true)"]);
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
        let (m, _, proven) = replay_held::<4>(&anchor, [&[], &[]], Some([0; 3]), [1, 2, 1], recovery(&[]), asking(false), |_| {});
        assert!(m.cut, "the volume lost the record the hardware counted");
        assert!(!can_sign(&m.replay.set, A), "the key the hardware's epoch retired stays retired");
        assert_eq!((m.replay.set.floor_of(Role::Module), proven), (2, [1, 2, 0]));
        let (m, _, proven) = replay_held::<4>(&anchor, [&rotate, &[]], Some([0; 3]), [1, 2, 1], recovery(&[]), asking(false), |_| {});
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
        let (m, _, proven) = replay_held::<4>(&anchor, [&rotate, &[]], Some([5, 3, 1]), [0; 3], recovery(&[]), asking(false), |_| {});
        assert_eq!((m.replay.set.floor(), proven), (5, [1, 0, 1]));
        let (m, rule, proven) = replay_held::<4>(&anchor, [&rotate, &[]], Some([0; 3]), [0; 3], recovery(&[]), asking(false), |_| {});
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
        let dev = rule_of(&[], 0, false);
        let mut seen: Vec<Judged> = Vec::new();
        let m = replay_mirrors::<4>(&KeySet::anchor(&pk(A), &pk(R)), [&file, &[]], 0, 0, &dev, |j| seen.push(*j));
        assert_eq!((m.replay.set.seq(), seen.len()), (2, 2));
        assert!(!seen[0].recovery_unchecked && seen[0].numbers()[0] == 1, "an ADD retires nothing");
        assert!(seen[1].recovery_unchecked, "the rotation was admitted unchecked");
        assert_eq!(seen[1].numbers()[0], 2 | RECOVERY_UNCHECKED);
        assert_eq!(seen[1].outcome.result, Ok(()));
        // Console path: the same record applied to the set it follows.
        let dev = rule_of(&[], 0, false);
        let mut set = mirrors([&add, &[]], 0, 0).replay.set;
        let o = trust::apply(&mut set, &rotate, &dev);
        assert!(dev.judged(o).recovery_unchecked);
        // Enforced, the same record is refused, and a refusal carries no mark.
        let enforced = rule_of(&[], 0, true);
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

    /// A record that would leave the recovery slot's key retired is refused while nobody agreed to it, whatever the build does about a
    /// damaged one.
    /// **Canary:** `trust-canary-recovery-key`. **Mutant** `key-retire-takes-recovery`: red.
    #[test]
    fn a_record_cannot_retire_the_key_the_recovery_slot_is_signed_with() {
        use azos_crypto::keyset::Refusal;
        let rotate = record(A, 1, Op::Rotate, 1, &pk(B));
        let (by_a, by_b) = (rsig_by(A), rsig_by(B));
        for rules in [asking(true), default_rules(true), default_rules(false)] {
            let rule = |r_sig| trust::RecoveryRule::new(recovery(r_sig), 0, rules);
            let apply = |r_sig| trust::apply(&mut KeySet::<4>::anchor(&pk(A), &pk(R)), &rotate, &rule(r_sig)).result;
            assert_eq!(apply(&by_a), Err(Refusal::RecoverySlot), "signed by the key it retires");
            assert_eq!(apply(&by_b), Ok(()), "re-signed by the new key");
            assert_eq!(trust::apply(&mut KeySet::<4>::anchor(&pk(A), &pk(R)), &record(A, 1, Op::Add, 0, &pk(B)), &rule(&by_a)).result, Ok(()));
        }
    }

    /// Recovery signed only by the key that a record retires keeps the key for nobody: once a person agreed, the key is retired, the
    /// record says that no recovery system starts, and its signature on that image, or on a new one, is worth nothing at any later
    /// boot. Recovery signed again first needs no word. A build with `KEY_RETIRE_NEEDS_RECOVERY` refuses it whoever agrees.
    /// **Mutants** `key-retire-agreed-ignored`, `key-retire-agreed-over-choice`: red.
    // covers: CONFIG_KEY_RETIRE_NEEDS_RECOVERY test
    #[test]
    fn agreed_loss_retires_signer() {
        use crate::trust::{replay_held, without_recovery, RecoveryRule, RECOVERY_UNCHECKED};
        use azos_crypto::keyset::Refusal;
        let anchor = KeySet::<4>::anchor(&pk(A), &pk(R));
        let add = record(A, 1, Op::Add, 0, &pk(B));
        let revoke = record(A, 2, Op::Revoke, 0, &key_id(1, &pk(A)));
        let rotate = record(A, 1, Op::Rotate, 1, &pk(B));
        let (by_a, by_b) = (rsig_by(A), rsig_by(B));
        let mut added = anchor;
        assert_eq!(added.apply(&add).result, Ok(()));
        for (start, rec, chain) in [(anchor, &rotate, rotate.clone()), (added, &revoke, [&add[..], &revoke].concat())] {
            let apply = |sig: &[u8], rules, agreed| {
                let rule = RecoveryRule::new(recovery(sig), 0, rules);
                if agreed {
                    rule.agree();
                }
                let mut set = start;
                let j = rule.judged(trust::apply(&mut set, rec, &rule));
                (j.outcome.result, set, j.numbers()[0] & RECOVERY_UNCHECKED != 0)
            };
            for enforced in [true, false] {
                let rules = default_rules(enforced);
                let (first, set, _) = apply(&by_a, rules, false);
                assert_eq!((first, can_sign(&set, A)), (Err(Refusal::RecoverySlot), true), "told before anything changes");
                assert!(rules.may_agree(first));
                let (result, set, told) = apply(&by_a, rules, true);
                assert_eq!((result, can_sign(&set, A), can_sign(&set, B), told), (Ok(()), false, true, true), "enforced {enforced}");
                assert!(without_recovery(&set, &recovery(&by_a)).is_some());
                let (m, _, _) = replay_held::<4>(&anchor, [&chain, &chain], Some([0; 3]), [0; 3], recovery(&by_a), rules, |_| {});
                assert_eq!((m.replay.stopped, can_sign(&m.replay.set, A)), (None, false), "a later boot keeps it retired");
                for agreed in [false, true] {
                    let (result, set, told) = apply(&by_b, rules, agreed);
                    assert_eq!((result, can_sign(&set, A), told), (Ok(()), false, false), "recovery signed again first");
                }
                let (kept, set, _) = apply(&by_a, asking(enforced), true);
                assert_eq!((kept, can_sign(&set, A)), (Err(Refusal::RecoverySlot), true), "the older choice asks nobody");
                assert!(!asking(enforced).may_agree(kept));
            }
        }
        assert!(!default_rules(true).may_agree(Err(Refusal::LastKey)) && !default_rules(true).may_agree(Ok(())));
    }

    /// The last key that verifies is never retired: not by a revocation, not by a floor above it, not with a person's word, and not
    /// by a chain on the volume.
    /// **Mutant** `key-retire-last-by-word`: red.
    #[test]
    fn last_key_is_never_retired() {
        use azos_crypto::keyset::Refusal;
        let anchor = KeySet::<4>::anchor(&pk(A), &pk(R));
        let first = [record(A, 1, Op::Add, 0, &pk(B)), record(A, 2, Op::Revoke, 0, &key_id(1, &pk(A)))];
        let mut one = anchor;
        for rec in &first {
            assert_eq!(one.apply(rec).result, Ok(()));
        }
        let cases = [
            (anchor, A, record(A, 1, Op::Revoke, 0, &key_id(1, &pk(A))), Vec::new()),
            (anchor, A, record(A, 1, Op::Raise, 1, &[]), Vec::new()),
            (one, B, record(A, 3, Op::Revoke, 0, &key_id(1, &pk(B))), first.concat()),
            (one, B, record(A, 3, Op::Raise, 1, &[]), first.concat()),
        ];
        for (start, last, rec, before) in cases {
            for sig in [rsig_by(last), rsig_by(0x77), Vec::new()] {
                let rule = trust::RecoveryRule::new(recovery(&sig), 0, default_rules(true));
                rule.agree();
                let mut set = start;
                assert_eq!(trust::apply(&mut set, &rec, &rule).result, Err(Refusal::LastKey));
                assert!(can_sign(&set, last) && !rule.passed_unprotected());
                let chain = [&before[..], &rec].concat();
                let m = replay_mirrors::<4>(&anchor, [&chain, &chain], 0, 0, &rule, |_| {});
                assert_eq!((m.replay.stopped, can_sign(&m.replay.set, last)), (Some((before.len(), Refusal::LastKey)), true));
            }
        }
    }

    /// The console says that recovery would be lost, and how to sign it again, before a second command with its own word retires the
    /// key; and it says when the system that runs would not start again either.
    /// **Mutants** `key-retire-agreed-unasked`, `key-retire-word-unneeded`, `key-retire-loss-untold`, `key-retire-running-untold`,
    /// `key-retire-running-missed`: red.
    #[test]
    fn console_tells_before_recovery_lost() {
        let set = KeySet::<4>::anchor(&pk(A), &pk(R));
        let (add, revoke) = (record(A, 1, Op::Add, 0, &pk(B)), record(A, 2, Op::Revoke, 0, &key_id(1, &pk(A))));
        let mut both = set;
        assert_eq!(both.apply(&add).result, Ok(()));
        let kernel = |who| crate::stream_tests::sidecar(&sk(who), RsigKind::Kernel, 1, b"run", 3);
        assert!(!trust::signer_stays(&both, &revoke, &kernel(A)) && trust::signer_stays(&both, &revoke, &kernel(B)));
        assert!(trust::signer_stays(&set, &revoke, &kernel(A)), "a record that does not apply retires nothing");
        assert!(!trust::signer_stays(&both, &revoke, &[]));
        let dev = include_str!("../../../../crates/core/ota/src/keyset_dev.rs");
        assert!(dev.contains("        if without_recovery {\n            rule.agree();\n        }\n") && dev.matches(".agree()").count() == 1);
        assert!(dev.contains("RETIRE_RULES.may_agree(o.result)"));
        let console = include_str!("../../../../crates/core/recovery/src/keys.rs");
        assert!(console.contains("let without_recovery = argc == 5 && args[4] == WITHOUT_RECOVERY;\n    if (argc == 4 || without_recovery) && args[2]"));
        assert!(console.contains("    }, without_recovery);\n") && console.contains("apply(&rec[..n], without_recovery);"));
        let asks = &console[console.find("    if asks {\n").expect("told")..];
        for said in ["Nothing changed.", "signed as recovery by a key that stays, and repeat the command", "ota keys apply <path> without-recovery"] {
            assert!(asks.contains(said), "{said}");
        }
        assert!(asks.contains("if (asks || unprotected) && azos_ota::key_set_retires_running(rec) {"));
    }

    /// Recovery that did not start before the record stops no retirement, and the record says that there is none: no signature,
    /// one of a stranger, one for an ordinary kernel, one by the key it retires over a damaged image or one nobody can read.
    /// A build with `KEY_RETIRE_NEEDS_RECOVERY` refuses each.
    /// **Mutants** `key-retire-waits-for-repair`, `key-retire-choice-ignored`, `key-retire-choice-unwired`: red.
    #[test]
    fn damage_before_lets_key_retire() {
        use crate::trust::{RecoveryFiles, RecoveryRule, RECOVERY_UNCHECKED};
        type Image = Option<(azos_crypto::sha256::Digest, u32)>;
        let rotate = record(A, 1, Op::Rotate, 1, &pk(B));
        let kernel_by_a = crate::stream_tests::sidecar(&sk(A), RsigKind::Kernel, 1, RECOVERY_IMAGE, RECOVERY_IMAGE.len());
        let damaged = || -> Image { Some((azos_crypto::sha256::sha256(b"rex"), RECOVERY_IMAGE.len() as u32)) };
        let unread = || -> Image { None };
        let (by_a, stranger) = (rsig_by(A), rsig_by(0x77));
        let whole: &dyn Fn() -> Image = &hashed_recovery;
        let cases: [(&[u8], &dyn Fn() -> Image); 6] =
            [(&[], whole), (&[7u8; 40], whole), (&stranger, whole), (&kernel_by_a, whole), (&by_a, &damaged), (&by_a, &unread)];
        for (sig, image) in cases {
            let apply = |rules| {
                let rule = RecoveryRule::new(RecoveryFiles { sig, image }, 0, rules);
                let mut set = KeySet::<4>::anchor(&pk(A), &pk(R));
                let j = rule.judged(trust::apply(&mut set, &rotate, &rule));
                (j.outcome.result.is_ok(), can_sign(&set, A), rule.passed_unprotected(), j.numbers()[0] & RECOVERY_UNCHECKED != 0)
            };
            for enforced in [true, false] {
                assert_eq!(apply(default_rules(enforced)), (true, false, true, true), "enforced {enforced}, {} bytes", sig.len());
            }
            assert_eq!(apply(asking(true)), (false, true, false, false), "{} bytes", sig.len());
        }
        let keys = include_str!("../../../../crates/core/ota/src/keyset_dev.rs");
        assert!(keys.contains("    enforced: crate::REQUIRE_SIG,\n    needs_recovery: azos_limits::KEY_RETIRE_NEEDS_RECOVERY,\n"));
        assert!(keys.contains("        RETIRE_RULES, each,\n"));
        assert!(keys.contains("Write KERN_R.BIN and KERN_R.SIG again from a stick, signed as recovery by a key that stays"));
    }

    /// Whoever compiles may choose the older rules below the separation postures only, and the boot then names them as weaker.
    /// **Mutants** `key-retire-choice-every-level`, `key-retire-choice-default`, `key-retire-choice-unnamed`: red.
    #[test]
    fn retire_choices_follow_level() {
        let script = r#"
import kconfiglib, os, tempfile

k = kconfiglib.Kconfig(warn=False)
k.syms["ARCH_HAS_HYP_MONITOR"].defaults = [(k.y, k.y)]
on = lambda name: k.syms[name].str_value == "y"
for arch in ("RISCV64", "AARCH64", "X86_64"):
    for level in ("GENERAL", "HARDENED", "SEPARATION_STATIC", "CONFIDENTIAL"):
        for choice in ("KEY_RETIRE_NEEDS_RECOVERY", "KEY_RETIRE_JUDGED_EACH_BOOT"):
            for asked in ("", choice):
                with tempfile.NamedTemporaryFile("w", suffix=".config", delete=False) as f:
                    f.write("".join(f"CONFIG_{a}=y\n" for a in (f"ARCH_{arch}", f"SECURITY_{level}", "OTA_SIG_MANDATORY", "KEY_ROTATION", asked) if a))
                k.load_config(f.name)
                os.unlink(f.name)
                case = (arch, level, choice, asked)
                assert on(f"SECURITY_{level}") and on("KEY_ROTATION"), case
                want = bool(asked) and level in ("GENERAL", "HARDENED")
                assert on(choice) == on("SECURITY_WEAKER_" + choice) == want, case
"#;
        let tree = concat!(env!("CARGO_MANIFEST_DIR"), "/../../..");
        let ran = std::process::Command::new("python3").current_dir(tree).args(["-c", script]).status();
        assert!(ran.expect("python3").success());
        let named = include_str!("../../../../kernel/src/boot/weaker.rs");
        for choice in ["NEEDS_RECOVERY", "JUDGED_EACH_BOOT"] {
            assert!(named.contains(&format!("(azos_limits::SECURITY_WEAKER_KEY_RETIRE_{choice}, \"KEY_RETIRE_{choice}\"),")));
        }
    }

    /// A key is retired only while `KERN_R.SIG` signs the image as recovery with a key that stays: a signature for the ordinary
    /// role is refused by its own name, and so is a retirement that is not the signer's. A record that retires nothing passes. With
    /// `KEY_RETIRE_NEEDS_RECOVERY`, as the other tests of [`rule_of`].
    /// **Mutants** `key-retire-role-unasked`, `key-retire-role-unnamed`: red.
    #[test]
    fn retiring_needs_recovery_role() {
        use azos_crypto::keyset::Refusal;
        let kernel_by_b = crate::stream_tests::sidecar(&sk(B), RsigKind::Kernel, 1, RECOVERY_IMAGE, RECOVERY_IMAGE.len());
        let add = record(A, 1, Op::Add, 0, &pk(B));
        let revoke = record(A, 2, Op::Revoke, 0, &key_id(1, &pk(A)));
        let apply = |rule: &trust::RecoveryRule<'_>| {
            let mut set = KeySet::<4>::anchor(&pk(A), &pk(R));
            assert_eq!(trust::apply(&mut set, &add, rule).result, Ok(()), "an ADD retires nothing");
            (trust::apply(&mut set, &revoke, rule).result, can_sign(&set, A))
        };
        assert_eq!(apply(&rule_of(&kernel_by_b, 0, true)), (Err(Refusal::RecoveryRole), true));
        assert_eq!(apply(&rule_of(&rsig_by(B), 0, true)), (Ok(()), false));
        let dev = rule_of(&kernel_by_b, 0, false);
        assert_eq!(apply(&dev), (Ok(()), false));
        assert!(dev.passed_unprotected(), "said where secure boot is not enforced");
    }

    /// The signature is judged over the image on the volume: another image, or one that cannot be read, proves nothing. It is
    /// hashed once for all the replays of a boot, and not at all for a chain that retires no key or was admitted before.
    /// **Mutants** `key-retire-image-unasked`, `key-retire-image-every-replay`: red.
    #[test]
    fn retiring_hashes_recovery_once() {
        use crate::trust::{replay_held, RecoveryFiles};
        use azos_crypto::keyset::Refusal;
        let sig = rsig_by(B);
        let add = record(A, 1, Op::Add, 0, &pk(B));
        let chain = [&add[..], &record(A, 2, Op::Revoke, 0, &key_id(1, &pk(A)))].concat();
        let replay = |chain: &[u8], seq: u32, found: Option<(azos_crypto::sha256::Digest, u32)>| {
            let asked = std::cell::Cell::new(0);
            let image = || {
                asked.set(asked.get() + 1);
                found
            };
            let anchor = KeySet::<4>::anchor(&pk(A), &pk(R));
            let files = RecoveryFiles { sig: &sig, image: &image };
            let (m, _, _) = replay_held::<4>(&anchor, [chain, chain], Some([0, 0, seq]), [0; 3], files, asking(true), |_| {});
            (m.replay.stopped.map(|s| s.1), asked.get())
        };
        assert_eq!(replay(&chain, 0, hashed_recovery()), (None, 1));
        let other = Some((azos_crypto::sha256::sha256(b"cer"), 3));
        assert_eq!(replay(&chain, 0, other), (Some(Refusal::RecoverySlot), 1));
        assert_eq!(replay(&chain, 0, None), (Some(Refusal::RecoverySlot), 1));
        assert_eq!(replay(&chain, 2, None), (None, 0), "admitted on an earlier boot");
        assert_eq!(replay(&add, 0, None), (None, 0), "nothing retired");
    }

    /// With no floor known (BOOTMETA lost, no TPM that holds them) the retirements of the chain stand, whatever became of the recovery
    /// slot since: signed by a later key, by a retired one, or not at all. A record added then is judged.
    /// **Mutants** `key-retire-lost-record-rejudged`, `key-retire-lost-record-open`, `key-retire-lost-record-untold`: red.
    #[test]
    fn lost_record_keeps_retirements() {
        use crate::trust::{replay_held, unproven};
        use azos_crypto::keyset::Refusal;
        let anchor = KeySet::<4>::anchor(&pk(A), &pk(R));
        let chain = [
            record(A, 1, Op::Rotate, 1, &pk(B)),
            record(A, 2, Op::Add, 1, &pk(0x43)),
            record(A, 3, Op::Revoke, 0, &key_id(1, &pk(B))),
        ]
        .concat();
        let next = record(A, 4, Op::Rotate, 2, &pk(0x45));
        for sig in [rsig_by(0x43), rsig_by(A), Vec::new()] {
            for enforced in [true, false] {
                let (m, rule, _) = replay_held::<4>(&anchor, [&chain, &chain], None, [0; 3], recovery(&sig), asking(enforced), |_| {});
                assert_eq!((m.replay.stopped, m.replay.set.seq()), (None, 3), "enforced {enforced}");
                assert!(!m.cut && !unproven(&m, false, false), "a chain that replays whole is all of it");
                assert!(!can_sign(&m.replay.set, A) && !can_sign(&m.replay.set, B) && can_sign(&m.replay.set, 0x43));
                assert!(!rule.passed_unprotected());
                if enforced {
                    let mut set = m.replay.set;
                    assert_eq!(trust::apply(&mut set, &next, &rule).result, Err(Refusal::RecoverySlot), "a new one is judged");
                }
            }
        }
        let (m, _, _) = replay_held::<4>(&anchor, [&chain, &[]], Some([0; 3]), [0; 3], recovery(&[]), asking(true), |_| {});
        assert_eq!(m.replay.stopped, Some((0, Refusal::RecoverySlot)), "a chain copied to a machine whose floors are known");
        let keys = include_str!("../../../../crates/core/ota/src/keyset_dev.rs");
        assert!(keys.contains("floors_known.then_some([meta.min_key_epoch, meta.min_mod_key_epoch, meta.min_key_seq])"));
    }

    /// A module-key rotation retires no update key, so recovery allows it; the module set is the new key alone.
    #[test]
    fn a_module_rotation_spares_recovery() {
        use azos_crypto::keyset::Role;
        MODULE_ANCHOR.with(|m| m.set(pk(0x4d)));
        let module = record_of_role(Role::Module as u8, 1, Op::Rotate, 1, &pk(B));
        let mut set = KeySet::<4>::anchors(&pk(A), &pk(0x4d), &pk(R));
        let by_a = rsig_by(A);
        assert_eq!(trust::apply(&mut set, &module, &rule_of(&by_a, 0, true)).result, Ok(()));
        assert!(can_sign(&set, A) && !can_sign(&set, B), "the update keys are unchanged");
        assert!(can_sign(&set.of(Role::Module), B) && !can_sign(&set.of(Role::Module), 0x4d));
    }

    /// A key once retired stays retired when the recovery system is damaged later, also where no floor counts the record, and the boot
    /// says that there is no recovery. With `KEY_RETIRE_JUDGED_EACH_BOOT` the replay stops there and the key signs again.
    /// **Mutants** `key-retire-later-damage-undoes`, `key-retire-each-boot-ignored`, `key-retire-each-boot-unwired`,
    /// `key-retire-later-damage-untold`, `key-retire-later-damage-unasked`, `key-retire-later-damage-missed`: red.
    // covers: CONFIG_KEY_RETIRE_JUDGED_EACH_BOOT test
    #[test]
    fn later_damage_keeps_key_retired() {
        use crate::trust::{replay_held, without_recovery, RecoveryFiles, RECOVERY_UNCHECKED};
        let anchor = KeySet::<4>::anchor(&pk(A), &pk(R));
        let rotate = record(A, 1, Op::Rotate, 1, &pk(B));
        let (by_a, by_b) = (rsig_by(A), rsig_by(B));
        let mut set = anchor;
        assert_eq!(trust::apply(&mut set, &rotate, &trust::RecoveryRule::new(recovery(&by_b), 0, default_rules(true))).result, Ok(()));
        let damaged = || Some((azos_crypto::sha256::sha256(b"rex"), RECOVERY_IMAGE.len() as u32));
        let cases: [(bool, RecoveryFiles<'_>); 4] = [
            (true, recovery(&by_b)),
            (false, recovery(&by_a)),
            (false, recovery(&[])),
            (false, RecoveryFiles { sig: &by_b, image: &damaged }),
        ];
        for (starts, files) in cases {
            let boot = |rules| replay_held::<4>(&anchor, [&rotate, &rotate], Some([0; 3]), [0; 3], files, rules, |_| {});
            for enforced in [true, false] {
                let (m, rule, _) = boot(default_rules(enforced));
                assert_eq!((m.replay.stopped, can_sign(&m.replay.set, A), can_sign(&m.replay.set, B)), (None, false, true), "starts {starts}");
                assert!(rule.retires());
                let told = without_recovery(&m.replay.set, &files).map(|j| (j.numbers()[0], j.outcome.seq));
                assert_eq!(told, (!starts).then_some((RECOVERY_UNCHECKED, 1)));
            }
            let (m, _, _) = boot(asking(true));
            assert_eq!((m.replay.stopped.is_none(), can_sign(&m.replay.set, A)), (starts, !starts), "judged each boot");
        }
        let add = record(A, 1, Op::Add, 0, &pk(B));
        let (_, rule, _) = replay_held::<4>(&anchor, [&add, &add], Some([0; 3]), [0; 3], recovery(&[]), default_rules(true), |_| {});
        assert!(!rule.retires(), "nothing to look at after an ADD");
        let keys = include_str!("../../../../crates/core/ota/src/keyset_dev.rs");
        assert!(keys.contains("    each_boot: azos_limits::KEY_RETIRE_JUDGED_EACH_BOOT,\n"));
        assert!(keys.contains("RETIRES.store(rule.retires(), Ordering::Relaxed);"));
        assert!(include_str!("../../../../kernel/src/tasks/create.rs").contains("task_create(\"recovery-check\", crate::boot::recovery_check_task,"));
        assert!(include_str!("../../../../kernel/src/boot/ota.rs")
            .contains("azos_ota::key_set_without_recovery() {\n        azos_recovery::key_rotation_record(&found);"));
        assert!(include_str!("../../../../crates/core/recovery/src/keys.rs").contains("The retired keys stay retired. Write KERN_R.BIN"));
    }

    /// A chain copied to the volume is taken as the root signed it. With `KEY_RETIRE_JUDGED_EACH_BOOT` the boot judges it like the
    /// console: it stops at a rotation that retires the recovery signer.
    /// **Canary:** `trust-canary-replay-skips-recovery`.
    #[test]
    fn copied_chain_retires_or_stops() {
        use azos_crypto::keyset::Refusal;
        let add = record(A, 1, Op::Add, 0, &pk(0x43));
        let mut file = add.clone();
        file.extend_from_slice(&record(A, 2, Op::Rotate, 1, &pk(B)));
        let by_a = rsig_by(A);
        let by_default = trust::RecoveryRule::new(recovery(&by_a), 0, default_rules(true));
        let m = replay_mirrors::<4>(&KeySet::anchor(&pk(A), &pk(R)), [&file, &[]], 0, 0, &by_default, |_| {});
        assert_eq!((m.replay.stopped, m.replay.set.seq(), can_sign(&m.replay.set, A)), (None, 2, false));
        let m = replay_mirrors::<4>(&KeySet::anchor(&pk(A), &pk(R)), [&file, &[]], 0, 0, &rule_of(&by_a, 0, true), |_| {});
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
            let m = replay_mirrors::<4>(&KeySet::anchor(&pk(A), &pk(R)), [&file, &[]], 1, 1, &rule_of(r_sig, 1, true), |_| {});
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
            let enforced = rule_of(r_sig, 0, true);
            let anchor = || KeySet::<4>::anchor(&pk(A), &pk(R));
            assert_eq!(trust::apply(&mut anchor(), &rotate, &enforced).result, Err(Refusal::RecoverySlot));
            assert_eq!(trust::apply(&mut anchor(), &add, &enforced).result, Ok(()), "an ADD retires nothing");
            assert!(!enforced.passed_unprotected());
            let dev = rule_of(r_sig, 0, false);
            assert_eq!(trust::apply(&mut anchor(), &add, &dev).result, Ok(()));
            assert!(!dev.passed_unprotected(), "nothing to say for a record that retires no key");
            assert_eq!(trust::apply(&mut anchor(), &rotate, &dev).result, Ok(()));
            assert!(dev.passed_unprotected(), "said when it passes unchecked");
        }
    }
}
