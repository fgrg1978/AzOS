// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! **Canaries.** Each refusal is held by a pair: the same handle admitted for the party the policy names and refused for the one it does not, so a check that stopped looking fails the second half.
//! Compare the owner with nothing (`belongs_to` true): `another_owner_*` and `another_image_*` find the key served. Drop the measurement from `derive_persistent`: `the_image_is_part_of_an_image_bound_key`. Take the tag out of `siv_open`'s comparison: `a_changed_block_does_not_open`.

use azos_crypto::ed25519::sig_verify_message;
use azos_crypto::keystore::*;

const OWNER_A: Principal = Principal { owner_root: 1, measurement: [0xA0; 32] };
const OWNER_A_OTHER_IMAGE: Principal = Principal { owner_root: 1, measurement: [0xB0; 32] };
const OWNER_B: Principal = Principal { owner_root: 2, measurement: [0xA0; 32] };
const SYSTEM: Principal = Principal { owner_root: 0, measurement: [0xA0; 32] };
const ROOT: [u8; 32] = [0x77; 32];
const NO_NAME: [u8; NAME_LEN] = [0; NAME_LEN];

fn name(s: &[u8]) -> [u8; NAME_LEN] {
    let mut n = [0u8; NAME_LEN];
    n[..s.len()].copy_from_slice(s);
    n
}

/// The algorithm of `purpose`, or one for a purpose that is none.
fn alg_of(purpose: u8) -> Alg {
    Alg::SERVED.into_iter().find(|a| a.serves(purpose)).unwrap_or(Alg::SivChaCha20HmacSha256)
}

fn policy(purpose: u8) -> Policy {
    named(purpose, Backend::Volatile, Envelope::Owner)
}

fn named(purpose: u8, backend: Backend, envelope: Envelope) -> Policy {
    Policy { purpose, alg: alg_of(purpose), envelope, backend, wrappable: false, max_uses: 0, ttl_s: 0 }
}

fn store() -> Keystore<8> {
    Keystore::new(3)
}

fn make(ks: &mut Keystore<8>, who: &Principal, p: Policy) -> u32 {
    ks.insert(who, 0, p, &NO_NAME, &[0x5A; 32]).unwrap()
}

/// Mutant `ssh-order-mark-runs-together`.
#[test]
fn order_mark_tells_words_apart() {
    let mark = |image: &str, words: &[&str]| order_mark(image.as_bytes(), &words.iter().map(|w| w.as_bytes()).collect::<Vec<_>>());
    let base = mark("AZPKG.ELF", &["install", "A.AZP"]);
    assert_eq!(base, mark("AZPKG.ELF", &["install", "A.AZP"]));
    for (image, words) in [
        ("AZPKG.ELF", &["install", "B.AZP"][..]), ("AZPKG.ELF", &["update", "A.AZP"]), ("AZPKG.ELF", &["installA", ".AZP"]),
        ("AZPKG.ELF", &["installA.AZP"]), ("AZPKG.ELFinstall", &["A.AZP"]), ("OTA.ELF", &["install", "A.AZP"]), ("AZPKG.ELF", &["install"]),
        ("AZPKG.ELF", &["install", "A.AZP", ""]),
    ] {
        assert_ne!(base, mark(image, words), "{image} {words:?}");
    }
}

#[test]
fn the_codes_are_the_key_use_records() {
    // `azos_decision::RULES[Rule::KeyUse]`: op 1 sign, 2 decrypt, 3 derive, 4 wrap, 5 export. Reason 0 allowed, 1 the key does not allow the op, 2 not the owner, 3 the uses are used up, 4 expired.
    assert_eq!([Op::Sign as u8, Op::Crypt as u8, Op::Derive as u8, Op::Wrap as u8, Op::Export as u8], [1, 2, 3, 4, 5]);
    assert_eq!(
        [Reason::Allowed as u8, Reason::NotAllowed as u8, Reason::NotOwner as u8, Reason::Exhausted as u8, Reason::Expired as u8],
        [0, 1, 2, 3, 4]
    );
}

#[test]
fn the_owner_uses_its_key_and_another_owner_is_refused() {
    let mut ks = store();
    let h = make(&mut ks, &OWNER_A, policy(purpose::SIGN));
    assert!(ks.admit(&OWNER_A, 0, h, purpose::SIGN, true).is_ok());
    assert_eq!(ks.admit(&OWNER_B, 0, h, purpose::SIGN, true).err(), Some(Refusal::Refused(Reason::NotOwner)));
    // The system (owner 0) is an owner like another, not a master key.
    assert_eq!(ks.admit(&SYSTEM, 0, h, purpose::SIGN, true).err(), Some(Refusal::Refused(Reason::NotOwner)));
}

#[test]
fn another_image_of_the_owner_is_served_by_an_owner_key_and_refused_by_an_image_key() {
    let mut ks = store();
    let owner_wide = make(&mut ks, &OWNER_A, policy(purpose::SIGN));
    let bound = make(&mut ks, &OWNER_A, Policy { envelope: Envelope::Image, ..policy(purpose::SIGN) });
    assert!(ks.admit(&OWNER_A_OTHER_IMAGE, 0, owner_wide, purpose::SIGN, true).is_ok());
    assert_eq!(
        ks.admit(&OWNER_A_OTHER_IMAGE, 0, bound, purpose::SIGN, true).err(),
        Some(Refusal::Refused(Reason::NotOwner))
    );
    assert!(ks.admit(&OWNER_A, 0, bound, purpose::SIGN, true).is_ok());
}

#[test]
fn a_foreign_caller_cannot_destroy_a_key() {
    let mut ks = store();
    let h = make(&mut ks, &OWNER_A, policy(purpose::SEAL));
    assert_eq!(ks.destroy(&OWNER_B, h), Err(Refusal::Refused(Reason::NotOwner)));
    assert!(ks.admit(&OWNER_A, 0, h, purpose::SEAL, true).is_ok());
    assert_eq!(ks.destroy(&OWNER_A, h), Ok(()));
    assert_eq!(ks.admit(&OWNER_A, 0, h, purpose::SEAL, true).err(), Some(Refusal::NoKey));
}

#[test]
fn a_key_serves_its_purpose_only() {
    let mut ks = store();
    let sign = make(&mut ks, &OWNER_A, policy(purpose::SIGN));
    for other in [purpose::SEAL, purpose::DERIVE, purpose::WRAP] {
        assert_eq!(ks.admit(&OWNER_A, 0, sign, other, true).err(), Some(Refusal::Refused(Reason::NotAllowed)));
    }
    assert!(ks.admit(&OWNER_A, 0, sign, purpose::SIGN, true).is_ok());
}

#[test]
fn a_policy_names_exactly_one_purpose() {
    let mut ks = store();
    for bad in [0u8, purpose::SIGN | purpose::SEAL, 16, 0x80, purpose::ALL] {
        assert_eq!(ks.insert(&OWNER_A, 0, policy(bad), &NO_NAME, &[1; 32]), Err(MakeError::BadPolicy), "purpose {bad:#x}");
    }
    assert_eq!(ks.count_of(1), 0);
}

#[test]
fn only_a_wrappable_key_can_be_taken_for_wrapping() {
    let mut ks = store();
    let plain = make(&mut ks, &OWNER_A, policy(purpose::SEAL));
    let wrappable = make(&mut ks, &OWNER_A, Policy { wrappable: true, ..policy(purpose::SEAL) });
    assert_eq!(
        ks.admit(&OWNER_A, 0, plain, NEED_WRAPPABLE, true).err(),
        Some(Refusal::Refused(Reason::NotAllowed))
    );
    let a = ks.admit(&OWNER_A, 0, wrappable, NEED_WRAPPABLE, true).unwrap();
    assert_eq!(a.policy.purpose, purpose::SEAL, "the wrapped form is bound to the target's purpose");
}

#[test]
fn the_uses_are_counted_and_the_last_one_is_the_limit() {
    let mut ks = store();
    let h = make(&mut ks, &OWNER_A, Policy { max_uses: 2, ..policy(purpose::SIGN) });
    assert!(ks.admit(&OWNER_A, 0, h, purpose::SIGN, true).is_ok());
    assert!(ks.admit(&OWNER_A, 0, h, purpose::SIGN, true).is_ok());
    assert_eq!(ks.admit(&OWNER_A, 0, h, purpose::SIGN, true).err(), Some(Refusal::Refused(Reason::Exhausted)));
    // Taking the public key is not a use of the secret.
    assert!(ks.admit(&OWNER_A, 0, h, purpose::SIGN, false).is_ok());
}

#[test]
fn a_refused_use_is_not_a_use() {
    let mut ks = store();
    let h = make(&mut ks, &OWNER_A, Policy { max_uses: 1, ..policy(purpose::SIGN) });
    for _ in 0..5 {
        assert!(ks.admit(&OWNER_A, 0, h, purpose::SEAL, true).is_err());
        assert!(ks.admit(&OWNER_B, 0, h, purpose::SIGN, true).is_err());
    }
    assert!(ks.admit(&OWNER_A, 0, h, purpose::SIGN, true).is_ok(), "the one use is still there");
}

#[test]
fn a_handle_expires_and_its_secret_goes() {
    let mut ks = store();
    let h = ks.insert(&OWNER_A, 100, Policy { ttl_s: 10, ..policy(purpose::SIGN) }, &NO_NAME, &[9; 32]).unwrap();
    assert!(ks.admit(&OWNER_A, 109, h, purpose::SIGN, true).is_ok());
    assert_eq!(ks.admit(&OWNER_A, 110, h, purpose::SIGN, true).err(), Some(Refusal::Refused(Reason::Expired)));
    // It stays expired: time does not run back, and the secret was wiped.
    assert_eq!(ks.admit(&OWNER_A, 105, h, purpose::SIGN, true).err(), Some(Refusal::Refused(Reason::Expired)));
    // To anyone else it is still not their key, whatever its age.
    assert_eq!(ks.admit(&OWNER_B, 200, h, purpose::SIGN, true).err(), Some(Refusal::Refused(Reason::NotOwner)));
}

#[test]
fn an_expired_slot_is_reused_with_a_new_handle() {
    let mut ks: Keystore<1> = Keystore::new(1);
    let old = ks.insert(&OWNER_A, 0, Policy { ttl_s: 5, ..policy(purpose::SIGN) }, &NO_NAME, &[1; 32]).unwrap();
    assert_eq!(ks.insert(&OWNER_A, 1, policy(purpose::SIGN), &NO_NAME, &[2; 32]), Err(MakeError::Full));
    let new = ks.insert(&OWNER_A, 6, policy(purpose::SIGN), &NO_NAME, &[2; 32]).unwrap();
    assert_ne!(old, new, "a handle is not reused with its slot");
    assert_eq!(ks.admit(&OWNER_A, 6, old, purpose::SIGN, true).err(), Some(Refusal::NoKey));
    assert_eq!(ks.admit(&OWNER_A, 6, new, purpose::SIGN, true).unwrap().secret(), Some(&[2; 32]));
}

#[test]
fn a_child_does_not_outlive_its_parent() {
    let parent = policy(purpose::DERIVE);
    // A parent with no expiry leaves the child's own ttl.
    let c = child_policy(&parent, 0, &Policy { ttl_s: 30, ..policy(purpose::SEAL) }).unwrap();
    assert_eq!(c.ttl_s, 30);
    // A parent with 10 s left caps it, and a child that asked for none gets what is left.
    assert_eq!(child_policy(&parent, 10, &Policy { ttl_s: 30, ..policy(purpose::SEAL) }).unwrap().ttl_s, 10);
    assert_eq!(child_policy(&parent, 10, &policy(purpose::SEAL)).unwrap().ttl_s, 10);
    assert_eq!(child_policy(&parent, 10, &Policy { ttl_s: 3, ..policy(purpose::SEAL) }).unwrap().ttl_s, 3);
}

#[test]
fn a_child_is_volatile_and_its_envelope_is_not_wider() {
    let image_parent = Policy { envelope: Envelope::Image, ..policy(purpose::DERIVE) };
    assert!(child_policy(&image_parent, 0, &policy(purpose::SEAL)).is_none(), "an image key cannot beget an owner-wide one");
    assert!(child_policy(&image_parent, 0, &Policy { envelope: Envelope::Image, ..policy(purpose::SEAL) }).is_some());
    let owner_parent = policy(purpose::DERIVE);
    assert!(child_policy(&owner_parent, 0, &Policy { envelope: Envelope::Image, ..policy(purpose::SEAL) }).is_some());
    assert!(child_policy(&owner_parent, 0, &named(purpose::SEAL, Backend::Boot, Envelope::Owner)).is_none());
    assert!(child_policy(&owner_parent, 0, &policy(purpose::SEAL | purpose::SIGN)).is_none());
}

#[test]
fn an_owner_holds_its_share_and_no_more() {
    let mut ks = store(); // 3 per owner
    for _ in 0..3 {
        make(&mut ks, &OWNER_A, policy(purpose::SEAL));
    }
    assert_eq!(ks.insert(&OWNER_A, 0, policy(purpose::SEAL), &NO_NAME, &[1; 32]), Err(MakeError::Full));
    // Another owner is not held back by it.
    assert!(ks.insert(&OWNER_B, 0, policy(purpose::SEAL), &NO_NAME, &[1; 32]).is_ok());
    assert_eq!(ks.count_of(1), 3);
    assert_eq!(ks.count_of(2), 1);
}

#[test]
fn a_full_table_refuses_and_a_destroyed_slot_is_reused() {
    let mut ks: Keystore<2> = Keystore::new(2);
    let a = ks.insert(&OWNER_A, 0, policy(purpose::SEAL), &NO_NAME, &[1; 32]).unwrap();
    let _b = ks.insert(&OWNER_B, 0, policy(purpose::SEAL), &NO_NAME, &[2; 32]).unwrap();
    assert_eq!(ks.insert(&OWNER_A, 0, policy(purpose::SEAL), &NO_NAME, &[3; 32]), Err(MakeError::Full));
    ks.destroy(&OWNER_A, a).unwrap();
    assert!(ks.insert(&OWNER_A, 0, policy(purpose::SEAL), &NO_NAME, &[3; 32]).is_ok());
    assert_eq!(ks.admit(&OWNER_A, 0, a, purpose::SEAL, true).err(), Some(Refusal::NoKey), "the old handle is stale");
}

#[test]
fn handles_that_were_never_made_are_no_key() {
    let mut ks = store();
    let h = make(&mut ks, &OWNER_A, policy(purpose::SEAL));
    for bad in [0u32, 1, 0xFFFF_FFFF, h ^ 0x100, (h & 0xFF) + 8] {
        if bad == h {
            continue;
        }
        assert_eq!(ks.admit(&OWNER_A, 0, bad, purpose::SEAL, true).err(), Some(Refusal::NoKey), "handle {bad:#x}");
    }
}

#[test]
fn a_named_key_opens_to_the_same_handle_and_a_changed_policy_is_refused() {
    let mut ks = store();
    let p = named(purpose::SIGN, Backend::Boot, Envelope::Image);
    let n = name(b"sshd.host");
    let h1 = ks.insert(&OWNER_A, 0, p, &n, &[4; 32]).unwrap();
    let h2 = ks.insert(&OWNER_A, 1, p, &n, &[4; 32]).unwrap();
    assert_eq!(h1, h2, "opening it again (a restart) is not a second key");
    assert_eq!(ks.count_of(1), 1);
    assert_eq!(ks.insert(&OWNER_A, 1, Policy { max_uses: 5, ..p }, &n, &[4; 32]), Err(MakeError::Mismatch));
    // Another image of the same owner gets its own key by that name. So does another owner.
    assert_ne!(ks.insert(&OWNER_A_OTHER_IMAGE, 0, p, &n, &[5; 32]).unwrap(), h1);
    assert_ne!(ks.insert(&OWNER_B, 0, p, &n, &[6; 32]).unwrap(), h1);
}

#[test]
fn a_name_and_the_backend_go_together() {
    let mut ks = store();
    // A volatile key has no name. A persistent one needs one.
    assert_eq!(
        ks.insert(&OWNER_A, 0, policy(purpose::SIGN), &name(b"x"), &[1; 32]),
        Err(MakeError::BadPolicy)
    );
    assert_eq!(
        ks.insert(&OWNER_A, 0, named(purpose::SIGN, Backend::Boot, Envelope::Owner), &NO_NAME, &[1; 32]),
        Err(MakeError::BadPolicy)
    );
}

#[test]
fn remaining_time_is_what_a_child_inherits() {
    let mut ks = store();
    let h = ks.insert(&OWNER_A, 100, Policy { ttl_s: 60, ..policy(purpose::DERIVE) }, &NO_NAME, &[1; 32]).unwrap();
    assert_eq!(ks.remaining_s(h, 100), Some(60));
    assert_eq!(ks.remaining_s(h, 130), Some(30));
    let forever = make(&mut ks, &OWNER_A, policy(purpose::DERIVE));
    assert_eq!(ks.remaining_s(forever, 5), Some(0));
    assert_eq!(ks.remaining_s(0x4242_4200, 0), None);
}

#[test]
fn a_persistent_key_is_the_same_at_every_call() {
    let p = named(purpose::SIGN, Backend::Boot, Envelope::Owner);
    let a = derive_persistent(&ROOT, &OWNER_A, &p, &name(b"host")).unwrap();
    assert_eq!(a, derive_persistent(&ROOT, &OWNER_A, &p, &name(b"host")).unwrap());
    assert_ne!(a, [0; 32]);
}

#[test]
fn a_persistent_key_follows_its_root_owner_name_and_purpose() {
    let p = named(purpose::SIGN, Backend::Boot, Envelope::Owner);
    let base = derive_persistent(&ROOT, &OWNER_A, &p, &name(b"host")).unwrap();
    assert_ne!(base, derive_persistent(&[0x78; 32], &OWNER_A, &p, &name(b"host")).unwrap(), "another board");
    assert_ne!(base, derive_persistent(&ROOT, &OWNER_B, &p, &name(b"host")).unwrap(), "another owner");
    assert_ne!(base, derive_persistent(&ROOT, &OWNER_A, &p, &name(b"hosu")).unwrap(), "another name");
    let seal = named(purpose::SEAL, Backend::Boot, Envelope::Owner);
    assert_ne!(base, derive_persistent(&ROOT, &OWNER_A, &seal, &name(b"host")).unwrap(), "another purpose");
}

#[test]
fn the_image_is_part_of_an_image_bound_key() {
    let img = named(purpose::SIGN, Backend::Boot, Envelope::Image);
    let own = named(purpose::SIGN, Backend::Boot, Envelope::Owner);
    let a = derive_persistent(&ROOT, &OWNER_A, &img, &name(b"host")).unwrap();
    let b = derive_persistent(&ROOT, &OWNER_A_OTHER_IMAGE, &img, &name(b"host")).unwrap();
    assert_ne!(a, b, "another image, another key");
    // An owner-wide key is the same for both images, and not the image-bound one.
    let w1 = derive_persistent(&ROOT, &OWNER_A, &own, &name(b"host")).unwrap();
    let w2 = derive_persistent(&ROOT, &OWNER_A_OTHER_IMAGE, &own, &name(b"host")).unwrap();
    assert_eq!(w1, w2);
    assert_ne!(w1, a);
}

#[test]
fn no_root_no_key() {
    let p = named(purpose::SIGN, Backend::Boot, Envelope::Owner);
    assert_eq!(derive_persistent(&[0; 32], &OWNER_A, &p, &name(b"host")), None, "an unprovisioned board derives nothing");
    assert_eq!(derive_persistent(&ROOT, &OWNER_A, &policy(purpose::SIGN), &NO_NAME), None, "a volatile key has no root");
}

#[test]
fn the_roots_are_indexed_by_backend() {
    assert_eq!((Backend::Volatile.root_index(), Backend::Device.root_index()), (None, None));
    let idx = [Backend::Boot, Backend::TpmNv, Backend::Volume].map(|b| b.root_index().unwrap());
    assert_eq!(idx, [0, 1, 2]);
    assert_eq!(ROOTS, 3);
    for v in 0..5u8 {
        assert_eq!(Backend::from_u8(v).unwrap() as u8, v);
    }
    assert!(Backend::from_u8(5).is_none() && Envelope::from_u8(2).is_none());
}

#[test]
fn a_child_follows_its_parent_label_and_purpose() {
    let parent = [0x33; 32];
    let c = derive_child(&parent, &name(b"wrap"), purpose::SEAL);
    assert_eq!(c, derive_child(&parent, &name(b"wrap"), purpose::SEAL));
    assert_ne!(c, derive_child(&[0x34; 32], &name(b"wrap"), purpose::SEAL), "another parent");
    assert_ne!(c, derive_child(&parent, &name(b"wrap2"), purpose::SEAL), "another label");
    assert_ne!(c, derive_child(&parent, &name(b"wrap"), purpose::SIGN), "another purpose");
    assert_ne!(c, parent);
}

/// **Canary.** Return from `bind_account` without touching the key: the first `assert_ne` is red.
#[test]
fn bound_key_needs_both_halves() {
    let bound = |key: [u8; 32], secret: [u8; 32]| {
        let mut k = key;
        bind_account(&mut k, &secret);
        k
    };
    let base = bound([1; 32], [2; 32]);
    assert_ne!(base, [1; 32]);
    assert_eq!(base, bound([1; 32], [2; 32]));
    assert_ne!(base, bound([1; 32], [3; 32]), "another account secret");
    assert_ne!(base, bound([4; 32], [2; 32]), "another derived key");
}

/// **Canary.** Leave `owner_root` out of the record key's info: the "another user" line finds the same verifier.
#[test]
fn a_console_verifier_follows_board_user_name_and_credential() {
    let cred = [0x5a; 32];
    let base = login_public(&ROOT, 1, &name(b"alice"), &cred).unwrap();
    assert_eq!(base, login_public(&ROOT, 1, &name(b"alice"), &cred).unwrap(), "the same at every call");
    assert_ne!(base, login_public(&[0x78; 32], 1, &name(b"alice"), &cred).unwrap(), "another board");
    assert_ne!(base, login_public(&ROOT, 2, &name(b"alice"), &cred).unwrap(), "another user");
    assert_ne!(base, login_public(&ROOT, 1, &name(b"alicf"), &cred).unwrap(), "another name");
    assert_ne!(base, login_public(&ROOT, 1, &name(b"alice"), &[0x5b; 32]).unwrap(), "another credential");
    assert_eq!(login_public(&[0; 32], 1, &name(b"alice"), &cred), None, "an unprovisioned board verifies nothing");
    // No handle reaches it. A named key of the same owner and name, any purpose, is another key.
    for pur in [purpose::SIGN, purpose::DERIVE] {
        let p = named(pur, Backend::Boot, Envelope::Owner);
        let k = derive_persistent(&ROOT, &Principal { owner_root: 1, measurement: [0; 32] }, &p, &name(b"alice")).unwrap();
        assert_ne!(public_key(&k), base);
    }
}

#[test]
fn signing_is_rfc_8032() {
    // RFC 8032 section 7.1, TEST 1 (empty message).
    let seed = hex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let pk = hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    assert_eq!(public_key(&seed), pk);
    let sig = sign(&seed, b"");
    let want = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
    assert_eq!(hex(&sig), want);
    assert!(sig_verify_message(&pk, &sig, b""));
    assert!(!sig_verify_message(&pk, &sig, b"x"));
}

#[test]
fn a_block_sealed_under_a_key_opens_under_it() {
    let key = [0x21; 32];
    let data = [0x99; 32];
    let blob = siv_seal(&key, AAD_DATA, &data);
    assert_eq!(blob.len(), SEALED_LEN);
    assert_ne!(&blob[..32], &data[..], "the data is not in the clear");
    assert_eq!(siv_open(&key, AAD_DATA, &blob), Some(data));
    assert_eq!(blob, siv_seal(&key, AAD_DATA, &data), "deterministic: the nonce is the tag's");
    assert_ne!(blob, siv_seal(&key, AAD_DATA, &[0x98; 32]));
}

#[test]
fn a_block_opens_only_under_its_key_and_its_aad() {
    let key = [0x21; 32];
    let blob = siv_seal(&key, purpose::SIGN, &[7; 32]);
    assert_eq!(siv_open(&key, purpose::SIGN, &blob), Some([7; 32]));
    assert_eq!(siv_open(&[0x22; 32], purpose::SIGN, &blob), None, "another key");
    assert_eq!(siv_open(&key, purpose::SEAL, &blob), None, "another aad: a key wrapped as a signer is not a sealer");
    assert_eq!(siv_open(&key, AAD_DATA, &blob), None, "nor is it data");
}

#[test]
fn a_changed_block_does_not_open() {
    let key = [0x21; 32];
    let blob = siv_seal(&key, AAD_DATA, &[7; 32]);
    for i in 0..SEALED_LEN {
        for bit in [0x01u8, 0x80] {
            let mut bad = blob;
            bad[i] ^= bit;
            assert_eq!(siv_open(&key, AAD_DATA, &bad), None, "byte {i} bit {bit:#x}");
        }
    }
}

/// Mutant: drop the algorithm from `wrap_aad`: the "another algorithm" line opens.
#[test]
fn a_wrapped_key_comes_back_as_the_same_secret_purpose_and_algorithm() {
    let wrapping = derive_child(&[1; 32], &name(b"w"), purpose::WRAP);
    let target = [0x5C; 32];
    for p in [purpose::SIGN, purpose::SEAL, purpose::DERIVE, purpose::WRAP] {
        let blob = wrap_key(&wrapping, &policy(p), &target);
        assert_eq!(unwrap_key(&wrapping, &blob), Ok((p, alg_of(p), target)), "purpose {p}");
        assert_eq!(unwrap_key(&[2; 32], &blob), Err(UnwrapRefusal::NotOpen), "another wrapping key");
    }
    // A signer wrapped as a sealer's algorithm is not a policy anyone can make, and is not opened as one.
    let odd = wrap_key(&wrapping, &Policy { alg: Alg::SivChaCha20HmacSha256, ..policy(purpose::SIGN) }, &target);
    assert_eq!(unwrap_key(&wrapping, &odd), Err(UnwrapRefusal::NotOpen), "another algorithm");
}

/// A block of the shape before keys named their algorithm (the purpose alone bound) is refused by name and its secret not let out.
/// Mutant: drop the old-shape probe from `unwrap_key`: it answers `NotOpen`.
#[test]
fn a_key_wrapped_in_the_old_shape_is_refused_by_name() {
    let wrapping = derive_child(&[1; 32], &name(b"w"), purpose::WRAP);
    for p in [purpose::SIGN, purpose::SEAL, purpose::DERIVE, purpose::WRAP] {
        let old = siv_seal(&wrapping, p, &[0x5C; 32]);
        assert_eq!(unwrap_key(&wrapping, &old), Err(UnwrapRefusal::OldShape), "purpose {p}");
    }
    assert_eq!(unwrap_key(&wrapping, &siv_seal(&wrapping, AAD_DATA, &[0x5C; 32])), Err(UnwrapRefusal::NotOpen), "sealed data is no key");
}

/// **Canary** `key-alg-unnamed-canary`: id 0 reads as Ed25519 and the first line is red.
#[test]
fn an_unnamed_algorithm_is_refused_not_read_as_ed25519() {
    assert_eq!(Alg::from_id(0), Err(AlgRefusal::Unnamed));
    // Reserved signature ids (ML-DSA-65, SLH-DSA) and unknown ones are refused with their own id.
    for id in [2u16, 3, 4, 0x7FFF, 0x8000, 0x8003, u16::MAX] {
        assert_eq!(Alg::from_id(id), Err(AlgRefusal::Unserved(id)), "id {id:#x}");
    }
    for a in Alg::SERVED {
        assert_eq!(Alg::from_id(a.id()), Ok(a));
    }
    assert_eq!(Alg::Ed25519.sig_alg().map(|s| s.id()), Some(1), "a signing id is the signed formats' id");
}

/// One algorithm per purpose: `derive_persistent` keeps keys apart by purpose, so a second signing algorithm must join its info before it is served.
/// Mutant: let Ed25519 serve `SEAL`: red.
#[test]
fn each_purpose_has_one_algorithm() {
    for p in [purpose::SIGN, purpose::SEAL, purpose::DERIVE, purpose::WRAP] {
        assert_eq!(Alg::SERVED.into_iter().filter(|a| a.serves(p)).count(), 1, "purpose {p}");
    }
    let mut ks = store();
    for p in [purpose::SIGN, purpose::SEAL, purpose::DERIVE, purpose::WRAP] {
        for a in Alg::SERVED.into_iter().filter(|a| !a.serves(p)) {
            assert_eq!(ks.insert(&OWNER_A, 0, Policy { alg: a, ..policy(p) }, &NO_NAME, &[1; 32]), Err(MakeError::BadPolicy), "{a:?} for {p}");
        }
    }
}

/// Sizes follow the algorithm.
#[test]
fn sizes_follow_the_algorithm() {
    assert_eq!((Alg::Ed25519.sig_len(), Alg::Ed25519.public_len()), (64, 32));
    for a in [Alg::SivChaCha20HmacSha256, Alg::HkdfSha256] {
        assert_eq!((a.sig_len(), a.public_len()), (0, 0), "{a:?}");
    }
    assert_eq!((SIG_MAX, PUBLIC_MAX), (64, 32));
}

/// A key device for the tests: Ed25519 keys by slot from seeds it keeps to itself, with switches to fail and to lie.
struct FakeDevice {
    id: u16,
    seeds: [[u8; 32]; 2],
    fail: std::cell::Cell<bool>,
    lie: std::cell::Cell<bool>,
    asked: std::cell::Cell<u32>,
}

impl FakeDevice {
    fn new(id: u16) -> Self {
        FakeDevice { id, seeds: [[0xD1; 32], [0xD2; 32]], fail: false.into(), lie: false.into(), asked: 0.into() }
    }

    fn public(&self, slot: usize) -> [u8; 32] {
        public_key(&self.seeds[slot])
    }
}

impl KeyDevice for FakeDevice {
    fn id(&self) -> u16 {
        self.id
    }

    fn sign(&self, slot: u32, msg: &[u8], out: &mut [u8; SIG_MAX]) -> Result<usize, DeviceFault> {
        self.asked.set(self.asked.get() + 1);
        let seed = self.seeds.get(slot as usize).filter(|_| !self.fail.get()).ok_or(DeviceFault)?;
        let mut sig = sign(seed, msg);
        sig[0] ^= u8::from(self.lie.get());
        out[..sig.len()].copy_from_slice(&sig);
        Ok(sig.len())
    }
}

fn device_policy() -> Policy {
    named(purpose::SIGN, Backend::Device, Envelope::Owner)
}

fn enrol(ks: &mut Keystore<8>, dev: &FakeDevice, slot: u32) -> u32 {
    ks.insert_device(&OWNER_A, 0, device_policy(), &name(b"dev"), dev.id, slot, &dev.public(slot as usize)).unwrap()
}

/// Admission answers the device and slot of a device key and the bytes of any other, never both.
/// Mutant: give `Held::Device` the enrolled public key as its `secret()`: the first assertion is red.
#[test]
fn admission_of_a_device_key_names_the_device_and_gives_no_bytes() {
    let dev = FakeDevice::new(7);
    let mut ks = store();
    let h = enrol(&mut ks, &dev, 1);
    let adm = ks.admit(&OWNER_A, 0, h, purpose::SIGN, true).unwrap();
    assert_eq!((adm.secret(), adm.place()), (None, Place::Device { store: 7, slot: 1 }));
    let soft = make(&mut ks, &OWNER_A, policy(purpose::SIGN));
    let adm = ks.admit(&OWNER_A, 0, soft, purpose::SIGN, true).unwrap();
    assert_eq!((adm.secret(), adm.place()), (Some(&[0x5A; 32]), Place::Bytes(&[0x5A; 32])));
    assert_eq!(dev.asked.get(), 0, "admission asks the device nothing");
}

/// A device key is made only by naming its device: never from bytes, never derived from a root.
/// Mutant: drop the `Backend::Device` refusal of `insert_before`: the first assertion is red. Put `derive_persistent`'s guard back to `Volatile` only: the second is.
#[test]
fn a_device_key_never_carries_bytes() {
    let mut ks = store();
    assert_eq!(ks.insert(&OWNER_A, 0, device_policy(), &name(b"dev"), &[1; 32]), Err(MakeError::BadPolicy));
    assert_eq!(derive_persistent(&ROOT, &OWNER_A, &device_policy(), &name(b"dev")), None);
}

/// **Canary** `device-key-wrappable-canary`: a wrappable device key is admitted and the first assertion is red.
#[test]
fn a_device_key_is_never_wrappable() {
    let dev = FakeDevice::new(7);
    let mut ks = store();
    let wrappable = Policy { wrappable: true, ..device_policy() };
    assert_eq!(ks.insert_device(&OWNER_A, 0, wrappable, &name(b"dev"), 7, 0, &dev.public(0)), Err(MakeError::BadPolicy));
    let h = enrol(&mut ks, &dev, 0);
    assert_eq!(ks.admit(&OWNER_A, 0, h, NEED_WRAPPABLE, true).err(), Some(Refusal::Refused(Reason::NotAllowed)));
}

/// A device key signs, is named, and its enrolled public key has its algorithm's length.
/// Mutant: drop any one clause of `insert_device`'s check: its line is red.
#[test]
fn a_device_key_is_a_named_signer_of_its_length() {
    let dev = FakeDevice::new(7);
    let mut ks = store();
    let pk = dev.public(0);
    assert_eq!(ks.insert_device(&OWNER_A, 0, named(purpose::SEAL, Backend::Device, Envelope::Owner), &name(b"d"), 7, 0, &pk), Err(MakeError::BadPolicy), "a sealer");
    assert_eq!(ks.insert_device(&OWNER_A, 0, device_policy(), &NO_NAME, 7, 0, &pk), Err(MakeError::BadPolicy), "no name");
    assert_eq!(ks.insert_device(&OWNER_A, 0, device_policy(), &name(b"d"), 7, 0, &pk[..31]), Err(MakeError::BadPolicy), "a short key");
    assert_eq!(ks.insert_device(&OWNER_A, 0, policy(purpose::SIGN), &name(b"d"), 7, 0, &pk), Err(MakeError::BadPolicy), "another backend");
}

/// A device key is signed by its device or not at all: no device, another device, or a failing one give an error, and nothing else signs.
/// Mutant: answer a missing device with `Ok`: the first assertion is red.
#[test]
fn a_device_key_signs_on_its_device_only() {
    let dev = FakeDevice::new(7);
    let other = FakeDevice::new(8);
    let mut ks = store();
    let h = enrol(&mut ks, &dev, 1);
    let adm = ks.admit(&OWNER_A, 0, h, purpose::SIGN, true).unwrap();
    let mut out = [0u8; SIG_MAX];
    assert_eq!(sign_with(&adm, None, b"m", &mut out), Err(UseError::NoDevice));
    assert_eq!(sign_with(&adm, Some(&other), b"m", &mut out), Err(UseError::NoDevice), "another store");
    assert_eq!(other.asked.get(), 0);
    dev.fail.set(true);
    assert_eq!(sign_with(&adm, Some(&dev), b"m", &mut out), Err(UseError::DeviceFault));
    assert_eq!(out, [0; SIG_MAX], "nothing in its place");
    dev.fail.set(false);
    let n = sign_with(&adm, Some(&dev), b"m", &mut out).unwrap();
    assert_eq!(n, Alg::Ed25519.sig_len());
    assert!(sig_verify_message(&dev.public(1), out[..n].try_into().unwrap(), b"m"));
    let mut pk = [0u8; PUBLIC_MAX];
    assert_eq!(public_of(&adm, &mut pk), Ok(32));
    assert_eq!(pk[..32], dev.public(1), "the enrolled key");
}

/// **Canary** `device-signature-unverified-canary`: the bad signature leaves and the assertion is red.
#[test]
fn a_device_signature_that_does_not_verify_is_not_let_out() {
    let dev = FakeDevice::new(7);
    let mut ks = store();
    let h = enrol(&mut ks, &dev, 0);
    let adm = ks.admit(&OWNER_A, 0, h, purpose::SIGN, true).unwrap();
    dev.lie.set(true);
    let mut out = [0u8; SIG_MAX];
    assert_eq!((sign_with(&adm, Some(&dev), b"m", &mut out), out), (Err(UseError::Unverified), [0; SIG_MAX]));
}

/// A key the keystore holds signs in software with its algorithm's lengths; a key that does not sign gives nothing.
/// Mutant: make `signer` skip the purpose: the sealer line answers `Ok`.
#[test]
fn a_held_key_signs_with_the_lengths_of_its_algorithm() {
    let mut ks = store();
    let h = make(&mut ks, &OWNER_A, policy(purpose::SIGN));
    let adm = ks.admit(&OWNER_A, 0, h, purpose::SIGN, true).unwrap();
    let mut out = [0u8; SIG_MAX];
    let mut pk = [0u8; PUBLIC_MAX];
    assert_eq!((sign_with(&adm, None, b"m", &mut out), public_of(&adm, &mut pk)), (Ok(64), Ok(32)));
    assert!(sig_verify_message(&pk, out[..64].try_into().unwrap(), b"m"));
    let seal = make(&mut ks, &OWNER_A, policy(purpose::SEAL));
    let adm = ks.admit(&OWNER_A, 0, seal, purpose::SEAL, true).unwrap();
    assert_eq!((sign_with(&adm, None, b"m", &mut out), public_of(&adm, &mut pk)), (Err(UseError::NotSigner), Err(UseError::NotSigner)));
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex32(s: &str) -> [u8; 32] {
    let mut o = [0u8; 32];
    for (i, c) in o.iter_mut().enumerate() {
        *c = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    o
}

/// A root the policy cannot read. It holds the bytes where the test can see them and answers `kdf` the way the resident monitor does, counting the asks.
struct Asked {
    root: [u8; 32],
    calls: std::cell::Cell<u32>,
    refuse: bool,
}

impl RootKdf for Asked {
    fn is_set(&self) -> bool {
        true
    }

    fn kdf(&self, salt: &[u8], info: &[u8], out: &mut [u8; 32]) -> bool {
        self.calls.set(self.calls.get() + 1);
        !self.refuse && self.root.kdf(salt, info, out)
    }
}

fn asked(refuse: bool) -> Asked {
    Asked { root: ROOT, calls: std::cell::Cell::new(0), refuse }
}

/// **Canary.** Derive from a fixed array inside `derive_persistent` (ignore the seam): the call count is 0.
#[test]
fn a_root_that_is_asked_derives_the_key_the_bytes_would() {
    for envelope in [Envelope::Owner, Envelope::Image] {
        let p = named(purpose::SIGN, Backend::Volume, envelope);
        let want = derive_persistent(&ROOT, &OWNER_A, &p, &name(b"sshd.host")).unwrap();
        let root = asked(false);
        assert_eq!(derive_persistent(&root, &OWNER_A, &p, &name(b"sshd.host")), Some(want));
        assert_eq!(root.calls.get(), 1);
    }
}

#[test]
fn a_root_that_refuses_makes_no_key_and_no_login_verifier() {
    let p = named(purpose::SIGN, Backend::Volume, Envelope::Owner);
    assert_eq!(derive_persistent(&asked(true), &OWNER_A, &p, &name(b"k")), None);
    assert_eq!(login_public(&asked(true), 1, &name(b"alice"), &[7; 32]), None);
    // A volatile policy never asks the root.
    let root = asked(false);
    assert_eq!(derive_persistent(&root, &OWNER_A, &policy(purpose::SIGN), &name(b"k")), None);
    assert_eq!(root.calls.get(), 0);
}

#[test]
fn the_login_verifier_is_the_same_from_a_root_that_is_asked() {
    let cred = [9u8; 32];
    let want = login_public(&ROOT, 3, &name(b"alice"), &cred).unwrap();
    let root = asked(false);
    assert_eq!(login_public(&root, 3, &name(b"alice"), &cred), Some(want));
    assert_eq!(root.calls.get(), 1, "only the record key comes from the root");
}

#[test]
fn an_all_zero_array_is_no_root_and_any_other_is() {
    assert!(!RootKdf::is_set(&[0u8; 32]));
    assert!(RootKdf::is_set(&ROOT));
    assert!(RootKdf::is_set(&{ let mut r = [0u8; 32]; r[31] = 1; r }));
}

#[test]
fn delayed_child_keeps_parent_deadline() {
    let mut ks = store();
    let h = ks.insert(&OWNER_A, 90, Policy { ttl_s: 10, ..policy(purpose::DERIVE) }, &NO_NAME, &[1; 32]).unwrap();
    let peek = ks.admit(&OWNER_A, 98, h, purpose::DERIVE, false).unwrap();
    let child = child_policy(&peek.policy, peek.expires_s - 98, &policy(purpose::SEAL)).unwrap();
    let parent = ks.admit(&OWNER_A, 99, h, purpose::DERIVE, true).unwrap();
    let key = ks.insert_before(&OWNER_A, 99, child, &NO_NAME, &[2; 32], parent.expires_s).unwrap();
    assert!(ks.admit(&OWNER_A, 99, key, purpose::SEAL, true).is_ok());
    assert_eq!(ks.admit(&OWNER_A, 100, key, purpose::SEAL, true).err(), Some(Refusal::Refused(Reason::Expired)));
}

/// **Every bit of the principal counts**: two owners that differ only above the low half share no key, no login verifier and no handle.
///
/// **Canary (mutant `owner-low-half`).** The keys of one open for the other.
#[test]
fn whole_principal_owns_a_key() {
    let p = named(purpose::SIGN, Backend::Boot, Envelope::Owner);
    let who = |owner_root: u64| Principal { owner_root, measurement: [0; 32] };
    let owners = [5, 5 | 1 << 32, 5 << 32 | 5, 5 << 32];
    let keys = owners.map(|o| derive_persistent(&ROOT, &who(o), &p, &name(b"k")).unwrap());
    let logins = owners.map(|o| login_public(&ROOT, o, &name(b"alice"), &[0x5a; 32]).unwrap());
    for i in 0..owners.len() {
        for j in 0..i {
            assert!(keys[i] != keys[j] && logins[i] != logins[j], "{:#x} and {:#x}", owners[i], owners[j]);
        }
    }
}
