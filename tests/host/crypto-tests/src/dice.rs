// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The node's static key is `HKDF(device seed, service name)`: one key per service on a board, the same in every version of its image.
//! **Canary.** `salt = &[]` makes the different-service test find equal keys. Deriving from the name alone makes the different-seed test find equal keys.

use azos_crypto::dice::{node_static_key, LINK_KEY_INFO};
use azos_crypto::hkdf;
use azos_crypto::x25519::x25519_pubkey;

const SEED: [u8; 32] = [0x11; 32];
const SVC_A: &[u8] = b"RPCSRV.ELF";
const SVC_B: &[u8] = b"MCPD.ELF";

#[test]
fn the_same_seed_and_service_give_the_same_key() {
    let k1 = node_static_key(&SEED, SVC_A).unwrap();
    let k2 = node_static_key(&SEED, SVC_A).unwrap();
    assert_eq!(k1, k2);
    assert_ne!(k1, [0; 32]);
    // V2 public pin for this fixture, computed independently with Python cryptography.
    assert_eq!(x25519_pubkey(&k1), [
        0x44, 0x3f, 0x89, 0xd9, 0x4f, 0x55, 0x6a, 0xe8, 0x5b, 0x25, 0x86, 0xfe, 0x17, 0x90, 0x1e, 0x67,
        0x97, 0xe5, 0x48, 0xd3, 0x1d, 0x1b, 0x65, 0xd0, 0x80, 0x7f, 0x49, 0x96, 0x9b, 0x5f, 0xf0, 0x2d,
    ]);
}

#[test]
fn another_service_gives_another_key_and_another_public_key() {
    let a = node_static_key(&SEED, SVC_A).unwrap();
    let b = node_static_key(&SEED, SVC_B).unwrap();
    assert_ne!(a, b);
    assert_ne!(x25519_pubkey(&a), x25519_pubkey(&b));
    // One changed byte of the name is another identity.
    assert_ne!(node_static_key(&SEED, b"RPCSRV.ELG").unwrap(), a);
}

#[test]
fn another_seed_gives_another_key() {
    let mut other = SEED;
    other[0] ^= 1;
    assert_ne!(node_static_key(&SEED, SVC_A).unwrap(), node_static_key(&other, SVC_A).unwrap());
}

#[test]
fn the_key_is_hkdf_of_the_seed_salted_by_the_name() {
    let mut want = [0u8; 32];
    assert!(hkdf::hkdf(SVC_A, &SEED, LINK_KEY_INFO, &mut want));
    assert_eq!(node_static_key(&SEED, SVC_A).unwrap(), want);
}

#[test]
fn the_key_carries_neither_the_seed_nor_the_name() {
    let k = node_static_key(&SEED, SVC_A).unwrap();
    assert_ne!(k, SEED);
    assert!(!k.windows(SVC_A.len()).any(|w| w == SVC_A));
    // Not the PRK either: the seed the kernel keeps cannot be read off the key.
    assert_ne!(k, hkdf::extract(SVC_A, &SEED));
    assert!(!k.windows(8).any(|w| SEED.windows(8).any(|s| s == w)));
}

#[test]
fn no_seed_or_no_name_is_no_identity() {
    assert_eq!(node_static_key(&[0; 32], SVC_A), None, "no seed provisioned");
    assert_eq!(node_static_key(&SEED, b""), None, "an unnamed image shares no key");
    assert_eq!(node_static_key(&[0; 32], b""), None);
}
