// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `azos_crng`: the ChaCha20 block against RFC 8439, and the slot's key erasure and subkey wipe.

use azos_crng::chacha::block;
use azos_crng::slot::Miss;
use azos_crng::{Slot, Subkey, KEY_BYTES};
use std::mem::ManuallyDrop;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

/// RFC 8439 2.3.2.
#[test]
fn crng_rfc8439_2_3_2() {
    let key: Vec<u8> = (0..32).collect();
    let nonce = hex("000000090000004a00000000");
    let want = hex(
        "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e\
         d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e",
    );
    assert_eq!(block(key.as_slice().try_into().unwrap(), 1, nonce.as_slice().try_into().unwrap()).to_vec(), want);
}

/// RFC 8439 A.1, test vectors 1 and 2: the all-zero key and nonce, counters 0 and 1.
#[test]
fn crng_rfc8439_a1() {
    let (key, nonce) = ([0u8; 32], [0u8; 12]);
    assert_eq!(
        block(&key, 0, &nonce).to_vec(),
        hex(
            "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7\
             da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586"
        )
    );
    assert_eq!(
        block(&key, 1, &nonce).to_vec(),
        hex(
            "9f07e7be5551387a98ba977c732d080dcb0f29a048e3656912c6533e32ee7aed\
             29b721769ce64e43d57133b074d839d531ed1f28510afb45ace10a1f4b794d6f"
        )
    );
}

fn keyed(gen: u64, key_byte: u8) -> Slot {
    let s = Slot::new();
    assert!(s.install(&[key_byte; KEY_BYTES], gen));
    s
}

#[test]
fn unkeyed_or_stale_slot_refuses() {
    let s = Slot::new();
    assert!(!s.is_live() && s.generation().is_none());
    assert_eq!(s.subkey(0).err(), Some(Miss::Stale));
    let s = keyed(3, 7);
    assert_eq!(s.generation(), Some(3));
    assert_eq!(s.subkey(4).err(), Some(Miss::Stale), "another generation");
    assert!(s.subkey(3).is_ok());
}

#[test]
fn high_half_generations_differ() {
    let s = keyed(1 << 32, 7);
    assert_eq!(s.generation(), Some(1 << 32));
    assert_eq!(s.subkey(0).err(), Some(Miss::Stale), "the low half alone is not the generation");
    assert_eq!(s.subkey(1).err(), Some(Miss::Stale));
    assert!(s.subkey(1 << 32).is_ok());
    assert!(s.restamp(u64::MAX) && s.generation() == Some(u64::MAX));
}

fn subkey_bytes(s: &Slot, gen: u64) -> [u8; 64] {
    let mut out = [0u8; 64];
    s.subkey(gen).unwrap().expand(&mut out);
    out
}

/// **Canary** (`canary-key-kept`): a draw replaces the slot key, so two draws are not the same stream.
#[test]
fn draw_erases_its_source_key() {
    let s = keyed(1, 9);
    let (a, b) = (subkey_bytes(&s, 1), subkey_bytes(&s, 1));
    assert_ne!(a, b);
    let t = keyed(1, 9);
    assert_eq!(subkey_bytes(&t, 1), a, "same key, same first draw");
    assert_eq!(subkey_bytes(&t, 1), b, "and the same chain");
}

/// **Canary** (`canary-subkey-kept`): the expanded subkey does not stay in the caller's memory.
/// Reads the bytes of a dropped value, which Miri rightly refuses: host runs only.
#[cfg(not(miri))]
#[test]
fn a_dropped_subkey_is_wiped() {
    let mut sub = ManuallyDrop::new(Subkey::from_bytes([0xa5; KEY_BYTES]));
    // SAFETY: dropped once; the bytes stay allocated in `sub`, and every one of them is initialised.
    let bytes = unsafe {
        ManuallyDrop::drop(&mut sub);
        core::slice::from_raw_parts(&*sub as *const Subkey as *const u8, KEY_BYTES)
    };
    assert_eq!(bytes, [0u8; KEY_BYTES]);
}

#[test]
fn subkey_any_length_one_stream() {
    let key = [3u8; KEY_BYTES];
    let (mut long, mut short) = ([0u8; 200], [0u8; 70]);
    Subkey::from_bytes(key).expand(&mut long);
    Subkey::from_bytes(key).expand(&mut short);
    assert_eq!(long[..70], short);
    assert_ne!(long[..64], long[64..128], "blocks differ");
    let mut other = [0u8; 70];
    Subkey::from_bytes([4u8; KEY_BYTES]).expand(&mut other);
    assert_ne!(other, short);
}

#[test]
fn a_wiped_slot_serves_nothing() {
    let s = keyed(1, 5);
    assert!(s.wipe());
    assert!(!s.is_live());
    assert_eq!(s.subkey(1).err(), Some(Miss::Stale));
}
