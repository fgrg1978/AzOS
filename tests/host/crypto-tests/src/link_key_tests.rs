// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Companion-link key record. The kernel installs a key only from a valid record: a raw key, a torn write, or filesystem data is refused.
//! Reference bytes are what `tools/sign/companion_pin_provision.py` writes for the key 01..20.

use azos_crypto::secure_channel::{
    is_link_key_made_here, link_key_made_here, link_key_record_decode, link_key_waiting, LinkKeyFault, LINK_KEY_RECORD_BYTES, PSK_BYTES,
};

/// `tools/sign/companion_pin_provision.py`'s record for the key 01 02 .. 20.
const REFERENCE: &str =
    "4b4c4e4b010102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f200701978c";

fn key() -> [u8; PSK_BYTES] {
    core::array::from_fn(|i| i as u8 + 1)
}

/// Reference record at the front of a 512-byte sector. `fill` is whatever the writer left in the rest.
fn sector(fill: u8) -> [u8; 512] {
    let rec: Vec<u8> = (0..REFERENCE.len()).step_by(2)
        .map(|i| u8::from_str_radix(&REFERENCE[i..i + 2], 16).unwrap()).collect();
    assert_eq!(rec.len(), LINK_KEY_RECORD_BYTES);
    let mut s = [fill; 512];
    s[..LINK_KEY_RECORD_BYTES].copy_from_slice(&rec);
    s
}

#[test]
fn the_tools_record_decodes_to_its_key() {
    assert_eq!(link_key_record_decode(&sector(0)), Ok(key()));
    assert_eq!(link_key_record_decode(&sector(0xA5)), Ok(key()),
        "only the record's own bytes count, not the rest of the sector");
}

#[test]
fn an_unprovisioned_sector_is_absent() {
    assert_eq!(link_key_record_decode(&[0u8; 512]), Err(LinkKeyFault::Absent));
}

/// A raw 32-byte key, random bytes, or filesystem data in the sector is refused.
#[test]
fn raw_or_foreign_bytes_are_not_a_key() {
    let mut raw = [0u8; 512];
    raw[..PSK_BYTES].copy_from_slice(&key());
    assert_eq!(link_key_record_decode(&raw), Err(LinkKeyFault::Malformed), "a raw key");
    let mut fs: [u8; 512] = core::array::from_fn(|i| (i * 7 + 3) as u8);
    fs[510] = 0x55;
    fs[511] = 0xAA;
    assert_eq!(link_key_record_decode(&fs), Err(LinkKeyFault::Malformed), "filesystem data");
}

#[test]
fn a_damaged_record_is_refused() {
    let flip = |at: usize| {
        let mut s = sector(0);
        s[at] ^= 0x01;
        link_key_record_decode(&s)
    };
    assert_eq!(flip(0), Err(LinkKeyFault::Malformed), "magic");
    assert_eq!(flip(4), Err(LinkKeyFault::Malformed), "version");
    assert_eq!(flip(5 + 17), Err(LinkKeyFault::Malformed), "a key bit");
    assert_eq!(flip(LINK_KEY_RECORD_BYTES - 1), Err(LinkKeyFault::Malformed), "the tag");
    // Torn write: the first half landed, the rest of the sector is erased.
    let mut torn = sector(0);
    torn[LINK_KEY_RECORD_BYTES / 2..].fill(0);
    assert_eq!(link_key_record_decode(&torn), Err(LinkKeyFault::Malformed), "a torn write");
    assert_eq!(link_key_record_decode(&sector(0)[..LINK_KEY_RECORD_BYTES - 1]),
        Err(LinkKeyFault::Malformed), "a short buffer");
}

/// The kernel DH oracle and the in-process static produce identical IK messages.
#[test]
fn a_handshake_from_the_derived_statics_is_the_handshake_from_the_key() {
    use azos_crypto::noise::StaticDh;
    use azos_crypto::secure_channel::Initiator;
    use azos_crypto::x25519::{x25519_checked, x25519_pubkey};
    struct Oracle([u8; 32]);
    impl StaticDh for Oracle {
        fn public(&self) -> [u8; 32] {
            x25519_pubkey(&self.0)
        }
        fn dh(&self, peer: &[u8; 32]) -> Option<[u8; 32]> {
            x25519_checked(&self.0, peer)
        }
    }
    let eph = [7u8; 32];
    let sk = azos_crypto::board_seed::derive(&key(), azos_crypto::board_seed::Use::RobotStatic).unwrap();
    let pinned = [9u8; 32];
    let mut a = Initiator::with_statics(&sk, &pinned).unwrap();
    let mut c = Initiator::with_dh(Oracle(sk), &pinned).unwrap();
    let (mut oa, mut oc) = ([0u8; 512], [0u8; 512]);
    let na = a.step(None, &eph, &mut oa).unwrap();
    let nc = c.step(None, &eph, &mut oc).unwrap();
    assert_eq!(oa[..na], oc[..nc]);
}

/// The installer's mark is no key, and a key the machine made says so. The host tool's does not.
#[test]
fn waiting_record_is_no_key() {
    assert_eq!(link_key_record_decode(&link_key_waiting()), Err(LinkKeyFault::Waiting));
    let mut torn = link_key_waiting();
    torn[LINK_KEY_RECORD_BYTES - 1] ^= 1;
    assert_eq!(link_key_record_decode(&torn), Err(LinkKeyFault::Malformed));
    let own = link_key_made_here(&key());
    assert_eq!(link_key_record_decode(&own), Ok(key()));
    assert!(is_link_key_made_here(&own) && !is_link_key_made_here(&sector(0)) && !is_link_key_made_here(&link_key_waiting()));
    assert_eq!(link_key_record_decode(&link_key_made_here(&[0; PSK_BYTES])), Err(LinkKeyFault::Malformed));
}

#[test]
fn first_user_code_groups() {
    use azos_crypto::keystore::first_user_code_text;
    assert_eq!(&first_user_code_text(0), b"0000-0000-0000");
    assert_eq!(&first_user_code_text((1 << 60) - 1), b"ZZZZ-ZZZZ-ZZZZ");
    assert_eq!(&first_user_code_text(1 << 55 | 10 << 35 | 31), b"1000-A000-000Z");
}
