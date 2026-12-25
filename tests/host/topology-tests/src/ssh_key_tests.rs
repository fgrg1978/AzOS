// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The SSH key of the user a device made for itself (`azos_topology::ssh_key`).

use azos_crypto::ed25519::public_from_seed;
use azos_topology::adopted::Adopted;
use azos_topology::first_user;
use azos_topology::ssh_key::{into_sector, of_sector, SshKey, AT, LEN, NONE};

const SEAL: [u8; 32] = [7; 32];
const DEVICE: [u8; 16] = [9; 16];

fn alice() -> SshKey {
    SshKey::of(5, &public_from_seed(&[1; 32])).unwrap()
}

/// Mutant `ssh-key-unsealed`.
#[test]
fn changed_ssh_record_opens_nothing() {
    let rec = alice().seal(3, &DEVICE, &SEAL);
    assert_eq!(SshKey::open(&rec, 3, &DEVICE, &SEAL), Some(alice()));
    assert_eq!(SshKey::open(&NONE, 3, &DEVICE, &SEAL), None, "no key");
    for at in 0..LEN {
        let mut bad = rec;
        bad[at] ^= 1;
        assert_eq!(SshKey::open(&bad, 3, &DEVICE, &SEAL), None, "byte {at}");
    }
}

/// **A record of an earlier change, or of a later one that was cut, is no key.**
///
/// Mutant `ssh-key-old-copy`.
#[test]
fn old_ssh_record_opens_nothing() {
    let rec = alice().seal(3, &DEVICE, &SEAL);
    for now in [0, 2, 4, u64::MAX] {
        assert_eq!(SshKey::open(&rec, now, &DEVICE, &SEAL), None, "change {now}");
    }
}

/// Mutant `sealed-for-any-device`.
#[test]
fn other_device_opens_no_key() {
    let rec = alice().seal(3, &DEVICE, &SEAL);
    assert_eq!(SshKey::open(&rec, 3, &[8; 16], &SEAL), None, "the same root under another device id");
    assert_eq!(SshKey::open(&rec, 3, &DEVICE, &[6; 32]), None, "another board's root");
}

/// Mutant `ssh-key-weak`.
#[test]
fn small_order_key_refused() {
    let one = core::array::from_fn(|i| u8::from(i == 0));
    for weak in [[0; 32], one] {
        assert_eq!(SshKey::of(5, &weak), None, "{weak:?}");
    }
    assert_eq!(SshKey::of(0, alice().key()), None, "nobody has a key");
}

#[test]
fn records_beside_it_stay() {
    let mut s = [0xEE; 512];
    first_user::into_sector(&mut s, &first_user::nobody(&SEAL));
    Adopted::of(Some(b"a=1\n"), None).seal(&mut s, &DEVICE, &SEAL);
    let before = s;
    into_sector(&mut s, &alice().seal(3, &DEVICE, &SEAL));
    assert_eq!(SshKey::open(&of_sector(&s), 3, &DEVICE, &SEAL), Some(alice()));
    assert_eq!((&s[..AT], &s[AT + LEN..]), (&before[..AT], &before[AT + LEN..]));
}
