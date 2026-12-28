// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The station address of an interface that brings none.

use azos_crypto::board_seed::{derive, Use};
use azos_crypto::nic_mac::{fallback_mac, station, usb_place, Source, USB_AT_MAX};

const SLOT: &[u8] = b"pci:\x00\x08";

fn key(seed: u8) -> [u8; 32] {
    derive(&core::array::from_fn(|i| seed + i as u8), Use::NicMac).unwrap()
}

fn no_draw(_: &mut [u8; 6]) -> bool {
    panic!("a board with a seed draws nothing")
}

/// Known answer for the seed 01..20: a changed label or construction gives every board another address.
#[test]
fn label_nic_mac_is_pinned() {
    assert_eq!(fallback_mac(&key(1), SLOT), [0x2a, 0x53, 0xd1, 0x96, 0x61, 0x74]);
}

// covers: CONFIG_NET_MAC_DEVICE test
#[test]
fn two_boards_two_macs() {
    let of = |seed| station(Some(&key(seed)), SLOT, no_draw).unwrap();
    assert_eq!(of(1), of(1), "the same at every boot");
    assert_eq!(of(1).0, Source::BoardSeed);
    assert_ne!(of(1).1, of(2).1);
}

#[test]
fn two_interfaces_two_macs() {
    assert_ne!(fallback_mac(&key(1), SLOT), fallback_mac(&key(1), b"pci:\x00\x10"));
}

/// Every value of the first octet, by the drawn address, and a run of derived ones.
#[test]
fn fallback_mac_is_local_unicast() {
    let fine = |mac: [u8; 6]| mac[0] & 0x03 == 0x02;
    for b in 0..=255 {
        let drawn = |m: &mut [u8; 6]| { *m = [b; 6]; true };
        let (_, mac) = station(None, SLOT, drawn).unwrap();
        assert!(fine(mac), "{b:#x} gave {mac:x?}");
        assert_eq!((mac[0] & 0xFC, mac[1]), (b & 0xFC, b));
        assert!(fine(fallback_mac(&key(1), &[b])));
    }
}

#[test]
fn no_seed_draws_each_boot() {
    let boot = |n: u8| station(None, SLOT, |m| { *m = [n; 6]; true }).unwrap();
    assert_eq!(boot(4).0, Source::Random);
    assert_ne!(boot(4).1, boot(8).1);
}

#[test]
fn no_entropy_no_station() {
    assert_eq!(station(None, SLOT, |_| false), None);
}

/// Pinned: another address after an update is another machine to its router.
#[test]
fn usb_address_follows_port() {
    let of = |seed: u8, at: &[u8], port, route| usb_place(at, port, route).map(|(p, n)| fallback_mac(&key(seed), &p[..n]));
    let at = b"mmio:0x3f980000";
    assert_eq!(of(1, at, 1, 1), Some([0xe2, 0x29, 0x71, 0xdc, 0x25, 0xb2]));
    let all = [of(1, at, 1, 1), of(1, at, 2, 1), of(1, at, 1, 0x11), of(1, b"mmio:0x3f980001", 1, 1), of(2, at, 1, 1)];
    for (i, m) in all.iter().enumerate() {
        assert!(m.is_some() && all[..i].iter().all(|o| o != m), "{i}: {all:?}");
    }
    assert!(of(1, &[b'a'; USB_AT_MAX], 1, 1).is_some());
    assert_eq!(of(1, &[b'a'; USB_AT_MAX + 1], 1, 1), None);
}
