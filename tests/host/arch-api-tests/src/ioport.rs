// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The x86_64 TSS bitmap cache trusts the key of a thread's open port set.

use azos_arch_api::ioport::{GrantFull, PortGrant, PortSet, RANGES};
use azos_arch_api::IoPorts;

const T: u32 = 7;

#[test]
fn a_new_grant_is_empty() {
    let g = PortGrant::new();
    let mut out = [(0, 0); RANGES];
    assert_eq!(g.key(), 0);
    assert_eq!(g.ranges(&mut out), 0);
}

/// A CPU holding key K's bitmap must not mistake another set for it.
#[test]
fn each_change_takes_a_fresh_key() {
    let a = PortGrant::new();
    let b = PortGrant::new();
    assert_eq!(a.add(0x42, 0x43, T), Ok(true));
    let k1 = a.key();
    assert_ne!(k1, 0);
    assert_eq!(b.add(0x42, 0x43, T), Ok(true));
    assert_ne!(b.key(), k1, "the same ranges in another thread: another key");
    if RANGES > 1 {
        assert_eq!(a.add(0x61, 0x61, T), Ok(true));
        assert_ne!(a.key(), k1);
    } else {
        assert_eq!(a.add(0x61, 0x61, T), Err(GrantFull::Full));
        assert_eq!(a.key(), k1, "a refused add keeps the key");
    }
    let k2 = a.key();
    a.clear();
    assert_eq!(a.key(), 0);
    assert_eq!(a.add(0x42, 0x43, T), Ok(true));
    assert!(a.key() != k1 && a.key() != k2, "a cleared slot never reuses a key");
}

#[test]
fn a_covered_range_keeps_the_key() {
    let g = PortGrant::new();
    assert_eq!(g.add(0x40, 0x43, T), Ok(true));
    let k = g.key();
    assert_eq!(g.add(0x42, 0x43, T), Ok(false));
    assert_eq!(g.add(0x40, 0x43, T), Ok(false));
    assert_eq!(g.key(), k);
    let mut out = [(0, 0); RANGES];
    assert_eq!(g.ranges(&mut out), 1);
    assert_eq!(out[0], (0x40, 0x43));
}

#[test]
fn full_at_ranges() {
    let g = PortGrant::new();
    for i in 0..RANGES as u16 {
        assert_eq!(g.add(i * 8, i * 8, T), Ok(true));
    }
    let k = g.key();
    assert_eq!(g.add(0x400, 0x400, T), Err(GrantFull::Full));
    assert_eq!(g.key(), k, "a refused add changes nothing");
    let mut out = [(0, 0); RANGES];
    assert_eq!(g.ranges(&mut out), RANGES);
}

#[test]
fn the_default_loads_nothing() {
    struct NoPorts;
    impl IoPorts for NoPorts {}
    let g = PortGrant::new();
    g.add(1, 2, T).unwrap();
    let key = g.key();
    NoPorts.io_ports_load(0, &g);
    let mut out = [(0, 0); RANGES];
    assert_eq!((g.key(), g.ranges(&mut out), out[0]), (key, 1, (1, 2)), "loading reads the grant, it never changes it");
}

/// **Canary.** Dropping the key update in `remove_within` leaves the old bitmap showing the closed range.
#[test]
fn a_revoked_range_closes_under_a_new_key() {
    let g = PortGrant::new();
    assert_eq!(g.add(0x42, 0x43, T), Ok(true));
    if RANGES > 1 {
        assert_eq!(g.add(0x61, 0x61, T), Ok(true));
    } else {
        assert_eq!(g.add(0x61, 0x61, T), Err(GrantFull::Full));
    }
    let k = g.key();
    assert!(!g.remove_within(T, 0x44, 0x60), "nothing inside: nothing closes");
    assert!(!g.remove_within(T, 0x42, 0x42), "a range only partly inside stays");
    assert_eq!(g.key(), k, "nothing closed, the key stays");
    if RANGES > 1 {
        assert!(g.remove_within(T, 0x61, 0x61));
        assert!(g.key() != k && g.key() != 0, "a smaller set, a fresh key");
        let mut out = [(0, 0); RANGES];
        assert_eq!(g.ranges(&mut out), 1);
        assert_eq!(out[0], (0x42, 0x43), "the range outside stays");
    } else {
        assert!(!g.remove_within(T, 0x61, 0x61), "the refused range was never held");
        assert_eq!(g.key(), k);
    }
    assert!(g.remove_within(T, 0x40, 0x43), "a range inside a wider revoked one closes");
    assert_eq!(g.key(), 0, "nothing open: key 0, the CPU shows no port");
    let mut out = [(0, 0); RANGES];
    assert_eq!(g.ranges(&mut out), 0);
}

#[test]
fn another_tables_revocation_closes_nothing() {
    let g = PortGrant::new();
    assert_eq!(g.add(0x80, 0x80, T), Ok(true));
    let k = g.key();
    assert!(!g.remove_within(T + 1, 0, 0xFFFF));
    assert_eq!(g.key(), k);
    assert!(g.remove_within(T, 0, 0xFFFF), "positive control");
    g.clear();
    assert!(!g.remove_within(T, 0, 0xFFFF), "a cleared set belongs to no table");
}

/// **Canary.** `first_in` checking only the range's first port misses COM1 found from 0x3F0.
#[test]
fn the_port_set_finds_the_first_kernel_port_of_a_range() {
    let k: PortSet<32> = PortSet::new();
    k.insert(0x3F8, 0x3FF);
    k.insert(0x40, 0x40);
    assert_eq!(k.first_in(0x3F0, 0x3FF), Some(0x3F8));
    assert_eq!(k.first_in(0x3FC, 0x3FC), Some(0x3FC));
    assert_eq!(k.first_in(0x40, 0x43), Some(0x40));
    assert_eq!(k.first_in(0x42, 0x43), None, "the speaker's channel and the mode register");
    assert_eq!(k.first_in(0x61, 0x61), None);
    k.insert(0xCF8, 0xCFF);
    assert_eq!(k.first_in(0, 0xFFFF), Some(0x40));
    assert_eq!(k.first_in(0x400, 0xFFFF), None, "past 1024 ports: not kept (a grant past `PORTS` is refused by `ioport_resolve`)");
}

#[test]
fn a_range_from_a_second_table_is_revoked_with_its_own_table_only() {
    let g = PortGrant::new();
    assert_eq!(g.add(0x40, 0x43, T), Ok(true));
    if RANGES < 2 {
        assert_eq!(g.add(0x80, 0x80, T + 1), Err(GrantFull::Full));
        assert!(!g.remove_within(T + 1, 0, 0xFFFF), "the refused range is held under no table");
        assert!(g.remove_within(T, 0, 0xFFFF));
        return;
    }
    assert_eq!(g.add(0x80, 0x80, T + 1), Ok(true));
    assert!(g.remove_within(T, 0, 0xFFFF), "the first table's range closes");
    let mut out = [(0, 0); RANGES];
    assert_eq!(g.ranges(&mut out), 1);
    assert_eq!(out[0], (0x80, 0x80), "the other table's range stays");
    assert!(!g.remove_within(T, 0, 0xFFFF));
    assert!(g.remove_within(T + 1, 0, 0xFFFF), "and closes under its own table");
    assert_eq!(g.key(), 0);
}
