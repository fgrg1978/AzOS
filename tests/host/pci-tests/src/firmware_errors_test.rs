// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Whose the errors of PCI Express are, by the firmware's table (HEST), its answer and the registers.

use super::*;
use azos_pci::aer::{is_ours, Answer};
use azos_pci::groups::root_bus;
use azos_pci::hest::{firmware_first, Kind};

const PORT: Bdf = Bdf::new(0, 0x1c, 0);
const NIC: Bdf = Bdf::new(2, 0, 1);

/// A source of `len` bytes. `at` are its bytes that are not 0.
fn source(kind: u8, len: usize, at: &[(usize, u8)]) -> Vec<u8> {
    let mut s = vec![0; len];
    s[0] = kind;
    at.iter().for_each(|&(i, b)| s[i] = b);
    s
}

fn hest(sources: &[Vec<u8>]) -> Vec<u8> {
    let mut t = vec![0; 36];
    t.extend((sources.len() as u32).to_le_bytes());
    t.extend(sources.concat());
    t
}

/// Machine checks and generic sources come first, as firmware writes them: their lengths lead to the entries that count.
///
/// **Mutation.** `hest-banks-not-counted`, `hest-global-ignored`, `hest-any-entry-is-first`.
#[test]
fn table_names_what_firmware_takes() {
    let before = [source(0, 40 + 2 * 28, &[(32, 2)]), source(1, 48 + 28, &[(44, 1)]), source(2, 20, &[]), source(9, 64, &[]), source(10, 92, &[])];
    let ends = |last: Vec<u8>| hest(&[before.as_slice(), &[last]].concat());
    let named = ends(source(6, 48, &[(6, 1), (20, 0x1c)]));
    assert!(firmware_first(&named, Kind::RootPort, PORT));
    assert!(!firmware_first(&named, Kind::RootPort, Bdf::new(0, 0x1c, 1)));
    assert!(!firmware_first(&named, Kind::Endpoint, PORT), "of another kind");
    let every = ends(source(7, 44, &[(6, 0b11)]));
    assert!(firmware_first(&every, Kind::Endpoint, NIC) && !firmware_first(&every, Kind::RootPort, PORT));
    let listed = ends(source(6, 48, &[(6, 0b10), (20, 0x1c)]));
    assert!(!firmware_first(&listed, Kind::RootPort, PORT), "a source the kernel is told of, not one taken from it");
    let far = ends(source(7, 44, &[(6, 1), (16, 2), (17, 1), (22, 1)]));
    assert!(!firmware_first(&far, Kind::Endpoint, NIC), "segment 1");
}

/// **Mutation.** `hest-cut-table-trusted`.
#[test]
fn cut_table_says_yes() {
    let whole = hest(&[source(6, 48, &[(6, 0)]), source(7, 44, &[])]);
    assert!(!firmware_first(&whole, Kind::RootPort, PORT));
    assert!(firmware_first(&whole[..whole.len() - 1], Kind::RootPort, PORT));
    assert!(firmware_first(&hest(&[source(12, 200, &[])]), Kind::RootPort, PORT), "a kind nobody defined has no known length");
    assert!(firmware_first(&[], Kind::RootPort, PORT), "a table that was not read");
}

/// What the firmware takes first stays its own whatever it answers; without an answer the registers decide.
///
/// **Mutation.** `aer-kept-is-taken`, `aer-first-is-asked`.
#[test]
fn answer_decides_before_registers() {
    let table = [
        ((Answer::Given, false, true), true),
        ((Answer::Given, false, false), true),
        ((Answer::Given, true, false), false),
        ((Answer::Kept, false, false), false),
        ((Answer::None, false, true), false),
        ((Answer::None, false, false), true),
        ((Answer::None, true, false), false),
    ];
    for ((answer, first, hears), ours) in table {
        assert_eq!(is_ours(answer, first, hears), ours, "{answer:?} first={first} hears={hears}");
    }
}

/// Up through a switch to where the root bridge starts. A bridge whose numbers lead back is no bridge above.
///
/// **Mutation.** `pci-root-bus-one-step`.
#[test]
fn root_bus_tops_every_bridge() {
    let bridges = [(0x80, (0x81, 0x90)), (0x81, (0x82, 0x90)), (0x82, (0x83, 0x83)), (0, (1, 4)), (9, (5, 9))];
    let root = |bus| root_bus(bus, bridges.iter().copied());
    assert_eq!([0x83, 0x90, 0x80, 3, 0, 9].map(root), [0x80, 0x80, 0x80, 0, 0, 9]);
}
