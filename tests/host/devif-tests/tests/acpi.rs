// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use azos_devif::acpi::{name, read_only, Device, Held, Notice, Piece, ARGS, KIND_BUFFER, PIECE_WORDS, READ_ONLY};
use azos_devif::acpi_tables::{self, Config, Events, Offer, Tables, CONFIGS_MAX};
use azos_devif::{AcpiIdl, ACPI_ID, IFACES};
use azos_idl::{MsgDesc, Reader, Wire, Writer};

fn over_the_wire<T: Wire>(v: &T) -> T {
    let mut d = MsgDesc::default();
    let mut w = Writer::new(&mut d);
    v.put(&mut w);
    w.finish();
    let mut r = Reader::new(&d);
    let back = T::get(&mut r);
    r.finish().expect("every word was there");
    back
}

/// **Mutation.** Give `read` the number of `eval`, or drop `physical` from `eval`: red.
#[test]
fn acpi_ops_are_fixed() {
    let ops: Vec<_> = AcpiIdl::OPS.iter().map(|o| (o.op, o.name)).collect();
    assert_eq!(ops, [(1, "next"), (2, "read"), (3, "eval"), (4, "piece"), (5, "notice")]);
    assert_eq!(AcpiIdl::ID, ACPI_ID);
    let eval = AcpiIdl::OPS[2];
    assert!(eval.at_most_once() && eval.physical(), "a method may act on the machine");
    assert!(AcpiIdl::OPS.iter().all(|o| o.op == 3 || o.effect_class() == azos_idl::EFFECT_SAFE));
    assert_eq!(eval.req_words as usize, 1 + 3 + ARGS);
}

/// **Mutation.** Put `_PS3` (it powers the device down) in `READ_ONLY`: red.
#[test]
fn only_reports_are_read() {
    assert!(READ_ONLY.iter().all(|n| name(n).is_some_and(read_only)));
    for acts in ["_PS0", "_PS3", "_SRS", "_DIS", "_DSM", "_DSW", "_OFF", "_ON", "_RST", "_EJ0", "_BTP", "_WAK", "_PTS"] {
        assert!(!read_only(name(acts).unwrap()), "{acts}");
    }
}

#[test]
fn acpi_names_are_ascii_words() {
    assert_eq!(name("_BST"), Some(u64::from_le_bytes(*b"_BST\0\0\0\0")));
    assert_eq!(name("ACPI0010"), Some(u64::from_le_bytes(*b"ACPI0010")));
    assert_eq!([name(""), name("ACPI00100"), name("A B"), name("\u{e9}")], [None; 4]);
}

#[test]
fn acpi_values_cross_the_wire() {
    let d = Device { index: 7, status: 0xf, hid: name("PNP0C0A").unwrap(), adr: 0x1f_0003, parent: 2 };
    assert_eq!(over_the_wire(&d), d);
    let p = Piece { kind: KIND_BUFFER, len: 40, w: [1, 2, 3, u64::MAX] };
    assert_eq!(p.w.len(), PIECE_WORDS);
    assert_eq!(over_the_wire(&p), p);
    let h = Held { result: 9, pieces: 640 };
    assert_eq!(over_the_wire(&h), h);
    let n = Notice { seq: 1, device: 7, code: 0x80 };
    assert_eq!(over_the_wire(&n), n);
}

/// The kernel never hosts it: firmware code runs outside it.
#[test]
fn acpi_has_no_kernel_host() {
    assert!(IFACES.iter().all(|i| i.id != ACPI_ID && i.name != "acpi"));
}

#[test]
fn acpi_tables_come_back() {
    let tables: [&[u8]; 3] = [b"DSDT-thirteen", b"unread", b"SSDT"];
    let sizes = tables.map(<[u8]>::len);
    let mut out = vec![0u8; acpi_tables::bytes(sizes.into_iter())];
    let events = Events { first: 0x620, half: 8, line: 255 };
    let windows = [(0x7F00_0000, 0x3000), (0x1_0000_0000, 0x1000)];
    let fill = |i: usize, to: &mut [u8]| {
        to.copy_from_slice(tables[i]);
        i != 1
    };
    let configs = [Config { handle: 9, devfn: 0xf8 }, Config { handle: u32::MAX, devfn: 0xff }];
    let offer = Offer { events, nvs: (7, &windows), configs: &configs };
    acpi_tables::write(&mut out, offer, &sizes, 2, fill).expect("it is its own size");
    let t = Tables::open(&out).unwrap();
    assert_eq!(t.tables().collect::<Vec<_>>(), [tables[0], tables[2]], "one that could not be read is left out");
    assert_eq!((t.windows().collect::<Vec<_>>(), t.events(), t.nvs_handle(), t.missing()), (windows.to_vec(), events, 7, 3));
    assert_eq!(t.configs().collect::<Vec<_>>(), configs);
    let many = [Config::default(); CONFIGS_MAX + 1];
    assert!(acpi_tables::write(&mut out, Offer { configs: &many, ..offer }, &sizes, 0, |_, _| true).is_none());
    out.pop();
    assert!(acpi_tables::write(&mut out, offer, &sizes, 0, |_, _| true).is_none());
    assert!(Tables::open(&vec![0u8; 4096]).is_none() && Tables::open(&out[..64]).is_none());
}

/// The right to act is asked for beside the call right, and the server's own grant is no caller's.
#[test]
fn acpi_eval_is_a_badge() {
    use azos_abi::cap::CapPerms;
    use azos_devif::acpi::{grant_badge, EVAL_BADGE};
    assert_eq!(grant_badge(CapPerms::WRITE.bits()), None);
    assert_eq!(grant_badge(CapPerms::WRITE.union(CapPerms::EXEC).bits()), Some(EVAL_BADGE));
    assert_eq!(grant_badge(CapPerms::READ.bits()), None);
}
