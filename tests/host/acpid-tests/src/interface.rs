// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The namespace as a caller of `Acpi` sees it, and the events.

use crate::asm::{device, dword, field, join, method, named, pkg, region, table};
use crate::machine::{service, with_tables, Acpid, Block, GPE};
use azos_devif::acpi::{name, Device, Piece, EVAL_BADGE, HELD, KIND_BUFFER, KIND_DEVICE, KIND_END, KIND_INTEGER, KIND_PACKAGE};
use azos_devif::outcome::{BAD_ARGUMENT, DENIED, FAULT, NOT_READY, NO_RESOURCE};
use azos_devif::Acpi;

fn sb(body: &[u8]) -> Vec<u8> {
    pkg(&[0x10], &join(&[b"\\_SB_", body]))
}

fn gpe(body: &[u8]) -> Vec<u8> {
    pkg(&[0x10], &join(&[b"\\_GPE", body]))
}

/// `_HID` of a battery, PNP0C0A.
const BATTERY: u32 = 0x0A0C_D041;

fn word(text: &str) -> u64 {
    name(text).unwrap()
}

fn found(s: &mut Acpid, hid: &str) -> Device {
    let d = s.next(0, word(hid));
    assert!(d.is_ok(), "{hid}");
    d.value
}

fn pieces(s: &Acpid, result: u32) -> Vec<Piece> {
    (0..).map(|at| s.piece(result, at).value).take_while(|p| p.kind != KIND_END).collect()
}

/// Notify (`device`, `code`).
fn notify(device: &[u8], code: u8) -> Vec<u8> {
    join(&[&[0x86], device, &[0x0A, code]])
}

/// Store (`value`, `field`) in the byte field `name`.
fn store(value: u8, name: &[u8; 4]) -> Vec<u8> {
    join(&[&[0x70, 0x0A, value], name])
}

/// Bytes `A` and `B` of the first window.
fn cells() -> Vec<u8> {
    join(&[&region(b"NVS_", 0, 0x7F00_0000, 0x10), &field(b"NVS_", 1, &[(Some(b"CELA"), 8), (Some(b"CELB"), 8)])])
}

#[test]
fn devices_are_listed_with_their_ids() {
    let bridge = device(b"PCI0", &join(&[
        &named(b"_HID", b"\x0DACPI0099\0"),
        &named(b"_CID", &pkg(&[0x12], &join(&[&[2], &dword(0x030A_D041), b"\x0DLONGERTHAN8\0"]))),
        &device(b"ISA_", &named(b"_ADR", &dword(0x1F_0000))),
    ]));
    let battery = device(b"BAT0", &join(&[&named(b"_HID", &dword(BATTERY)), &method(b"_STA", 0, &[0xA4, 0x0A, 0x1F])]));
    let (mut s, did) = service(&sb(&join(&[&bridge, &battery]))).unwrap();
    assert_eq!((did.tables, did.failed), (1, 0));
    let mut seen = Vec::new();
    let mut after = 0;
    while let Some(d) = Some(s.next(after, 0)).filter(|d| d.is_ok()) {
        after = d.value.index;
        seen.push(d.value);
    }
    assert_eq!(seen.iter().map(|d| (d.hid, d.adr, d.status)).collect::<Vec<_>>(),
               [(word("ACPI0099"), 0, 0xF), (0, 0x1F_0000, 0xF), (word("PNP0C0A"), 0, 0x1F)]);
    assert_eq!((seen[0].parent, seen[1].parent, seen[2].parent), (0, seen[0].index, 0));
    assert_eq!(found(&mut s, "PNP0A03"), seen[0], "by a _CID");
    assert_eq!(s.next(seen[2].index, word("PNP0C0A")).code, NO_RESOURCE);
}

/// Which function a region of configuration space reads is where its device hangs: from the root bridge of bus 0, by its `_ADR`.
#[test]
fn config_follows_the_device() {
    let root = |name: &[u8; 4], bus: u8, inside: &[u8]| {
        device(name, &join(&[&named(b"_HID", &dword(0x080A_D041)), &named(b"_BBN", &[0x0A, bus]), inside]))
    };
    let reads = |hid: u32, adr: u32| {
        join(&[&named(b"_HID", &dword(hid)), &named(b"_ADR", &dword(adr)), &region(b"CFG_", 2, 0x60, 4), &field(b"CFG_", 1, &[(Some(b"PIRA"), 8)]),
               &method(b"_STR", 0, &[0xA4, b'P', b'I', b'R', b'A'])])
    };
    let below = device(b"BRG_", &join(&[&named(b"_ADR", &dword(0x0002_0001)), &device(b"DEEP", &reads(0x0300_D041, 0x1F_0000))]));
    let body = sb(&join(&[
        &root(b"PCI0", 0, &join(&[&device(b"ISA_", &reads(0x0100_D041, 0x1F_0000)), &below])),
        &root(b"PCI1", 0x80, &device(b"FAR_", &reads(0x0200_D041, 0x1F_0000))),
    ]));
    let (mut s, _) = service(&body).unwrap();
    s.may_eval = true;
    let mut read = |hid: &str| {
        let at = found(&mut s, hid).index;
        let held = s.eval(at, word("_STR"), 0, [0; 3]);
        held.is_ok().then(|| pieces(&s, held.value.result)[0].w[0])
    };
    assert_eq!(read("PNP0001"), Some(0x01), "page 0, offset 0x60, one byte: the field is a byte wide");
    assert_eq!((read("PNP0002"), read("PNP0003")), (None, None), "another root's bus, and a bus behind a bridge");
}

#[test]
fn reader_cannot_act() {
    let battery = device(b"BAT0", &join(&[
        &named(b"_HID", &dword(BATTERY)),
        &named(b"_BST", &pkg(&[0x12], &[2, 0x0A, 1, 0x0A, 80])),
        &method(b"_BTP", 1, &[0x70, 0x68, b'C', b'E', b'L', b'A']),
    ]));
    let (mut s, _) = service(&join(&[&cells(), &sb(&battery)])).unwrap();
    let bat = found(&mut s, "PNP0C0A").index;
    let held = s.read(bat, word("_BST"));
    assert!(held.is_ok());
    assert_eq!(pieces(&s, held.value.result).iter().map(|p| (p.kind, p.w[0])).collect::<Vec<_>>(),
               [(KIND_PACKAGE, 0), (KIND_INTEGER, 1), (KIND_INTEGER, 80)]);
    assert_eq!(held.value.pieces, 3);
    assert_eq!(s.read(bat, word("_BTP")).code, DENIED);
    assert_eq!(s.eval(bat, word("_BTP"), 1, [9, 0, 0]).code, DENIED);
    assert_eq!(s.fw.hw.memory[0][0], 0);
    s.may_eval = true;
    assert_eq!(EVAL_BADGE, 1);
    let done = s.eval(bat, word("_BTP"), 1, [9, 0, 0]);
    assert!(done.is_ok());
    assert_eq!(s.fw.hw.memory[0][0], 9);
    assert_eq!(s.eval(bat, word("_BTP"), 4, [0; 3]).code, BAD_ARGUMENT);
    assert_eq!(s.eval(bat, word("_BTP"), 0, [0; 3]).code, FAULT, "too few arguments");
    assert_eq!(s.eval(bat, word("_XXX"), 0, [0; 3]).code, NO_RESOURCE);
    s.may_eval = false;
    assert_eq!(s.piece(done.value.result, 0).code, DENIED, "a reader does not see what an actor asked");
}

#[test]
fn results_end_oldest_first() {
    let battery = device(b"BAT0", &join(&[&named(b"_HID", &dword(BATTERY)), &named(b"_STA", &[0x0A, 0xF])]));
    let (mut s, _) = service(&sb(&battery)).unwrap();
    let bat = found(&mut s, "PNP0C0A").index;
    let first = s.read(bat, word("_STA")).value.result;
    for _ in 1..HELD {
        assert!(s.read(bat, word("_STA")).is_ok());
    }
    assert!(s.piece(first, 0).is_ok());
    assert!(s.read(bat, word("_STA")).is_ok());
    assert_eq!(s.piece(first, 0).code, NO_RESOURCE);
}

/// `_PRT`: packages of a package, a buffer longer than a piece, and a reference to a device.
#[test]
fn nested_values_are_walked() {
    let bytes: Vec<u8> = (0..40).collect();
    let buffer = pkg(&[0x11], &join(&[&[0x0A, 40], &bytes]));
    let table = pkg(&[0x12], &join(&[&[3], &pkg(&[0x12], &join(&[&[2], &dword(0xFFFF), b"\\\x2E_SB_LNKA"])), &buffer, &[0x01]]));
    let body = join(&[&device(b"LNKA", &[]), &device(b"PCI0", &join(&[&named(b"_HID", &dword(0x030A_D041)), &named(b"_PRT", &table)]))]);
    let (mut s, _) = service(&sb(&body)).unwrap();
    let link = s.next(0, 0).value.index;
    let bus = found(&mut s, "PNP0A03").index;
    let held = s.read(bus, word("_PRT")).value;
    let got = pieces(&s, held.result);
    let shape: Vec<_> = got.iter().map(|p| (p.kind, p.len, p.w[0])).collect();
    assert_eq!(shape[..4], [(KIND_PACKAGE, 3, 0), (KIND_PACKAGE, 2, 0), (KIND_INTEGER, 8, 0xFFFF), (KIND_DEVICE, 0, link.into())]);
    assert_eq!(shape[4], (KIND_BUFFER, 40, 0x0706_0504_0302_0100));
    assert_eq!(got[5].w, [0x2726_2524_2322_2120, 0, 0, 0]);
    assert_eq!(shape[6], (KIND_INTEGER, 8, 1));
    assert_eq!(held.pieces as usize, got.len());
}

/// `_INI` runs where the device is, and not below one that is absent.
#[test]
fn absent_devices_are_not_started() {
    let here = device(b"HERE", &method(b"_INI", 0, &store(1, b"CELA")));
    let gone = device(b"GONE", &join(&[&named(b"_STA", &[0x00]), &device(b"SUB_", &method(b"_INI", 0, &store(1, b"CELB")))]));
    let (s, did) = service(&join(&[&cells(), &sb(&join(&[&here, &gone]))])).unwrap();
    assert_eq!((s.fw.hw.memory[0][0], s.fw.hw.memory[0][1], did.failed), (1, 0, 0));
}

#[test]
fn refused_ssdt_leaves_the_rest() {
    let dsdt = table(b"DSDT", 2, &sb(&device(b"DEV0", &[])));
    let mut bad = table(b"SSDT", 2, &[]);
    bad[9] ^= 1;
    let good = table(b"SSDT", 2, &sb(&device(b"DEV1", &[])));
    let (mut s, did) = with_tables(vec![dsdt.clone(), bad.clone(), good]).unwrap();
    assert_eq!((did.tables, did.tables_refused), (2, 1));
    let first = s.next(0, 0).value.index;
    assert!(s.next(first, 0).is_ok(), "the second device is there");
    assert!(with_tables(vec![bad, dsdt]).is_err(), "without its DSDT there is no machine");
}

/// A button on a level event, `_L01`; an edge event, `_E0A`; an event that wakes, `_L02`; and names that are no events.
fn with_events() -> (Acpid, Block) {
    let button = device(b"PWRB", &named(b"_HID", &dword(0x0C0C_D041)));
    let wakes = device(b"LAN0", &named(b"_PRW", &pkg(&[0x12], &[2, 0x0A, 2, 0x0A, 3])));
    let methods = join(&[
        &method(b"_L01", 0, &notify(b"\\\x2E_SB_PWRB", 0x80)),
        &method(b"_L02", 0, &notify(b"\\\x2E_SB_PWRB", 0x02)),
        &method(b"_E0A", 0, &store(5, b"CELA")),
        &method(b"_LXX", 0, &[]),
        &method(b"_L99", 0, &[]),
    ]);
    let (mut s, _) = service(&join(&[&cells(), &sb(&join(&[&button, &wakes])), &gpe(&methods)])).unwrap();
    let block = Block::default();
    block.0.borrow_mut().status = [0xFF, 0xFF];
    assert_eq!(s.take_events(block.clone(), GPE.0, GPE.1), 2);
    (s, block)
}

// covers: CONFIG_USERSPACE_ACPID test
#[test]
fn only_served_events_are_on() {
    let (_s, block) = with_events();
    let b = block.0.borrow();
    assert_eq!((b.enable, b.status), ([0x02, 0x04], [0, 0]), "nothing from before the start is served");
}

/// The kernel turned the register off; the service serves the event and turns it on again.
#[test]
fn fired_event_becomes_a_notice() {
    let (mut s, block) = with_events();
    assert_eq!(s.notice(0).code, NOT_READY);
    {
        let mut b = block.0.borrow_mut();
        b.status = [0x02, 0x00];
        b.enable[0] = 0;
    }
    assert_eq!(s.fired(), 0);
    let n = s.notice(0);
    let button = found(&mut s, "PNP0C0C").index;
    assert!(n.is_ok());
    assert_eq!((n.value.seq, n.value.device, n.value.code), (1, button, 0x80));
    assert_eq!(s.notice(1).code, NOT_READY);
    assert_eq!((block.0.borrow().status[0], block.0.borrow().enable), (0, [0x02, 0x04]));
    block.0.borrow_mut().status = [0x00, 0x04];
    assert_eq!(s.fired(), 0);
    assert_eq!(s.fw.hw.memory[0][0], 5, "the edge event ran too");
}

/// A method the budget or a refused access stops would be run for ever by its own event.
#[test]
fn failing_event_is_turned_off() {
    let bad = method(b"_L03", 0, &store(1, b"CMD_"));
    let port = join(&[&region(b"SMI_", 1, 0xB2, 1), &field(b"SMI_", 1, &[(Some(b"CMD_"), 8)])]);
    let good = method(b"_L04", 0, &[]);
    let (mut s, _) = service(&join(&[&port, &gpe(&join(&[&bad, &good]))])).unwrap();
    let block = Block::default();
    assert_eq!(s.take_events(block.clone(), GPE.0, GPE.1), 2);
    block.0.borrow_mut().status[0] = 0x18;
    assert_eq!(s.fired(), 1);
    assert_eq!(block.0.borrow().enable, [0x10, 0]);
    assert!(s.fw.hw.written.is_empty(), "the SMI port is nobody's");
}

#[test]
fn lost_notices_leave_a_gap() {
    let (mut s, block) = with_events();
    for _ in 0..40 {
        block.0.borrow_mut().status[0] = 0x02;
        s.fired();
    }
    assert_eq!(s.notice(0).value.seq, 9, "32 are kept of 40");
}
