// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What AML means.

use crate::asm::{device, dword, field, join, method, named, pkg, region, table};
use crate::machine::{at, loaded, run, Bench, Did};
use azos_aml::{eisa_name, space, Error, Id, Kind, Object};

const L0: u8 = 0x60;
const L1: u8 = 0x61;
const A0: u8 = 0x68;

fn int(n: u64) -> Result<Object, Error> {
    Ok(Object::Integer(n))
}

#[test]
fn devices_and_their_objects() {
    let battery = device(b"BAT0", &join(&[
        &named(b"_HID", &dword(0x0A0C_D041)),
        &method(b"_STA", 0, &[0xA4, 0x0A, 0x1F]),
        &named(b"_UID", b"\x0DB0\0"),
    ]));
    let t = table(b"DSDT", 2, &pkg(&[0x10], &join(&[b"\\_SB_", &battery])));
    let mut m = Bench::new();
    let mut ns = loaded(&t, &mut m).unwrap();
    let dev = at(&ns, &[b"_SB_", b"BAT0"]);
    assert_eq!((ns.kind(dev), ns.name(dev), ns.name(ns.parent(dev))), (Some(Kind::Device), *b"BAT0", *b"_SB_"));
    let Ok(Object::Integer(hid)) = ns.evaluate(at(&ns, &[b"_SB_", b"BAT0", b"_HID"]), &[], &mut m) else { panic!("no _HID") };
    assert_eq!(&eisa_name(hid as u32), b"PNP0C0A");
    let sta = at(&ns, &[b"_SB_", b"BAT0", b"_STA"]);
    assert_eq!(ns.kind(sta), Some(Kind::Method { args: 0 }));
    assert_eq!(ns.evaluate(sta, &[], &mut m), int(0x1F));
    assert_eq!(ns.evaluate(sta, &[1], &mut m), Err(Error::OutOfRange), "one argument too many");
    let uid = at(&ns, &[b"_SB_", b"BAT0", b"_UID"]);
    assert_eq!(ns.evaluate(uid, &[], &mut m), Ok(Object::String(b"B0".to_vec())));
}

#[test]
fn loops_and_locals() {
    // While (Local1 < Arg0) { Local1++; Local0 = Local0 + Local1 } Return (Local0)
    let body = join(&[
        &[0x70, 0x00, L0, 0x70, 0x00, L1],
        &pkg(&[0xA2], &[0x95, L1, A0, 0x75, L1, 0x72, L0, L1, L0]),
        &[0xA4, L0],
    ]);
    assert_eq!(run(&method(b"SUM_", 1, &body), b"SUM_", &[10], &mut Bench::new()), int(55));
}

#[test]
fn if_else_picks_one() {
    // If (Arg0) { Return (1) } Else { Return (2) }
    let body = join(&[&pkg(&[0xA0], &[A0, 0xA4, 0x01]), &pkg(&[0xA1], &[0xA4, 0x0A, 2])]);
    let m = method(b"PICK", 1, &body);
    assert_eq!(run(&m, b"PICK", &[7], &mut Bench::new()), int(1));
    assert_eq!(run(&m, b"PICK", &[0], &mut Bench::new()), int(2));
}

/// A revision 1 DSDT has 32-bit integers.
#[test]
fn integer_width_follows_dsdt() {
    let body = method(b"ALL_", 0, &[0xA4, 0x80, 0x00, 0x00]);
    for (revision, ones) in [(1, u64::from(u32::MAX)), (2, u64::MAX)] {
        let t = table(b"DSDT", revision, &body);
        let mut m = Bench::new();
        let mut ns = loaded(&t, &mut m).unwrap();
        let id = at(&ns, &[b"ALL_"]);
        assert_eq!(ns.evaluate(id, &[], &mut m), int(ones));
    }
}

/// A 3-bit field at bit 2 of the second byte of an I/O region. A write keeps the other bits.
/// **Mutation.** Write only the field's bits: red.
#[test]
fn field_write_keeps_neighbours() {
    let aml = join(&[
        &region(b"PRT_", space::SYSTEM_IO, 0x40, 2),
        &field(b"PRT_", 0x01, &[(None, 10), (Some(b"MODE"), 3)]),
        &method(b"SET_", 1, &[0x70, A0, b'M', b'O', b'D', b'E', 0xA4, b'M', b'O', b'D', b'E']),
    ]);
    let mut m = Bench::new();
    m.cells[0x41] = 0b1110_0011;
    assert_eq!(run(&aml, b"SET_", &[0b101], &mut m), int(0b101));
    assert_eq!(m.cells[0x41], 0b1111_0111);
    let one = |did| (space::SYSTEM_IO, 0x41u64, 1u8) == did;
    assert!(m.did.iter().all(|d| match *d {
        Did::Read { space, at, bytes } | Did::Wrote { space, at, bytes, .. } => one((space, at, bytes)),
    }), "{:?}", m.did);
}

/// A field of 16 bits across two byte units, and one as wide as a buffer.
#[test]
fn field_spans_units() {
    let aml = join(&[
        &region(b"MEM_", space::SYSTEM_MEMORY, 0x10, 0x20),
        &field(b"MEM_", 0x01, &[(None, 4), (Some(b"MID_"), 16)]),
        &pkg(&[0x5B, 0x81], &join(&[b"MEM_", &[0x03], b"WIDE", &[0x40, 0x08]])),
    ]);
    let mut m = Bench::new();
    m.cells[0x10..0x14].copy_from_slice(&[0x5A, 0x34, 0xC2, 0xFF]);
    assert_eq!(run(&aml, b"MID_", &[], &mut m), int(0x2345));
    m.did.clear();
    let Ok(Object::Buffer(wide)) = run(&aml, b"WIDE", &[], &mut m) else { panic!("128 bits are a buffer") };
    assert_eq!((wide.len(), &wide[..4]), (16, &m.cells[0x10..0x14]));
    assert_eq!(m.did[0], Did::Read { space: 0, at: 0x10, bytes: 4 }, "the access size the field asks for");
}

/// Offset in `IDX_`, value in `DAT_`: the CMOS way.
#[test]
fn index_field_selects_first() {
    let aml = join(&[
        &region(b"CMOS", space::SYSTEM_IO, 0x70, 2),
        &field(b"CMOS", 0x01, &[(Some(b"IDX_"), 8), (Some(b"DAT_"), 8)]),
        &pkg(&[0x5B, 0x86], &join(&[b"IDX_", b"DAT_", &[0x01], &[0x00, 0x20], b"HOUR", &[8]])),
    ]);
    let mut m = Bench::new();
    m.cells[0x71] = 0x17;
    assert_eq!(run(&aml, b"HOUR", &[], &mut m), int(0x17));
    assert_eq!(m.did, [
        Did::Wrote { space: 1, at: 0x70, bytes: 1, value: 4 },
        Did::Read { space: 1, at: 0x71, bytes: 1 },
    ]);
}

/// A local is a copy; `Index` of a named package is the package itself.
#[test]
fn index_reaches_the_object() {
    let list = named(b"LIST", &pkg(&[0x12], &[2, 0x0A, 5, 0x0A, 6]));
    let through = |object: &[u8]| {
        // Local0 = LIST; object[0] = 9; Return (DerefOf (LIST[0]))
        let body = join(&[
            &[0x70], b"LIST", &[L0],
            &[0x70, 0x0A, 9, 0x88], object, &[0x00, 0x00],
            &[0xA4, 0x83, 0x88], b"LIST", &[0x00, 0x00],
        ]);
        run(&join(&[&list, &method(b"SET_", 0, &body)]), b"SET_", &[], &mut Bench::new())
    };
    assert_eq!(through(&[L0]), int(5));
    assert_eq!(through(b"LIST"), int(9));
}

/// `_PRT` names link devices declared further on.
/// **Mutation.** Refuse the unknown name: red.
#[test]
fn package_names_a_later_device() {
    let aml = join(&[
        &named(b"_PRT", &pkg(&[0x12], &join(&[&[1], &pkg(&[0x12], &join(&[&[2], &[0x0A, 3], b"LNKA"]))]))),
        &device(b"LNKA", &[]),
    ]);
    let t = table(b"DSDT", 2, &aml);
    let mut m = Bench::new();
    let mut ns = loaded(&t, &mut m).unwrap();
    let (prt, link) = (at(&ns, &[b"_PRT"]), at(&ns, &[b"LNKA"]));
    let route = Object::Package(vec![Object::Integer(3), Object::Node(link)]);
    assert_eq!(ns.evaluate(prt, &[], &mut m), Ok(Object::Package(vec![route])));
}

/// A `Notify` reaches nobody, and the method goes on after it.
#[test]
fn notify_reads_its_operands() {
    let told = |operands: &[u8]| {
        let body = join(&[&[0x86], operands]);
        run(&join(&[&device(b"PWRB", &[]), &method(b"_L02", 0, &body)]), b"_L02", &[], &mut Bench::new())
    };
    assert_eq!(told(b"PWRB\x0A\x80\xA4\x0A\x07"), int(7));
    assert!(told(b"PWRB").is_err(), "no code");
    assert!(told(b"\x01\x0A\x80").is_err(), "no device");
}

/// Names made by a method end with it: a second call makes them again, and the namespace does not grow.
#[test]
fn method_names_are_its_own() {
    let body = join(&[&named(b"TMP_", &[A0]), &[0xA4], b"TMP_"]);
    let t = table(b"DSDT", 2, &method(b"ECHO", 1, &body));
    let mut m = Bench::new();
    let mut ns = loaded(&t, &mut m).unwrap();
    let (echo, before) = (at(&ns, &[b"ECHO"]), ns.nodes().count());
    for n in 1..4 {
        assert_eq!(ns.evaluate(echo, &[n], &mut m), int(n));
    }
    assert_eq!(ns.nodes().count(), before);
}

#[test]
fn bits_of_a_buffer() {
    // Name (BUF_, Buffer (4) {}) CreateWordField (BUF_, 1, WRD_) Method: WRD_ = 0xBEEF; Return (BUF_)
    let aml = join(&[
        &named(b"BUF_", &pkg(&[0x11], &[0x0A, 4])),
        &join(&[&[0x8B], b"BUF_", &[0x01], b"WRD_"]),
        &method(b"PUT_", 0, &join(&[&[0x70, 0x0B, 0xEF, 0xBE], b"WRD_", &[0xA4], b"BUF_"])),
    ]);
    assert_eq!(run(&aml, b"PUT_", &[], &mut Bench::new()), Ok(Object::Buffer(vec![0, 0xEF, 0xBE, 0])));
}

#[test]
fn osi_asks_the_machine() {
    let ask = |name: &[u8]| {
        let body = join(&[&[0xA4], b"_OSI", &[0x0D], name, &[0]]);
        run(&method(b"ASK_", 0, &body), b"ASK_", &[], &mut Bench::new())
    };
    assert_eq!(ask(b"Windows 2015"), int(u64::MAX));
    assert_eq!(ask(b"Linux"), int(0));
}

#[test]
fn text_and_numbers_convert() {
    let give = |term: &[u8]| run(&method(b"GIVE", 0, &join(&[&[0xA4], term])), b"GIVE", &[], &mut Bench::new());
    assert_eq!(give(b"\x99\x0D0x1F\0\0"), int(0x1F), "ToInteger of hexadecimal text");
    assert_eq!(give(b"\x99\x0D31\0\0"), int(31), "and of decimal text");
    assert_eq!(give(b"\x72\x0D1F\0\x01\0"), int(0x20), "an operand converts from hexadecimal");
    assert_eq!(give(b"\x73\x0DAB\0\x0DC\0\0"), Ok(Object::String(b"ABC".to_vec())));
    assert_eq!(give(b"\x98\x0A\x2A\0"), Ok(Object::String(b"0x2A".to_vec())));
}

#[test]
fn root_starts_with_its_scopes() {
    let ns = azos_aml::Namespace::new(azos_aml::Limits::SERVICE);
    assert_eq!(ns.kind(Id::ROOT), Some(Kind::Scope));
    for name in [b"_GPE", b"_SB_", b"_TZ_", b"_PR_"] {
        assert_eq!(ns.child(Id::ROOT, *name).and_then(|id| ns.kind(id)), Some(Kind::Scope));
    }
}
