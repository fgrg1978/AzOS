// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The start of the devices, and the events.

use crate::asm::{device, dword, field, join, method, named, pkg, region, table};
use crate::events::{acknowledge, told, Looked};
use crate::machine::{service, with_tables, Acpid, Block, GPE};

fn sb(body: &[u8]) -> Vec<u8> {
    pkg(&[0x10], &join(&[b"\\_SB_", body]))
}

fn gpe(body: &[u8]) -> Vec<u8> {
    pkg(&[0x10], &join(&[b"\\_GPE", body]))
}

/// Notify (`device`, `code`).
fn notify(device: &[u8], code: u8) -> Vec<u8> {
    join(&[&[0x86], device, &[0x0A, code]])
}

/// Store (`value`, `field`) in the byte field `name`.
fn store(value: u8, name: &[u8; 4]) -> Vec<u8> {
    join(&[&[0x70, 0x0A, value], name])
}

/// The first bytes of the first window.
fn cells() -> Vec<u8> {
    join(&[&region(b"NVS_", 0, 0x7F00_0000, 0x10), &field(b"NVS_", 1, &[(Some(b"CELA"), 8), (Some(b"CELB"), 8), (Some(b"CELC"), 8)])])
}

/// Which function a region of configuration space reads is where its device hangs: from the root bridge of bus 0, by its `_ADR`.
#[test]
fn config_follows_the_device() {
    let root = |name: &[u8; 4], bus: u8, inside: &[u8]| {
        device(name, &join(&[&named(b"_HID", &dword(0x080A_D041)), &named(b"_BBN", &[0x0A, bus]), inside]))
    };
    // `_INI` puts what it read in `cell`.
    let reads = |cell: &[u8; 4]| {
        join(&[&named(b"_ADR", &dword(0x1F_0000)), &region(b"CFG_", 2, 0x60, 4), &field(b"CFG_", 1, &[(Some(b"PIRA"), 8)]),
               &method(b"_INI", 0, &join(&[&[0x70], b"PIRA", cell]))])
    };
    let below = device(b"BRG_", &join(&[&named(b"_ADR", &dword(0x0002_0001)), &device(b"DEEP", &reads(b"CELC"))]));
    let body = sb(&join(&[
        &root(b"PCI0", 0, &join(&[&device(b"ISA_", &reads(b"CELA")), &below])),
        &root(b"PCI1", 0x80, &device(b"FAR_", &reads(b"CELB"))),
    ]));
    let (s, did) = service(&join(&[&cells(), &body])).unwrap();
    assert_eq!(s.fw.hw.memory[0][0], 0x01, "page 0, offset 0x60, one byte: the field is a byte wide");
    assert_eq!(s.fw.hw.memory[0][1..3], [0, 0], "another root's bus, and a bus behind a bridge");
    assert_eq!((did.failed, s.fw.refused), (2, 2));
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
    let dsdt = table(b"DSDT", 2, &join(&[&cells(), &sb(&device(b"DEV0", &[]))]));
    let mut bad = table(b"SSDT", 2, &[]);
    bad[9] ^= 1;
    let good = table(b"SSDT", 2, &sb(&device(b"DEV1", &method(b"_INI", 0, &store(1, b"CELA")))));
    let (s, did) = with_tables(vec![dsdt.clone(), bad.clone(), good]).unwrap();
    assert_eq!((did.tables, did.tables_refused), (2, 1));
    assert_eq!(s.fw.hw.memory[0][0], 1, "the second device is there");
    assert!(with_tables(vec![bad, dsdt]).is_err(), "without its DSDT there is no machine");
}

/// A button on a level event, `_L01`; an edge event, `_E0A`; an event that wakes, `_L02`; and names that are no events.
fn with_events() -> (Acpid, Block) {
    let button = device(b"PWRB", &named(b"_HID", &dword(0x0C0C_D041)));
    let wakes = device(b"LAN0", &named(b"_PRW", &pkg(&[0x12], &[2, 0x0A, 2, 0x0A, 3])));
    let methods = join(&[
        &method(b"_L01", 0, &join(&[&notify(b"\\\x2E_SB_PWRB", 0x80), &store(7, b"CELB")])),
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
fn fired_event_runs_its_method() {
    let (mut s, block) = with_events();
    {
        let mut b = block.0.borrow_mut();
        b.status = [0x02, 0x00];
        b.enable[0] = 0;
    }
    assert_eq!(s.fired(), Looked { served: 1, lost: 0 });
    assert_eq!(s.fw.hw.memory[0][..2], [0, 7], "its own method, to the end");
    assert_eq!((block.0.borrow().status[0], block.0.borrow().enable), (0, [0x02, 0x04]));
    block.0.borrow_mut().status = [0x00, 0x04];
    assert_eq!(s.fired(), Looked { served: 1, lost: 0 });
    assert_eq!(s.fw.hw.memory[0][0], 5, "the edge event ran too");
}

#[test]
fn served_count_is_told_sparsely() {
    let (mut s, _block) = with_events();
    assert_eq!(s.fired(), Looked::default(), "nothing fired");
    let said: Vec<u32> = (0..100).filter(|&n| told(n, n + 1)).map(|n| n + 1).collect();
    assert_eq!(said, [1, 2, 4, 8, 16, 32, 64]);
    assert!(told(0, 3) && !told(5, 5) && !told(0, 0) && !told(u32::MAX, u32::MAX));
}

/// The kernel takes the binding's handle and refuses the line's own (`seed_cannot_ack` of irq-tests holds that side).
#[test]
fn line_takes_its_bindings_handle() {
    const LINE: u32 = 1;
    const BINDING: u32 = 2;
    let kernel = |of: u32| move |h: u32| if h == of { Ok(()) } else { Err(h) };
    assert_eq!(acknowledge(Some(BINDING), LINE, kernel(BINDING)), Ok(()));
    assert_eq!(acknowledge(None, LINE, kernel(LINE)), Ok(()), "a binding that answered none");
    assert_eq!(acknowledge(None, LINE, kernel(BINDING)), Err(LINE), "a refusal is handed on");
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
    assert_eq!(s.fired(), Looked { served: 1, lost: 1 });
    assert_eq!(block.0.borrow().enable, [0x10, 0]);
    assert!(s.fw.hw.written.is_empty(), "the SMI port is nobody's");
}
