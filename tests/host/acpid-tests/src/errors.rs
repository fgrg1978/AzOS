// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the service asks the firmware for the kernel: whose the errors of PCI Express are.

use crate::asm::{device, dword, field, join, method, named, pkg, region};
use crate::machine::{service, Acpid};
use azos_devif::acpi_answers::{Page, WORDS};
use std::sync::atomic::AtomicU32;

/// PNP0A08.
const ROOT: u32 = 0x080A_D041;
/// 33DB4D5B-1FF7-401C-9657-7441C03DD766 as ToUUID makes it.
const UUID: [u8; 16] = *b"\x5B\x4D\xDB\x33\xF7\x1F\x1C\x40\x96\x57\x74\x41\xC0\x3D\xD7\x66";
const EVERYTHING: u8 = 0x1F;

/// `_OSC` that offers `mask`, says `errors`, and stores the control asked for in `taken` when it is no question.
fn osc(mask: u8, errors: u8, taken: &[u8; 4]) -> Vec<u8> {
    let uuid = pkg(&[0x11], &join(&[&[0x0A, 16], &UUID]));
    // If (LNot (And (CDW1, One))) { Store (CDW3, taken) }
    let handed = pkg(&[0xA0], &join(&[&[0x92, 0x7B], b"CDW1", &[1, 0], &[0x70], b"CDW3", taken]));
    let ours = join(&[
        &handed, &[0x7B], b"CDW3", &[0x0A, mask], b"CDW3", &[0x7D], b"CDW1", &[0x0A, errors], b"CDW1",
    ]);
    method(b"_OSC", 4, &join(&[
        &[0x8A, 0x6B, 0], b"CDW1", &[0x8A, 0x6B, 0x0A, 8], b"CDW3",
        &pkg(&[0xA0], &join(&[&[0x93, 0x68], &uuid, &ours])),
        &[0xA4, 0x6B],
    ]))
}

fn root(name: &[u8; 4], bus: u8, inside: &[u8]) -> Vec<u8> {
    device(name, &join(&[&named(b"_HID", &dword(ROOT)), &named(b"_BBN", &[0x0A, bus]), inside]))
}

fn machine(roots: &[&[u8]]) -> Acpid {
    let cells = join(&[&region(b"NVS_", 0, 0x7F00_0000, 0x10), &field(b"NVS_", 1, &[(Some(b"CELA"), 8), (Some(b"CELB"), 8)])]);
    let sb = pkg(&[0x10], &join(&[b"\\_SB_", &join(roots)]));
    service(&join(&[&cells, &sb])).unwrap().0
}

fn told(s: &mut Acpid) -> Vec<(u8, bool)> {
    let mut all = Vec::new();
    s.take_errors(|bus, given| all.push((bus, given)));
    all
}

/// Only the errors and what they are switched on in are taken, and nothing from a bridge that does not offer both.
///
/// **Mutation.** `acpid-osc-takes-part`, `acpid-osc-unasked`.
#[test]
fn firmware_gives_all_or_nothing() {
    let mut s = machine(&[&root(b"PCI0", 0, &osc(EVERYTHING, 0, b"CELA")), &root(b"PCI1", 0x80, &osc(0x17, 0, b"CELB"))]);
    assert_eq!(told(&mut s), [(0, true), (0x80, false)]);
    assert_eq!(s.fw.hw.memory[0][..2], [0x18, 0], "no hot-plug, no power events; and the second was only asked");
}

/// **Mutation.** `acpid-osc-errors-ignored`.
#[test]
fn unclear_answer_is_no() {
    let fails = method(b"_OSC", 4, &[0xA4, 0x0A, 0x18]);
    let mut s = machine(&[
        &root(b"PCI0", 0, &osc(EVERYTHING, 1 << 1, b"CELA")),
        &root(b"PCI1", 0x20, &fails),
        &root(b"PCI2", 0x40, &[]),
    ]);
    assert_eq!(told(&mut s), [(0, false), (0x20, false), (0x40, false)], "a failure, an answer that is no buffer, no method");
}

/// By its `_HID` or its `_CID`, each a number or a text.
#[test]
fn bridges_go_by_either_id() {
    let conventional = dword(0x030A_D041);
    let bridge = |name: &[u8; 4], bus: u8, ids: &[u8]| device(name, &join(&[ids, &named(b"_BBN", &[0x0A, bus]), &osc(EVERYTHING, 0, b"CELA")]));
    let mut s = machine(&[
        &bridge(b"PCI0", 1, &named(b"_HID", b"\x0DPNP0A08\0")),
        &bridge(b"PCI1", 2, &join(&[&named(b"_HID", b"\x0DACPI0099\0"), &named(b"_CID", &conventional)])),
        &bridge(b"PCI2", 3, &named(b"_CID", &pkg(&[0x12], &join(&[&[2], b"\x0DLONGERTHAN8\0", &conventional])))),
        &bridge(b"BAT0", 4, &named(b"_HID", b"\x0DPNP0C0A\0")),
    ]);
    assert_eq!(told(&mut s), [(1, true), (2, true), (3, true)]);
}

/// Of another segment, or absent: the kernel drives no function there, so nothing is said of it.
///
/// **Mutation.** `acpid-osc-any-segment`.
#[test]
fn only_bridges_that_are_there() {
    let far = join(&[&named(b"_SEG", &[0x0A, 1]), &osc(EVERYTHING, 0, b"CELA")]);
    let gone = join(&[&method(b"_STA", 0, &[0xA4, 0]), &osc(EVERYTHING, 0, b"CELB")]);
    let mut s = machine(&[&root(b"PCI0", 0x10, &far), &root(b"PCI1", 0x20, &gone)]);
    assert!(told(&mut s).is_empty());
    assert_eq!(s.fw.hw.memory[0][..2], [0, 0]);
}

/// **Mutation.** `acpi-answers-no-is-yes`.
#[test]
fn answers_cross_the_page() {
    let words = [const { AtomicU32::new(0) }; WORDS];
    let page = Page::over(&words);
    assert!(!page.errors_asked() && !page.finished());
    page.ask_errors();
    page.answer_errors(0, true);
    page.answer_errors(0x80, false);
    assert!(page.errors_asked() && !page.finished());
    page.finish();
    assert!(page.finished());
    assert_eq!((page.errors_given(0), page.errors_given(0x80), page.errors_given(1)), (Some(true), Some(false), None));
}
