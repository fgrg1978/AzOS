// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a function reports as errors, from the register layout of the PCI Express specification.

use super::*;
use azos_pci::aer::{self, judge, Report, Severity};

const AT: Bdf = Bdf::new(0, 3, 0);
/// Data Link Protocol Error, Completion Timeout, Unsupported Request; Bad TLP.
const LINK: u32 = 1 << 4;
const TIMEOUT: u32 = 1 << 14;
const UNSUPPORTED: u32 = 1 << 20;
const BAD_TLP: u32 = 1 << 6;

/// A function with PCI Express at 0x40 and the error capability second in the extended list, at 0x140.
fn function() -> FakeBus {
    let mut f = FakeFunction::new();
    f.set_header(0x1af4, 0x1041);
    f.set_cap_list(0x40);
    f.write_u32(0x40, 0x10);
    f.write_u32(0x48, 0x0001_2810);
    f.write_u32(0x100, 0x140 << 20 | 1 << 16 | 0x000d);
    f.write_u32(0x140, 1 << 16 | 0x0001);
    f.write_u32(0x14c, LINK);
    f.write_u32(0x148, UNSUPPORTED);
    let mut bus = FakeBus::new();
    bus.put(3, f);
    bus
}

/// The severity register says which are fatal, and a masked error is none.
///
/// **Mutation.** `aer-severity-inverted`, `aer-mask-ignored`.
#[test]
fn severity_comes_from_registers() {
    let clean = (0, 0);
    let report = |severity, uncorrectable, corrected| Some(Report { severity, uncorrectable, corrected });
    assert_eq!(judge((LINK | TIMEOUT, 0, LINK), clean), report(Severity::Fatal, LINK | TIMEOUT, 0));
    assert_eq!(judge((TIMEOUT, 0, LINK), (BAD_TLP, 0)), report(Severity::NonFatal, TIMEOUT, BAD_TLP));
    assert_eq!(judge((UNSUPPORTED, UNSUPPORTED, LINK), (BAD_TLP, 0)), report(Severity::Corrected, 0, BAD_TLP));
    assert_eq!(judge((UNSUPPORTED, UNSUPPORTED, UNSUPPORTED), (BAD_TLP, BAD_TLP)), None);
    assert_eq!(judge((0, 0, u32::MAX), clean), None);
}

#[test]
fn error_capability_is_found() {
    let bus = function();
    assert_eq!(aer::find(&bus, AT), Some(0x140));
    let mut plain = FakeFunction::new();
    plain.set_header(0x1af4, 0x1041);
    let mut bus = FakeBus::new();
    bus.put(3, plain);
    assert_eq!(aer::find(&bus, AT), None);
}

/// Reports are turned on without touching the other controls, and the status bits that clear when written 1 are not written.
#[test]
fn arming_keeps_other_controls() {
    let mut bus = function();
    aer::arm(&mut bus, AT, 0x140);
    assert_eq!(bus.read32(AT, 0x48), 0x281f);
    assert_eq!((bus.read32(AT, 0x144), bus.read32(AT, 0x150)), (u32::MAX, u32::MAX), "every bit written to clear it");
}

/// What was read is what is cleared, and a function that is gone reports nothing.
#[test]
fn taken_report_is_cleared() {
    let mut bus = function();
    assert_eq!(aer::take(&mut bus, AT, 0x140), None);
    bus.write32(AT, 0x144, TIMEOUT);
    let r = aer::take(&mut bus, AT, 0x140);
    assert_eq!(r, Some(Report { severity: Severity::NonFatal, uncorrectable: TIMEOUT, corrected: 0 }));
    assert_eq!(bus.read32(AT, 0x144), TIMEOUT, "the same bits written back: this memory keeps them, a function clears them");
    assert_eq!(aer::take(&mut FakeBus::new(), AT, 0x140), None);
}

const PORT: Bdf = Bdf::new(0, 4, 0);
const ROOT_CONTROL: u16 = 0x5c;
const BRIDGE_CONTROL: u16 = 0x3c;
const ROOT_COMMAND: u16 = 0x16c;
const ROOT_STATUS: u16 = 0x170;
const SOURCE: u16 = 0x174;

/// A root port, or another function when `kind` is not 4, with PCI Express at 0x40 and the error capability at 0x140.
fn port(kind: u32) -> FakeBus {
    let mut f = FakeFunction::new();
    f.set_header(0x1b36, 0x000c);
    f.set_cap_list(0x40);
    f.write_u32(0x40, kind << 20 | 2 << 16 | 0x10);
    f.write_u32(0x100, 0x140 << 20 | 1 << 16 | 0x000d);
    f.write_u32(0x140, 2 << 16 | 0x0001);
    let mut bus = FakeBus::new();
    bus.put(4, f);
    bus
}

/// Only a root port has the registers that say who reported.
///
/// **Mutation.** `aer-every-port-is-root`.
#[test]
fn root_port_is_found() {
    assert_eq!(aer::find_root(&port(4), PORT), Some(0x140));
    assert_eq!(aer::find_root(&port(6), PORT), None, "a downstream port of a switch");
    assert_eq!(aer::find_root(&port(0), PORT), None, "an endpoint");
}

/// **Mutation.** `aer-firmware-port-taken`.
#[test]
fn platform_port_is_known() {
    let mut bus = port(4);
    assert!(!aer::platform_hears(&bus, PORT));
    bus.write32(PORT, ROOT_CONTROL, 1 << 1);
    assert!(aer::platform_hears(&bus, PORT));
    bus.write32(PORT, ROOT_CONTROL, 1 << 3);
    assert!(!aer::platform_hears(&bus, PORT), "the power event interrupt is no error");
}

/// Errors the firmware gave raise nothing on the board any more; the port's other interrupts stay.
///
/// **Mutation.** `aer-platform-still-hears`.
#[test]
fn given_port_quiets_the_board() {
    let mut bus = port(4);
    bus.write32(PORT, ROOT_CONTROL, 0b1_1111);
    aer::quiet_platform(&mut bus, PORT);
    assert_eq!(bus.read32(PORT, ROOT_CONTROL), 0b1_1000);
    assert_eq!(aer::source_kind(&bus, PORT), azos_pci::hest::Kind::RootPort);
    assert_eq!(aer::source_kind(&port(7), PORT), azos_pci::hest::Kind::Bridge);
    assert_eq!(aer::source_kind(&port(0), PORT), azos_pci::hest::Kind::Endpoint);
}

/// The other bits of the bridge's control and its interrupt line stay.
///
/// **Mutation.** `aer-bridge-keeps-errors`.
#[test]
fn bridge_passes_errors_up() {
    let mut bus = port(4);
    bus.write32(PORT, BRIDGE_CONTROL, 0x0010_010b);
    aer::pass_errors_up(&mut bus, PORT);
    assert_eq!(bus.read32(PORT, BRIDGE_CONTROL), 0x0012_010b);
}

/// Every kind of error interrupts, what came before is forgotten, and a port that would send a message nobody gave it is not armed.
///
/// **Mutation.** `aer-root-sends-any-message`, `aer-root-never-armed`.
// covers: CONFIG_PCIE_ERRORS test
#[test]
fn root_port_is_armed() {
    let mut bus = port(4);
    assert!(aer::arm_root(&mut bus, PORT, 0x140));
    assert_eq!((bus.read32(PORT, ROOT_COMMAND), bus.read32(PORT, ROOT_STATUS)), (0x7, 0x7f));
    let mut bus = port(4);
    bus.write32(PORT, ROOT_STATUS, 1 << 27);
    assert!(!aer::arm_root(&mut bus, PORT, 0x140));
    assert_eq!(bus.read32(PORT, ROOT_COMMAND), 0);
}

/// The low half of the source register names who sent the corrected error, the high half who sent the other.
///
/// **Mutation.** `aer-source-halves-swapped`, `aer-root-fatal-missed`, `aer-several-ignored`.
#[test]
fn root_port_says_who() {
    let mut bus = port(4);
    let mut told = |status: u32, source: u32| {
        bus.write32(PORT, ROOT_STATUS, status);
        bus.write32(PORT, SOURCE, source);
        aer::take_root(&mut bus, PORT, 0x140)
    };
    assert_eq!(told(0, 0x0200_0100), None);
    assert_eq!(told(u32::MAX, 0), None, "the port is gone");
    let r = told(1 << 0, 0x0200_0100).expect("a corrected error");
    assert_eq!((r.corrected, r.uncorrectable, r.several), (Some(0x100), None, false));
    assert!(r.asks(0x100) && !r.asks(0x200));
    let r = told(1 << 2 | 1 << 5, 0x0200_0100).expect("a non-fatal error");
    assert_eq!((r.corrected, r.uncorrectable), (None, Some((0x200, Severity::NonFatal))));
    assert!(r.asks(0x200) && !r.asks(0x100));
    let r = told(1 << 2 | 1 << 4 | 1 << 6, 0x0200_0000).expect("a fatal error");
    assert_eq!(r.uncorrectable, Some((0x200, Severity::Fatal)));
    let r = told(1 << 2 | 1 << 3, 0x0200_0000).expect("two errors");
    assert!(r.several && r.asks(0x300), "the second sender is not kept, so everyone is asked");
}
