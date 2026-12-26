// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which interfaces of a plugged device reach a class driver: the signed topology's `[usb.*]` rows, and what a build does with none.

use azos_usb::admit::{Admission, Reason, Row};
use azos_usb::class::{Match, CLASS_VIDEO};
use azos_usb::usbcore::Undriven;

use crate::devices::{config_desc, device_desc, iface, keyboard, stick, MockDev};
use crate::harness::Rig;

fn row(vid: Option<u16>, pid: Option<u16>, class: Option<u8>, allow: bool) -> Row {
    Row { port: None, vid, pid, class, allow, on: azos_usb::admit::On::Any, bulk_only: false }
}

fn admission(open: bool, rows: &[Row]) -> Admission {
    let mut a = Admission::with_default(open);
    for r in rows {
        a.push(*r);
    }
    a
}

/// A rig with the rows set, a driver for mass storage (0), one for vendor interfaces (1) and one for HID (2), and `dev` plugged in.
fn plugged(a: Admission, dev: crate::devices::DevRef) -> Rig {
    let mut rig = Rig::new();
    rig.usb.set_admission(a);
    rig.add_driver(Match::interface_class(8), true);
    rig.add_driver(Match::interface_class(0xff), true);
    rig.add_driver(Match::interface_class(3), true);
    rig.hw.attach_root(1, dev);
    rig.settle();
    rig
}

fn bound(rig: &Rig) -> [usize; 3] {
    [0, 1, 2].map(|i| rig.driver(i).attached.len())
}

/// The interfaces the console names as nobody's.
fn undriven(rig: &mut Rig) -> Vec<Undriven> {
    std::iter::from_fn(|| rig.usb.take_undriven()).collect()
}

/// An admitted interface no driver takes is told once, by ids and class. A refused one has its refusal, and a hub is the core's.
/// **Mutants** `usb-undriven-silent`, `usb-undriven-owned`, `usb-undriven-again`.
#[test]
fn undriven_interface_is_told_once() {
    let drivers = |accept: bool, a: Admission| {
        let mut rig = Rig::new();
        rig.usb.set_admission(a);
        rig.add_driver(Match::interface_class(8), true);
        rig.add_driver(Match::interface_class(0xff), accept);
        rig.hw.attach_root(1, stick());
        rig.settle();
        rig
    };
    let vendor = Undriven { root_port: 1, vid_pid: 0x0781_5567, triple: 0xff_01_01 };
    let mut rig = drivers(false, admission(true, &[]));
    assert_eq!(undriven(&mut rig), [vendor], "its driver would not have it");
    rig.settle();
    assert!(undriven(&mut rig).is_empty(), "told once");
    assert!(undriven(&mut drivers(true, admission(true, &[]))).is_empty());
    let only_storage = admission(false, &[row(Some(0x0781), Some(0x5567), Some(8), true)]);
    assert!(undriven(&mut drivers(false, only_storage)).is_empty(), "the rows refused it");
    let boot = include_str!("../../../../kernel/src/boot/usb.rs");
    assert!(boot.contains("                tell_events(k, st);\n                tell_undriven(k, st);\n"));
}

/// A camera's control interface goes with its streams, and with them it is nobody's. **Mutant** `usb-undriven-camera-control`.
#[test]
fn camera_control_is_not_undriven() {
    let told = |streams: bool| {
        let mut rig = Rig::new();
        rig.usb.set_admission(admission(true, &[]));
        if streams {
            rig.add_driver(Match { subclass: Some(2), ..Match::interface_class(CLASS_VIDEO) }, true);
        }
        let config = config_desc(1, &[iface(0, CLASS_VIDEO, 1, 0, vec![]), iface(1, CLASS_VIDEO, 2, 0, vec![])]);
        rig.hw.attach_root(1, MockDev::new(3, device_desc(0x0200, 0xef, 2, 1, 64, 0x046d, 0x0825, 0, 0), config).into_ref());
        rig.settle();
        undriven(&mut rig).iter().map(|u| u.triple).collect::<Vec<_>>()
    };
    assert!(told(true).is_empty());
    assert_eq!(told(false), [0x0e_01_00, 0x0e_02_00]);
}

#[test]
fn a_device_no_row_matches_binds_nothing_once_rows_exist() {
    let a = admission(true, &[row(Some(0x046d), None, Some(3), true)]);
    let rig = plugged(a, stick());
    assert_eq!(bound(&rig), [0, 0, 0]);
    assert_eq!(rig.usb.stats().refused, 2, "both interfaces");
    assert_eq!(rig.usb.devices().count(), 1, "the device itself is still enumerated");
}

#[test]
fn a_row_admits_the_interfaces_it_names_and_only_those() {
    let a = admission(false, &[row(Some(0x0781), Some(0x5567), Some(8), true)]);
    let rig = plugged(a, stick());
    assert_eq!(bound(&rig), [1, 0, 0]);
    assert_eq!(rig.usb.stats().refused, 1);
}

#[test]
fn a_keyboard_binds_only_when_a_row_admits_it() {
    let rig = plugged(admission(false, &[]), keyboard());
    assert_eq!(bound(&rig), [0, 0, 0], "no rows, closed build");
    let rig = plugged(admission(true, &[row(None, None, Some(8), true)]), keyboard());
    assert_eq!(bound(&rig), [0, 0, 0], "a row for storage does not admit a keyboard");
    let rig = plugged(admission(false, &[row(Some(0x046d), Some(0xc31c), None, true)]), keyboard());
    assert_eq!(bound(&rig), [0, 0, 1]);
}

#[test]
fn the_first_matching_row_decides() {
    let a = admission(true, &[row(None, None, Some(8), false), row(None, None, None, true)]);
    let rig = plugged(a, stick());
    assert_eq!(bound(&rig), [0, 1, 0], "storage refused, the catch-all admits the rest");
    let a = admission(true, &[row(Some(0x0781), None, None, true), row(None, None, Some(8), false)]);
    let rig = plugged(a, stick());
    assert_eq!(bound(&rig), [1, 1, 0]);
}

#[test]
fn with_no_rows_the_build_decides() {
    assert_eq!(bound(&plugged(admission(true, &[]), stick())), [1, 1, 0]);
    let rig = plugged(admission(false, &[]), stick());
    assert_eq!(bound(&rig), [0, 0, 0]);
    assert_eq!(rig.usb.stats().refused, 2);
}

#[test]
fn more_rows_than_fit_admit_nothing() {
    let mut a = Admission::with_default(true);
    for _ in 0..=azos_usb::admit::MAX_ROWS {
        a.push(row(None, None, None, true));
    }
    assert_eq!(a.decide(1, 1, 2, 3), Reason::NoRow);
}

#[test]
fn the_reasons_say_why() {
    let a = admission(false, &[row(Some(1), None, None, true), row(Some(2), None, None, false)]);
    assert_eq!(a.decide(1, 1, 9, 3), Reason::Row);
    assert_eq!(a.decide(1, 2, 9, 3), Reason::RowRefuses);
    assert_eq!(a.decide(1, 3, 9, 3), Reason::NoRow);
    assert_eq!(admission(false, &[]).decide(1, 1, 1, 1), Reason::NoRows);
    assert_eq!(admission(true, &[]).decide(1, 1, 1, 1), Reason::OpenWithoutRows);
}

#[test]
fn a_row_can_name_the_root_port() {
    let a = admission(false, &[Row { port: Some(1), vid: Some(0x0424), pid: None, class: None, allow: true, on: azos_usb::admit::On::Any, bulk_only: false }]);
    assert_eq!(a.decide(1, 0x0424, 0xec00, 255), Reason::Row);
    assert_eq!(a.decide(2, 0x0424, 0xec00, 255), Reason::NoRow);
}
