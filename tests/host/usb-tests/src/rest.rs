// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! When the core has nothing to do until the controller interrupts, and how long its task sleeps then.

use azos_rings::Push;
use azos_usb::class::Match;
use azos_usb::rest::Rest;
use azos_usb::usbcore::pipe::{Dir, Transfer};
use azos_usb::Claim;

use crate::devices::*;
use crate::harness::Rig;

const POLL_MS: u64 = 10;
const WATCHDOG_MS: u64 = 1000;

#[test]
fn quiet_bus_is_at_rest() {
    let mut rig = Rig::new();
    rig.settle();
    assert!(rig.usb.at_rest());
    rig.hw.attach_root(1, hub_device(false, 4, 3, false));
    rig.service();
    assert!(!rig.usb.at_rest(), "a device is being enumerated");
    rig.settle();
    assert_eq!(rig.usb.devices().count(), 1);
    assert!(rig.usb.at_rest(), "a hub waits for its status report");
}

#[test]
fn held_back_port_is_no_rest() {
    let mut rig = Rig::new();
    let deaf = keyboard();
    deaf.borrow_mut().nak_requests.push((0x80, 6));
    rig.hw.attach_root(1, deaf);
    while rig.usb.stats().failed == 0 {
        rig.run(1);
    }
    rig.hw.detach_root(1);
    rig.run(5);
    rig.hw.attach_root(1, keyboard());
    rig.run(500);
    assert_eq!(rig.usb.devices().count(), 0, "inside the back-off");
    assert!(!rig.usb.at_rest(), "no interrupt tells when the back-off is over");
    rig.run(3_000);
    assert_eq!(rig.usb.devices().count(), 1);
    assert!(rig.usb.at_rest());
}

#[test]
fn queued_transfer_wants_a_turn() {
    let mut rig = Rig::new();
    let d = rig.add_driver(Match::interface_class(3), true);
    rig.hw.attach_root(1, keyboard());
    rig.settle();
    let id = rig.usb.open_pipe(Claim(rig.driver(d).attached[0].0), 0x81).unwrap();
    let mut end = rig.pipe_end(id);
    rig.run(2);
    assert!(rig.usb.at_rest());
    let t = Transfer { tag: 1, dir: Dir::In, setup: [0; 8], buf: rig.buffer(8).bus(), len: 8 };
    assert!(matches!(end.sq.push(t), Push::Pushed));
    assert!(rig.usb.submissions_wait() && !rig.usb.at_rest());
    rig.run(2);
    assert!(!rig.usb.submissions_wait());
    assert!(rig.usb.at_rest(), "a keyboard with nothing to say");
}

#[test]
fn sleep_follows_the_least_rested() {
    let nap = |r: &Rest| r.nap_ms(5_000_000, POLL_MS, WATCHDOG_MS);
    let mut r = Rest::new();
    r.and(true);
    assert_eq!(nap(&r), WATCHDOG_MS);
    r.and_until(Some(5_300_000));
    assert_eq!(nap(&r), 300);
    r.due(Some(5_004_000));
    assert_eq!(nap(&r), 4);
    let mut r = Rest::new();
    r.and(false);
    r.and_until(Some(u64::MAX));
    assert_eq!(nap(&r), POLL_MS, "one that rests does not speak for the others");
    r.due(Some(4_000_000));
    assert_eq!(nap(&r), 1);
    let mut r = Rest::new();
    r.more(true);
    r.more(false);
    assert!(r.wants_more());
    assert_eq!(nap(&r), 1);
}
