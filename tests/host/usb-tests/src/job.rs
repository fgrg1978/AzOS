// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Enumeration goes on beside everything else, on root ports and below hubs.

use azos_rings::Push;
use azos_usb::class::Match;
use azos_usb::hw::Clock;
use azos_usb::usbcore::pipe::{Dir, Transfer};
use azos_usb::Claim;

use crate::devices::*;
use crate::harness::Rig;

const ENABLE_SLOT: u8 = 9;
const DISABLE_SLOT: u8 = 10;
const ADDRESS_DEVICE: u8 = 11;
const DEVICE_GET: (u8, u8) = (0x80, 6);
const SET_ADDRESS: (u8, u8) = (0x00, 5);

/// One pass, and how long it held its caller, in microseconds.
fn pass(rig: &mut Rig) -> u64 {
    let before = rig.hw.clock().now_us();
    rig.service();
    let took = rig.hw.clock().now_us() - before;
    rig.hw.clock().delay_us(1_000);
    took
}

fn slots_held(rig: &Rig) -> i32 {
    rig.hw.commands().iter().map(|&c| (c == ENABLE_SLOT) as i32 - (c == DISABLE_SLOT) as i32).sum()
}

#[test]
fn enumeration_never_waits() {
    let mut rig = Rig::new();
    rig.hw.attach_root(1, stick());
    let worst = (0..600).map(|_| pass(&mut rig)).max().unwrap();
    assert!(worst < 1_000, "a pass took {worst} us");
    assert_eq!(rig.usb.devices().count(), 1);
}

/// A device that never answers takes a second to give up on. A keyboard types all the while.
#[test]
fn reports_flow_beside_deaf_device() {
    let mut rig = Rig::new();
    let d = rig.add_driver(Match::interface_class(3), true);
    let kb = keyboard();
    rig.hw.attach_root(1, kb.clone());
    rig.settle();
    let id = rig.usb.open_pipe(Claim(rig.driver(d).attached[0].0), 0x81).unwrap();
    let mut end = rig.pipe_end(id);
    let buf = rig.buffer(4096);
    let deaf = keyboard();
    deaf.borrow_mut().nak_requests.push(DEVICE_GET);
    rig.hw.attach_root(2, deaf);
    for tag in 0..1_400 {
        assert!(matches!(end.sq.push(Transfer { tag, dir: Dir::In, setup: [0; 8], buf: buf.bus(), len: 8 }), Push::Pushed));
        rig.hw.inject_in(&kb, 1, &[0, 0, 4, 0, 0, 0, 0, 0]);
        assert!(pass(&mut rig) < 1_000, "report {tag} waited for the other device");
        assert_eq!(end.cq.pop().map(|c| c.tag), Some(tag));
    }
    assert_eq!(rig.usb.stats().failed, 1);
    assert_eq!(rig.usb.devices().count(), 1);
    assert_eq!(slots_held(&rig), 1, "the deaf device keeps no slot");
}

#[test]
fn hub_enumeration_never_waits() {
    let mut rig = Rig::new();
    let h = hub_device(false, 4, 3, false);
    rig.hw.attach_root(1, h.clone());
    rig.hw.hub_attach(&h, 2, keyboard());
    rig.hw.hub_attach(&h, 4, stick());
    let worst = (0..1_500).map(|_| pass(&mut rig)).max().unwrap();
    assert!(worst < 1_000, "a pass took {worst} us");
    assert_eq!(rig.usb.devices().count(), 3);
}

/// The keyboard behind the hub is taking its time when the hub goes.
#[test]
fn hub_leaves_with_its_job() {
    let mut rig = Rig::new();
    let h = hub_device(false, 4, 3, false);
    rig.hw.attach_root(1, h.clone());
    rig.settle();
    let deaf = keyboard();
    deaf.borrow_mut().nak_requests.push(DEVICE_GET);
    rig.hw.hub_attach(&h, 1, deaf);
    while slots_held(&rig) < 2 {
        rig.run(1);
    }
    rig.run(30);
    rig.hw.detach_root(1);
    rig.run(20);
    assert_eq!((rig.usb.devices().count(), slots_held(&rig)), (0, 0));
    assert_eq!(rig.usb.next_deadline_us(), None);
    assert!(rig.hw.fault().is_none(), "{:?}", rig.hw.fault());
}

#[test]
fn unplugged_mid_enumeration_leaves_nothing() {
    // In the debounce, in the reset, taking its address, and in the reads.
    for (after, tried) in [(50, 0), (110, 1), (135, 1), (150, 1)] {
        let mut rig = Rig::new();
        let deaf = keyboard();
        deaf.borrow_mut().nak_requests.push(DEVICE_GET);
        rig.hw.attach_root(1, deaf);
        rig.run(after);
        rig.hw.detach_root(1);
        rig.run(700);
        assert_eq!((rig.usb.stats().failed, slots_held(&rig)), (tried, 0), "unplugged after {after} ms");
        assert_eq!(rig.usb.next_deadline_us(), None);
        rig.hw.attach_root(1, keyboard());
        rig.settle();
        assert_eq!(rig.usb.devices().count(), 1, "the port works again");
        assert!(rig.hw.fault().is_none(), "{:?}", rig.hw.fault());
    }
}

#[test]
fn flapping_port_starves_nobody() {
    let mut rig = Rig::new();
    rig.hw.attach_root(2, stick());
    for _ in 0..15 {
        rig.hw.attach_root(1, keyboard());
        rig.run(30);
        rig.hw.detach_root(1);
    }
    assert_eq!(rig.usb.devices().count(), 1, "the stick came up");
    assert_eq!(rig.usb.stats().failed, 0, "a connection that does not hold was never tried");
}

fn mute() -> DevRef {
    let d = keyboard();
    d.borrow_mut().nak_requests.push(SET_ADDRESS);
    d
}

/// Address Device never ends for them. More of them than the controller has resets.
#[test]
fn mute_address_costs_its_port_only() {
    let mut rig = Rig::new();
    rig.hw.attach_root(1, mute());
    rig.hw.attach_root(2, mute());
    let worst = (0..1_500).map(|_| pass(&mut rig)).max().unwrap();
    assert!(worst < 1_000, "a pass took {worst} us");
    assert_eq!((rig.usb.stats().failed, slots_held(&rig)), (2, 0));
    assert_eq!(rig.hw.hc_resets(), 1, "a device reset the controller");
    rig.hw.attach_root(3, stick());
    rig.settle();
    assert_eq!(rig.usb.devices().count(), 1);
    assert!(rig.hw.fault().is_none(), "{:?}", rig.hw.fault());
}

#[test]
fn pipe_opens_behind_mute_address() {
    let mut rig = Rig::new();
    let d = rig.add_driver(Match::interface_class(3), true);
    rig.hw.attach_root(1, keyboard());
    rig.settle();
    rig.hw.attach_root(2, mute());
    while rig.hw.commands().iter().filter(|&&c| c == ADDRESS_DEVICE).count() < 2 {
        rig.run(1);
    }
    let before = rig.hw.clock().now_us();
    assert!(rig.usb.open_pipe(Claim(rig.driver(d).attached[0].0), 0x81).is_ok());
    let took = rig.hw.clock().now_us() - before;
    assert!(took < 150_000, "{took} us behind another device's address");
    rig.run(5);
    assert_eq!((rig.usb.stats().failed, rig.hw.hc_resets()), (1, 1));
}

#[test]
fn slow_reset_holds_no_pass() {
    let mut rig = Rig::new();
    rig.hw.attach_root(1, keyboard());
    rig.settle();
    rig.hw.slow_hcrst(300_000);
    rig.hw.raise_hse();
    let worst = (0..1_000).map(|_| pass(&mut rig)).max().unwrap();
    assert!(worst < 1_000, "a pass took {worst} us");
    assert_eq!(rig.hw.hc_resets(), 2);
    assert_eq!(rig.usb.devices().count(), 1, "the device is back");
    assert!(rig.hw.fault().is_none(), "{:?}", rig.hw.fault());
}

#[test]
fn the_deadline_follows_the_step() {
    let mut rig = Rig::new();
    assert_eq!(rig.usb.next_deadline_us(), None);
    rig.hw.attach_root(1, keyboard());
    let t0 = rig.hw.clock().now_us();
    rig.service();
    assert_eq!(rig.usb.next_deadline_us(), Some(t0 + 100_000), "the end of the debounce");
    rig.run(101);
    assert!(rig.usb.next_deadline_us().unwrap() <= rig.hw.clock().now_us(), "a port in reset is polled");
    rig.settle();
    assert_eq!(rig.usb.next_deadline_us(), None);
}
