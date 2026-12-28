// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A device or hub that never answers costs a bounded number of enumeration attempts, not one per connection event.

use azos_usb::class::UsbDevice;
use azos_usb::usbcore::desc::REQ_GET_DESCRIPTOR;

use crate::devices::*;
use crate::harness::Rig;

const ENABLE_SLOT: u8 = 9;
/// The limits as the Kconfig gives them, read here and not from the core that is under test.
const STRIKES: usize = azos_limits::USB_FAULT_STRIKES;
const WINDOW_US: u64 = azos_limits::USB_FAULT_WINDOW_S as u64 * 1_000_000;
const BAN_US: u64 = azos_limits::USB_FAULT_BAN_S as u64 * 1_000_000;
/// GET_DESCRIPTOR to the device.
const DEVICE_GET: (u8, u8) = (0x80, REQ_GET_DESCRIPTOR);

fn enable_slots(rig: &Rig) -> usize {
    rig.hw.commands().iter().filter(|&&c| c == ENABLE_SLOT).count()
}

fn replug_a_deaf_device(rig: &mut Rig, port: usize, times: usize) {
    for _ in 0..times {
        let deaf = keyboard();
        deaf.borrow_mut().nak_requests.push(DEVICE_GET);
        rig.hw.attach_root(port, deaf);
        rig.run(1_400);
        rig.hw.detach_root(port);
        rig.run(50);
    }
}

#[test]
fn a_port_that_keeps_failing_is_left_alone_for_a_while() {
    let mut rig = Rig::new();
    replug_a_deaf_device(&mut rig, 1, 10);
    assert_eq!(enable_slots(&rig), 3, "the budget is three attempts");
    assert_eq!(rig.usb.stats().failed, 3);
    assert_eq!(rig.usb.devices().count(), 0);
    assert!(rig.hw.fault().is_none(), "{:?}", rig.hw.fault());
}

#[test]
fn another_port_is_not_held_back_and_the_ignored_one_is_tried_again_later() {
    let mut rig = Rig::new();
    replug_a_deaf_device(&mut rig, 1, 6);
    let before = enable_slots(&rig);
    let st = stick();
    rig.hw.attach_root(2, st.clone());
    rig.settle();
    assert_eq!(rig.usb.devices().count(), 1, "port 2 enumerates");
    assert_eq!(enable_slots(&rig), before + 1);
    // After the ban, a device that answers comes up on port 1.
    rig.run(35_000);
    let kb = keyboard();
    rig.hw.attach_root(1, kb.clone());
    rig.settle();
    assert_eq!(rig.usb.devices().count(), 2);
}

#[test]
fn a_failure_backs_the_port_off_and_the_connection_is_tried_again_after_it() {
    let mut rig = Rig::new();
    let deaf = keyboard();
    deaf.borrow_mut().nak_requests.push(DEVICE_GET);
    rig.hw.attach_root(1, deaf);
    while rig.usb.stats().failed == 0 {
        rig.run(1);
    }
    rig.hw.detach_root(1);
    rig.run(5);
    let one = enable_slots(&rig);
    // A keyboard plugged in right after the failure: inside the back-off.
    rig.hw.attach_root(1, keyboard());
    rig.run(500);
    assert_eq!(enable_slots(&rig), one, "no attempt inside the back-off");
    assert_eq!(rig.usb.devices().count(), 0);
    rig.run(2_000);
    assert_eq!(enable_slots(&rig), one + 1, "the held-back connection is tried once the back-off is over");
    assert_eq!(rig.usb.devices().count(), 1);
}

/// Nobody pulls a disk out because its first answer was late.
#[test]
fn failed_enumeration_is_tried_again() {
    let mut rig = Rig::new();
    let h = hub_device(false, 4, 3, false);
    rig.hw.attach_root(2, h.clone());
    rig.settle();
    let late = [keyboard(), stick()];
    for d in &late {
        d.borrow_mut().nak_requests.push(DEVICE_GET);
    }
    rig.hw.attach_root(1, late[0].clone());
    rig.hw.hub_attach(&h, 1, late[1].clone());
    while rig.usb.stats().failed < 2 {
        rig.run(1);
    }
    for d in &late {
        d.borrow_mut().nak_requests.clear();
    }
    rig.settle();
    assert_eq!(rig.usb.devices().count(), 3);
    assert!(rig.hw.fault().is_none(), "{:?}", rig.hw.fault());
}

#[test]
fn deaf_device_has_three_attempts() {
    for below in [false, true] {
        let mut rig = Rig::new();
        let deaf = keyboard();
        deaf.borrow_mut().nak_requests.push(DEVICE_GET);
        if below {
            let h = hub_device(false, 4, 3, false);
            rig.hw.attach_root(1, h.clone());
            rig.settle();
            rig.hw.hub_attach(&h, 1, deaf);
        } else {
            rig.hw.attach_root(1, deaf);
        }
        rig.run(20_000);
        assert_eq!(rig.usb.stats().failed, 3, "below a hub: {below}");
    }
}

#[test]
fn a_hub_port_that_keeps_failing_is_left_alone_too() {
    let mut rig = Rig::new();
    let h = hub_device(false, 4, 3, false);
    rig.hw.attach_root(1, h.clone());
    rig.settle();
    for _ in 0..8 {
        let deaf = keyboard();
        deaf.borrow_mut().nak_requests.push(DEVICE_GET);
        rig.hw.hub_attach(&h, 1, deaf);
        rig.run(1_400);
        rig.hw.hub_detach(&h, 1);
        rig.run(50);
    }
    // The hub's own slot, then three attempts below it.
    assert_eq!(enable_slots(&rig), 1 + 3);
    rig.hw.hub_attach(&h, 2, keyboard());
    rig.settle();
    assert_eq!(rig.usb.devices().count(), 2, "another port of the hub is not held back");
}

#[test]
fn a_hub_with_another_endpoint_listed_first_still_reports_all_its_ports() {
    let mut rig = Rig::new();
    // A bulk endpoint with packet size 0 before the interrupt one.
    let h = hub_device_with(false, 12, 3, false, vec![ep(0x02, 2, 0, 0), ep(0x81, 3, 2, 12)]);
    rig.hw.attach_root(1, h.clone());
    rig.settle();
    rig.hw.hub_attach(&h, 10, keyboard());
    rig.settle();
    assert_eq!(rig.usb.devices().count(), 2, "port 10 of the hub is seen");
}

/// GET_STATUS to a hub port.
const PORT_STATUS: (u8, u8) = (0xa3, 0);

#[test]
fn a_hub_that_never_answers_for_its_ports_is_dropped() {
    let mut rig = Rig::new();
    let h = hub_device(false, 4, 3, false);
    rig.hw.attach_root(1, h.clone());
    rig.settle();
    assert_eq!(rig.usb.devices().count(), 1);
    h.borrow_mut().nak_requests.push(PORT_STATUS);
    for _ in 0..8 {
        rig.hw.hub_attach(&h, 1, keyboard());
        rig.run(1_500);
        rig.hw.hub_detach(&h, 1);
        rig.run(50);
    }
    assert_eq!(rig.usb.devices().count(), 0, "the hub is gone after its budget");
    let asked = h.borrow().requests.iter().filter(|(s, _)| (s[0], s[1]) == PORT_STATUS).count();
    assert!(asked <= 4, "{asked} port-status requests");
    assert!(rig.hw.fault().is_none(), "{:?}", rig.hw.fault());
}

#[test]
fn a_full_failure_table_keeps_the_ports_being_ignored() {
    use azos_usb::usbcore::budget::{key, Failed, PortBudget};
    let mut b = PortBudget::new();
    for _ in 0..3 {
        b.failed(key(1, 0), 0);
    }
    assert!(!b.allowed(key(1, 0), 1_000));
    // Hubs' ports fill the table and overflow it, each failing once.
    for n in 1..=40u32 {
        assert_eq!(b.failed(key(2, n), 10 + n as u64), Failed::Retry);
    }
    assert!(!b.allowed(key(1, 0), 1_000), "the ignored port was forgotten");
}

#[test]
fn a_replugged_hub_starts_its_ports_with_a_clean_budget() {
    let mut rig = Rig::new();
    let h = hub_device(false, 4, 3, false);
    rig.hw.attach_root(1, h.clone());
    rig.settle();
    for _ in 0..4 {
        let deaf = keyboard();
        deaf.borrow_mut().nak_requests.push(DEVICE_GET);
        rig.hw.hub_attach(&h, 1, deaf);
        rig.run(1_400);
        rig.hw.hub_detach(&h, 1);
        rig.run(50);
    }
    rig.hw.detach_root(1);
    rig.run(200);
    let h2 = hub_device(false, 4, 3, false);
    rig.hw.attach_root(1, h2.clone());
    rig.settle();
    rig.hw.hub_attach(&h2, 1, keyboard());
    rig.settle();
    assert_eq!(rig.usb.devices().count(), 2, "a keyboard on port 1 of the new hub comes up at once");
}

fn plug_and_wear_out(rig: &mut Rig) -> u32 {
    let kb = keyboard();
    rig.hw.attach_root(1, kb.clone());
    rig.settle();
    let slot = rig.slot_of(&kb);
    let out = rig.usb.session(rig.claim(slot, 0)).misbehaved();
    assert_eq!(out.code, azos_devif::outcome::OK);
    rig.hw.detach_root(1);
    rig.run(200);
    out.value
}

#[test]
fn a_device_its_driver_gave_up_on_is_not_admitted_again_at_once() {
    let mut rig = Rig::new();
    rig.add_driver(azos_usb::class::Match::interface_class(3), true);
    rig.usb.set_fault_ban(true);
    for _ in 1..STRIKES {
        assert_eq!(plug_and_wear_out(&mut rig), 0);
    }
    assert_eq!(plug_and_wear_out(&mut rig), 1, "the last strike ignores the port");
    let before = enable_slots(&rig);
    rig.hw.attach_root(1, keyboard());
    rig.run(BAN_US as u32 / 1000 * 2 / 3);
    assert_eq!(enable_slots(&rig), before, "no attempt while the port is ignored");
    assert_eq!(rig.usb.devices().count(), 0);
    rig.run(BAN_US as u32 / 1000 / 2);
    assert_eq!(rig.usb.devices().count(), 1, "the port is tried again after the ban");
    assert_eq!(rig.usb.stats().misbehaved, STRIKES as u32);
}

#[test]
fn without_the_ban_a_device_that_wears_out_its_driver_comes_back_at_once() {
    let mut rig = Rig::new();
    rig.add_driver(azos_usb::class::Match::interface_class(3), true);
    rig.usb.set_fault_ban(false);
    for _ in 0..5 {
        assert_eq!(plug_and_wear_out(&mut rig), 0);
    }
    rig.hw.attach_root(1, keyboard());
    rig.settle();
    assert_eq!(rig.usb.devices().count(), 1);
    assert_eq!(rig.usb.stats().misbehaved, 0);
}

fn wear_out(rig: &mut Rig, dev: &DevRef) -> bool {
    let claim = rig.claim(rig.slot_of(dev), 0);
    let again = rig.usb.start_over(claim);
    rig.settle();
    again
}

/// Its driver gave up on it. It loses the driver, and comes back as a new device without being touched.
#[test]
fn given_up_device_is_reset() {
    for ban in [false, true] {
        for below in [false, true] {
            let mut rig = Rig::new();
            let d = rig.add_driver(azos_usb::class::Match::interface_class(3), true);
            rig.usb.set_fault_ban(ban);
            let kb = keyboard();
            if below {
                let h = hub_device(false, 4, 3, false);
                rig.hw.attach_root(1, h.clone());
                rig.settle();
                rig.hw.hub_attach(&h, 2, kb.clone());
            } else {
                rig.hw.attach_root(1, kb.clone());
            }
            rig.settle();
            for n in 1..STRIKES {
                assert!(wear_out(&mut rig, &kb), "reset {n}");
                assert_eq!((rig.driver(d).detached.len(), rig.driver(d).attached.len()), (n, n + 1));
            }
            assert!(!wear_out(&mut rig, &kb), "a device that never works is not reset for ever");
            assert_eq!(rig.driver(d).attached.len(), STRIKES);
            assert_eq!(rig.usb.stats().failed, 0);
            assert!(rig.hw.fault().is_none(), "{:?}", rig.hw.fault());
        }
    }
}

#[test]
fn resets_are_counted_per_window() {
    use azos_usb::usbcore::budget::{key, PortBudget};
    let mut b = PortBudget::new();
    let k = key(1, 0);
    let mut now = 1;
    for _ in 1..STRIKES {
        assert!(b.may_renew(k, now));
        b.succeeded(k);
    }
    assert!(!b.may_renew(k, now), "coming up does not give the resets back");
    now += WINDOW_US + 1;
    assert_eq!(b.may_renew(k, now), STRIKES > 1, "the window does");
}

#[test]
fn a_watcher_cannot_charge_a_port() {
    let mut rig = Rig::new();
    rig.usb.set_fault_ban(true);
    let kb = keyboard();
    rig.hw.attach_root(1, kb.clone());
    rig.settle();
    let slot = rig.slot_of(&kb);
    let whole = azos_usb::Claim::new(slot, azos_usb::class::WHOLE_DEVICE, rig.usb.device(slot).unwrap().generation);
    assert_eq!(rig.usb.session(whole).misbehaved().code, azos_devif::outcome::DENIED);
    assert_eq!(rig.usb.stats().misbehaved, 0);
}

#[test]
fn the_limits_are_the_configured_ones() {
    use azos_usb::usbcore::budget;
    assert_eq!(budget::STRIKES as usize, STRIKES);
    assert_eq!(budget::STRIKE_MEMORY_US, WINDOW_US);
    assert_eq!(budget::BAN_US, BAN_US);
}

#[test]
fn the_strike_that_reaches_the_limit_bans_for_the_configured_time() {
    use azos_usb::usbcore::budget::{key, Failed, PortBudget};
    let mut b = PortBudget::new();
    let k = key(1, 0);
    for i in 1..STRIKES as u64 {
        assert_eq!(b.strike(k, i), Failed::Retry, "strike {i} of {STRIKES}");
        assert!(b.allowed(k, i as u64), "a port with strikes left is tried");
    }
    let at = STRIKES as u64;
    assert_eq!(b.strike(k, at), Failed::Ignored);
    assert!(!b.allowed(k, at + BAN_US - 1));
    assert!(b.allowed(k, at + BAN_US), "the ban ends after USB_FAULT_BAN_S");
}

#[test]
fn a_strike_is_remembered_for_the_configured_window_and_no_longer() {
    use azos_usb::usbcore::budget::{key, Failed, PortBudget};
    host_needs!(STRIKES >= 2, "CONFIG_USB_FAULT_STRIKES=3");
    let k = key(1, 0);
    let series = |b: &mut PortBudget| {
        for i in 0..STRIKES as u64 - 1 {
            assert_eq!(b.strike(k, i), Failed::Retry);
        }
        STRIKES as u64 - 2
    };
    let mut b = PortBudget::new();
    let prev = series(&mut b);
    assert_eq!(b.strike(k, prev + WINDOW_US), Failed::Ignored, "a strike exactly one window later still counts");
    let mut b = PortBudget::new();
    let prev = series(&mut b);
    assert_eq!(b.strike(k, prev + WINDOW_US + 1), Failed::Retry, "later than the window: the earlier ones are forgotten");
}
