// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Selective suspend: a silent device's port sleeps, and either side wakes it.

use azos_devif::outcome::OK;
use azos_rings::Push;
use azos_usb::class::{Match, UsbDevice};
use azos_usb::hw::DmaBuf;
use azos_usb::usbcore::pipe::{Completion, Dir, PipeEnd, Status, Transfer};
use azos_usb::Claim;

use crate::devices::*;
use crate::harness::Rig;

const LIMIT_MS: u32 = 500;

struct Bench {
    rig: Rig,
    dev: DevRef,
    claim: Claim,
    end: PipeEnd<'static>,
    buf: DmaBuf,
}

/// A keyboard that can wake its port, or not, with a transfer waiting for its next report.
fn bench(wakes: bool) -> Bench {
    let mut rig = Rig::new();
    rig.usb.set_autosuspend_us(LIMIT_MS as u64 * 1000);
    let d = rig.add_driver(Match::interface_class(3), true);
    let dev = keyboard();
    if wakes {
        dev.borrow_mut().config[7] |= 0x20;
    }
    rig.hw.attach_root(1, dev.clone());
    rig.settle();
    let claim = Claim(rig.driver(d).attached[0].0);
    let id = rig.usb.open_pipe(claim, 0x81).unwrap();
    let end = rig.pipe_end(id);
    let buf = rig.buffer(64);
    let mut b = Bench { rig, dev, claim, end, buf };
    b.ask(1);
    b.rig.run(1);
    b
}

impl Bench {
    fn ask(&mut self, tag: u32) {
        let t = Transfer { tag, dir: Dir::In, setup: [0; 8], buf: self.buf.bus_at(8 * tag as usize), len: 8 };
        assert!(matches!(self.end.sq.push(t), Push::Pushed));
    }

    fn idle(&mut self, on: bool) {
        assert_eq!(self.rig.usb.session(self.claim).idle(on as u32).code, OK);
    }

    fn asleep(&self) -> bool {
        self.rig.hw.link(1) == 3
    }

    fn report(&mut self, tag: u32) {
        assert_eq!(self.end.cq.pop(), Some(Completion { tag, status: Status::Ok, actual: 8 }));
        assert_eq!(self.rig.hw.fault(), None);
    }
}

#[test]
fn silent_keyboard_sleeps_and_wakes() {
    let mut b = bench(true);
    b.idle(true);
    b.rig.run(LIMIT_MS - 50);
    assert!(!b.asleep(), "too soon");
    assert!(b.rig.usb.at_rest() && b.rig.usb.power_due_us().is_some());
    b.rig.run(100);
    assert!(b.asleep() && b.rig.usb.at_rest(), "fault: {:?}", b.rig.hw.fault());
    assert_eq!(b.end.cq.pop(), None, "the transfer that waits did not end");
    // A key: the report waits in the device until the port is back.
    b.rig.hw.inject_in(&b.dev, 1, &[4; 8]);
    b.rig.hw.remote_wake(1);
    b.rig.run(15);
    assert_eq!(b.end.cq.pop(), None, "the resume is still signalled");
    b.rig.run(40);
    b.report(1);
    assert!(!b.asleep());
    let s = b.rig.usb.stats();
    assert_eq!((s.suspended, s.resumed, s.detached), (1, 1, 0));
}

#[test]
fn queued_transfer_wakes_the_port() {
    let mut b = bench(true);
    b.idle(true);
    b.rig.run(LIMIT_MS + 50);
    assert!(b.asleep());
    b.ask(2);
    assert!(!b.rig.usb.at_rest());
    b.rig.run(60);
    assert!(!b.asleep());
    for tag in [1, 2] {
        b.rig.hw.inject_in(&b.dev, 1, &[5; 8]);
        b.rig.run(1);
        b.report(tag);
    }
}

#[test]
fn busy_device_stays_awake() {
    // Its driver has not said it is idle, or takes it back; it cannot wake its port; it goes on talking.
    let mut b = bench(true);
    b.rig.run(2 * LIMIT_MS);
    assert!(!b.asleep());
    b.idle(true);
    b.idle(false);
    b.rig.run(2 * LIMIT_MS);
    assert!(!b.asleep());
    b.ask(1);
    b.rig.run(1);
    b.idle(true);
    for i in 1..=4 {
        b.rig.run(LIMIT_MS - 100);
        b.rig.hw.inject_in(&b.dev, 1, &[i; 8]);
        b.rig.run(1);
        b.report(1);
        b.ask(1);
    }
    assert!(!b.asleep() && b.rig.usb.stats().suspended == 0);
    let mut deaf = bench(false);
    deaf.idle(true);
    deaf.rig.run(2 * LIMIT_MS);
    assert!(!deaf.asleep());
    assert!(!deaf.dev.borrow().requests.iter().any(|(s, _)| s[..2] == [0, 3]), "it was asked for what it cannot do");
}

#[test]
fn sleeping_device_can_leave() {
    let mut b = bench(true);
    b.idle(true);
    b.rig.run(LIMIT_MS + 50);
    assert!(b.asleep());
    b.rig.hw.detach_root(1);
    b.rig.run(50);
    assert_eq!(b.rig.usb.devices().count(), 0);
    assert!(matches!(b.end.cq.pop(), Some(Completion { tag: 1, status: Status::Disconnected, .. })));
    b.rig.hw.attach_root(1, keyboard());
    b.rig.settle();
    assert_eq!((b.rig.usb.devices().count(), b.rig.hw.fault()), (1, None));
}
