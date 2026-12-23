// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A short packet on a TRB that is not the last one of a transfer, and the event that may follow it.

use azos_rings::Push;
use azos_usb::class::Match;
use azos_usb::usbcore::pipe::{Completion, Dir, Status, Transfer};

use crate::devices::*;
use crate::harness::Rig;
use crate::mock::Config;

fn xfer(tag: u32, buf: u64, len: u32) -> Transfer {
    Transfer { tag, dir: Dir::In, setup: [0; 8], buf, len }
}

fn stray(rig: &Rig) -> u32 {
    rig.usb.controller().as_xhci().expect("xHCI").stray_events()
}

/// Two bulk IN transfers queued; the first is cut in two TRBs by a 64 KiB boundary and the device answers it short.
/// The first completes with what moved. The second has had no data and stays queued, then completes with its own.
fn first_short_second_pending(cfg: Config) -> (u32, u32) {
    let mut rig = Rig::with(cfg);
    rig.add_driver(Match::interface_class(8), true);
    let st = stick();
    rig.hw.attach_root(1, st.clone());
    rig.settle();
    let slot = rig.slot_of(&st);
    let claim = rig.claim(slot, 0);
    let pin = rig.usb.open_pipe(claim, 0x81).unwrap();
    let mut ein = rig.pipe_end(pin);
    let region = rig.buffer(256 * 1024);
    let boundary = (region.bus() + 0x800 + 0xffff) & !0xffff;
    let first = boundary - 0x800;
    let second = region.bus_at(0x30000);
    assert!(matches!(ein.sq.push(xfer(1, first, 0x1000)), Push::Pushed));
    assert!(matches!(ein.sq.push(xfer(2, second, 512)), Push::Pushed));
    rig.service();
    rig.service();
    let payload: Vec<u8> = (0..100u8).collect();
    rig.hw.inject_in(&st, 1, &payload);
    rig.service();
    assert_eq!(ein.cq.pop(), Some(Completion { tag: 1, status: Status::Ok, actual: 100 }), "events: {:?}", rig.hw.xfer_events());
    assert_eq!(ein.cq.pop(), None, "the next transfer completed on an event that was not its own");
    assert_eq!(rig.hw.fault(), None);
    let after_first = stray(&rig);
    let more: Vec<u8> = (100..150u8).collect();
    rig.hw.inject_in(&st, 1, &more);
    rig.service();
    assert_eq!(ein.cq.pop(), Some(Completion { tag: 2, status: Status::Ok, actual: 50 }));
    let mut got = vec![0u8; 50];
    region.read_bytes(0x30000, &mut got);
    assert_eq!(got, more);
    (after_first, stray(&rig))
}

#[test]
fn trailing_event_completes_nothing() {
    let (after_first, end) = first_short_second_pending(Config::default());
    assert_eq!(after_first, 1, "the event for the finished transfer's last TRB is set aside");
    assert_eq!(end, 1);
}

#[test]
fn no_trailing_event_still_completes() {
    let (after_first, end) = first_short_second_pending(Config { trailing_short: false, ..Config::default() });
    assert_eq!((after_first, end), (0, 0));
}
