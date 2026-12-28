// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The Debug Capability of a controller as a console line (`azos_usb::xhci::dbc`).

use std::rc::Rc;

use azos_usb::backlog::Backlog;
use azos_usb::hw::Memory;
use azos_usb::xhci::dbc::{Dbc, Refused};

use crate::mock::{Config, Hw, MockClock, MockMem, MockRegs};

type Line = Dbc<MockRegs, MockMem, MockClock>;

fn start(cfg: Config, input: bool) -> (Rc<Hw>, Result<Line, Refused>) {
    let hw = Hw::new(cfg);
    assert!(hw.mem().enable());
    let d = Dbc::new(hw.regs(), hw.window(), hw.mem(), hw.clock(), u64::MAX, input);
    (hw, d)
}

fn line(input: bool) -> (Rc<Hw>, Line) {
    let (hw, d) = start(Config { dbc: true, noncoherent: true, ..Config::default() }, input);
    (hw, d.expect("a debug capability"))
}

/// A few polls with `out` waiting. What came in.
fn polls(d: &mut Line, out: &mut Backlog<8192>) -> Vec<u8> {
    let mut got = Vec::new();
    for _ in 0..8 {
        d.poll(|b| out.take(b), |b| got.extend_from_slice(b));
    }
    got
}

fn queue(text: &[u8]) -> Backlog<8192> {
    let mut b = Backlog::new();
    text.iter().for_each(|&c| b.push_over(c));
    b
}

// covers: CONFIG_USB_XHCI_DBC test
#[test]
fn debug_line_carries_the_console() {
    let (hw, mut d) = line(false);
    let text: Vec<u8> = (0..6000).map(|i| (i % 251) as u8).collect();
    let mut out = queue(&text);
    polls(&mut d, &mut out);
    assert!(!d.is_up() && hw.st.borrow().debug.received.is_empty(), "nobody is there yet");
    hw.debug_cable(true);
    polls(&mut d, &mut out);
    assert!(d.is_up());
    assert_eq!(hw.st.borrow().debug.received, text);
    assert_eq!(hw.fault(), None);
    // The rings go round.
    for i in 0..600u32 {
        polls(&mut d, &mut queue(&i.to_le_bytes()));
    }
    assert_eq!(hw.st.borrow().debug.received.len(), text.len() + 2400);
}

// covers: CONFIG_USB_XHCI_DBC_INPUT test
#[test]
fn debug_input_needs_its_option() {
    let (hw, mut d) = line(false);
    hw.debug_cable(true);
    hw.debug_send(b"reboot\n");
    assert_eq!(polls(&mut d, &mut queue(b"")), b"");
    assert_eq!(hw.st.borrow().debug.unsent.len(), 1, "it reached memory");
    let (hw, mut d) = line(true);
    hw.debug_cable(true);
    assert_eq!(polls(&mut d, &mut queue(b"")), b"");
    for text in [&b"help\n"[..], &[7; 1024], b"x"] {
        hw.debug_send(text);
        assert_eq!(polls(&mut d, &mut queue(b"")), text);
    }
    assert_eq!(hw.fault(), None);
}

#[test]
fn debug_line_comes_back() {
    let (hw, mut d) = line(false);
    hw.debug_cable(true);
    polls(&mut d, &mut queue(b"one"));
    // The cable goes and comes, and then the host driver resets the controller.
    hw.debug_cable(false);
    polls(&mut d, &mut queue(b""));
    assert!(!d.is_up());
    hw.debug_cable(true);
    polls(&mut d, &mut queue(b"two"));
    use azos_drvkit::Mmio;
    hw.regs().write32(0x20, 2);
    polls(&mut d, &mut queue(b""));
    hw.debug_cable(true);
    polls(&mut d, &mut queue(b"three"));
    assert_eq!(hw.st.borrow().debug.received, b"onetwothree");
    assert_eq!((hw.st.borrow().debug.starts, hw.fault()), (3, None));
}

#[test]
fn no_debug_capability_is_said() {
    let (hw, d) = start(Config::default(), false);
    assert_eq!(d.err(), Some(Refused::Missing));
    assert_eq!(hw.live_regions(), 0);
    let xecp = crate::mock::WINDOW - 0x20;
    let (hw, d) = start(Config { dbc: true, xecp, ..Config::default() }, false);
    assert_eq!((d.err(), hw.fault()), (Some(Refused::Registers), None));
}

#[test]
fn last_words_are_waited_for() {
    let (hw, mut d) = line(false);
    let mut out = queue(&[b'p'; 5000]);
    assert!(!d.write_now(|b| out.take(b)), "nobody is there");
    hw.debug_cable(true);
    assert!(d.write_now(|b| out.take(b)));
    assert_eq!(hw.st.borrow().debug.received, [b'p'; 5000]);
    hw.st.borrow_mut().debug.deaf = true;
    let before = hw.now.get();
    assert!(!d.write_now(|b| queue(b"more").take(b)), "it stopped listening");
    assert!(hw.now.get() - before < 50_000, "a halting machine waited for it");
}

#[test]
fn backlog_keeps_the_newest() {
    let mut b = Backlog::<4>::new();
    b"abcdef".iter().for_each(|&c| b.push_over(c));
    let mut out = [0; 8];
    assert_eq!((b.take(&mut out), &out[..4], b.lost()), (4, &b"cdef"[..], 2));
    b"abcdef".iter().for_each(|&c| b.push(c));
    assert_eq!((b.take(&mut out), &out[..4], b.lost()), (4, &b"abcd"[..], 4));
}
