// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Interrupts: what the controller is told, what the handler does, and how the task finds that they stopped.

use std::rc::Rc;

use azos_usb::xhci::regs;
use azos_usb::xhci::trb::Trb;
use azos_usb::xhci::vector::{Act, Health, Seen, Vector, Watch, MISSES, STORM};
use azos_usb::xhci::Xhci;

use crate::devices::keyboard;
use crate::harness::Rig;
use crate::mock::{Config, Hw, MockClock, MockMem, MockRegs};

fn interrupting() -> (Rc<Hw>, Xhci<MockRegs, MockMem, MockClock>) {
    let hw = Hw::new(Config::default());
    let x = Xhci::new(hw.regs(), hw.window(), hw.mem(), hw.clock(), u64::MAX, true).unwrap();
    (hw, x)
}

#[test]
fn late_event_interrupts_again() {
    let (hw, mut x) = interrupting();
    hw.st.borrow_mut().late_event = true;
    x.command(Trb::noop_cmd()).unwrap();
    assert_eq!(hw.iman(), regs::IMAN_IP | regs::IMAN_IE, "the late event's interrupt was cleared with the first one's");
    x.poll();
    assert_eq!(hw.iman(), regs::IMAN_IE);
}

#[test]
fn moderation_is_programmed() {
    let (hw, _x) = interrupting();
    assert_eq!(hw.st.borrow().imod, azos_limits::USB_XHCI_IMOD_NS as u32 / 250);
    assert_eq!((regs::imod(249), regs::imod(40_000), regs::imod(u32::MAX)), (0, 160, 0xffff));
}

#[test]
fn irq_off_stays_off() {
    let (hw, mut x) = interrupting();
    assert_ne!(hw.usbcmd() & regs::CMD_INTE, 0);
    x.irq_off();
    x.command(Trb::noop_cmd()).unwrap();
    assert_eq!((hw.iman() & regs::IMAN_IE, hw.usbcmd() & regs::CMD_INTE), (0, 0));
    assert_ne!(hw.usbcmd() & regs::CMD_RS, 0, "it still runs");
    assert!(!x.irq_mode());
}

#[test]
fn first_look_finds_the_event() {
    let mut rig = Rig::new();
    rig.settle();
    rig.service();
    assert!(!rig.usb.found_events());
    rig.hw.attach_root(1, keyboard());
    rig.service();
    assert!(rig.usb.found_events());
}

#[test]
fn only_its_token_fires() {
    let v = Vector::new();
    assert_eq!(v.fire(u32::MAX), None, "no token yet");
    v.arm(21);
    assert_eq!((v.fire(20), v.fire(21)), (None, Some(Act::Wake)));
    assert_eq!(v.turn(), Seen { taken: 1, cut: false });
    v.disarm();
    assert_eq!(v.fire(21), None);
}

#[test]
fn storm_is_cut() {
    let v = Vector::new();
    v.arm(1);
    for _ in 0..STORM {
        assert_eq!(v.fire(1), Some(Act::Wake));
    }
    v.turn();
    for _ in 0..STORM {
        assert_eq!(v.fire(1), Some(Act::Wake), "a turn in between");
    }
    assert_eq!(v.fire(1), Some(Act::Cut));
    let mut w = Watch::new(true);
    assert_eq!(w.turn(v.turn(), false, false), Health::Storm);
    assert!(!w.works());
    assert_eq!(v.fire(1), Some(Act::Cut), "one that was on its way");
}

fn seen(taken: u32) -> Seen {
    Seen { taken, cut: false }
}

#[test]
fn lost_interrupts_end_it() {
    let mut w = Watch::new(true);
    assert_eq!(w.turn(seen(1), false, true), Health::Fine);
    assert!(w.works());
    assert_eq!(w.turn(seen(1), true, true), Health::Fine, "it may be on its way");
    assert!(!w.works(), "no long sleep until the next one comes");
    for n in 1..MISSES {
        assert_eq!(w.turn(seen(1), true, true), Health::Lost);
        assert_eq!(w.lost, n);
    }
    assert_eq!(w.turn(seen(1), true, true), Health::Dead);
    assert!(!w.works());
    assert_eq!(w.turn(seen(1), true, true), Health::Fine, "said once");
}

#[test]
fn late_interrupt_is_not_lost() {
    let mut w = Watch::new(true);
    for n in 0..10 {
        assert_eq!(w.turn(seen(n), true, true), Health::Fine);
        assert_eq!(w.turn(seen(n + 1), false, false), Health::Fine);
    }
    assert_eq!(w.lost, 0);
}

#[test]
fn a_kick_loses_nothing() {
    let mut w = Watch::new(true);
    for _ in 0..10 {
        assert_eq!(w.turn(seen(0), false, true), Health::Fine, "a driver woke the task before the interrupt could");
        assert_eq!(w.turn(seen(0), true, false), Health::Fine);
    }
    assert_eq!(w.lost, 0);
}
