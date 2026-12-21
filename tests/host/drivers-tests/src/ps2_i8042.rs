// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The i8042 controller driver over fake ports.

use super::i8042::*;
use azos_drvkit::fake::{FakePorts, PortAccess};
use azos_drvkit::PortIo;
use std::cell::RefCell;
use std::collections::VecDeque;

/// A controller model with state: it takes `&mut self`, and `io` lends it
/// to the driver as the `&self` `PortIo` the driver is written over.
trait Model {
    fn inb(&mut self, port: u16) -> u8;
    fn outb(&mut self, port: u16, v: u8);
}

struct Io<'a, M>(RefCell<&'a mut M>);

impl<M: Model> PortIo for Io<'_, M> {
    fn inb(&self, port: u16) -> u8 { self.0.borrow_mut().inb(port) }
    fn outb(&self, port: u16, v: u8) { self.0.borrow_mut().outb(port, v) }
}

fn io<M: Model>(m: &mut M) -> Io<'_, M> { Io(RefCell::new(m)) }

const SPINS: u32 = 16;

#[derive(PartialEq, Debug)]
enum Pending { None, WriteCfg, ToAux }

/// A scripted i8042 with a keyboard and a mouse, enough of the command
/// set for the bring-up, and a log of every command and device byte.
struct Fake {
    dual: bool,
    selftest: u8,
    /// A self-test resets the configuration byte to this.
    cfg_after_selftest: Option<u8>,
    port_test: [u8; 2],
    kbd_dev: bool,
    aux_dev: bool,
    cfg: u8,
    out: VecDeque<(u8, bool)>,
    pending: Pending,
    kbd_param: bool,
    scancode_set: u8,
    kbd_stream: bool,
    aux_stream: bool,
    /// The mouse is an IntelliMouse: the knock makes its id 3.
    aux_wheel: bool,
    aux_knock: Vec<u8>,
    aux_param: bool,
    aux_id: u8,
    kbd_on: bool,
    aux_on: bool,
    cmds: Vec<u8>,
    /// A device command arrived while a controller IRQ bit was on.
    irq_on_during_device_talk: bool,
}

impl Fake {
    fn pc() -> Self {
        Fake { dual: true, selftest: 0x55, cfg_after_selftest: None,
               port_test: [0, 0], kbd_dev: true, aux_dev: true,
               // BIOS leaves translation and the keyboard IRQ on.
               cfg: 0x45, out: VecDeque::new(), pending: Pending::None, kbd_param: false,
               scancode_set: 1, kbd_stream: false, aux_stream: false,
               aux_wheel: false, aux_knock: vec![], aux_param: false, aux_id: 0,
               kbd_on: true, aux_on: true, cmds: vec![], irq_on_during_device_talk: false }
    }
    fn dev_byte(&mut self, aux: bool, v: u8) {
        self.irq_on_during_device_talk |= self.cfg & 0x03 != 0;
        if aux {
            if !self.aux_dev { return; }
            if self.aux_wheel && self.aux_param {
                self.aux_param = false;
                self.aux_knock.push(v);
                if self.aux_knock.ends_with(&[200, 100, 80]) { self.aux_id = 3; }
                self.out.push_back((0xFA, true));
                return;
            }
            match v {
                0xF3 if self.aux_wheel => { self.aux_param = true; self.out.push_back((0xFA, true)); }
                0xF2 if self.aux_wheel => { self.out.extend([(0xFA, true), (self.aux_id, true)]); }
                0xFF => { self.out.extend([(0xFA, true), (0xAA, true), (0x00, true)]); self.aux_knock.clear(); self.aux_id = 0; }
                0xF4 => { self.aux_stream = true; self.out.push_back((0xFA, true)); }
                _ => self.out.push_back((0xFE, true)),
            }
            return;
        }
        if !self.kbd_dev { return; }
        if self.kbd_param {
            self.kbd_param = false;
            self.scancode_set = v;
            self.out.push_back((0xFA, false));
            return;
        }
        match v {
            0xFF => { self.out.extend([(0xFA, false), (0xAA, false)]); }
            0xF0 => { self.kbd_param = true; self.out.push_back((0xFA, false)); }
            0xF4 => { self.kbd_stream = true; self.out.push_back((0xFA, false)); }
            _ => self.out.push_back((0xFE, false)),
        }
    }
}

impl Model for Fake {
    fn inb(&mut self, port: u16) -> u8 {
        if port == PORT_CMD {
            let mut st = 0;
            if let Some(&(_, aux)) = self.out.front() {
                st |= ST_OBF | if aux { ST_AUX } else { 0 };
            }
            st
        } else {
            self.out.pop_front().map_or(0, |(b, _)| b)
        }
    }
    fn outb(&mut self, port: u16, v: u8) {
        if port == PORT_DATA {
            match std::mem::replace(&mut self.pending, Pending::None) {
                Pending::WriteCfg => self.cfg = v,
                Pending::ToAux => self.dev_byte(true, v),
                Pending::None => self.dev_byte(false, v),
            }
            return;
        }
        self.cmds.push(v);
        match v {
            0x20 => self.out.push_back((self.cfg, false)),
            0x60 => self.pending = Pending::WriteCfg,
            0xAA => {
                self.out.push_back((self.selftest, false));
                if let Some(c) = self.cfg_after_selftest { self.cfg = c; }
            }
            0xAB => self.out.push_back((self.port_test[0], false)),
            0xA9 => self.out.push_back((self.port_test[1], false)),
            0xAD => { self.cfg |= 0x10; self.kbd_on = false; }
            0xAE => { self.cfg &= !0x10; self.kbd_on = true; }
            0xA7 => { if self.dual { self.cfg |= 0x20; } self.aux_on = false; }
            0xA8 => { if self.dual { self.cfg &= !0x20; } self.aux_on = true; }
            0xD4 => self.pending = Pending::ToAux,
            _ => {}
        }
    }
}

#[test]
fn a_pc_comes_up_with_both_ports_on_set_2_and_streaming() {
    let mut f = Fake::pc();
    let found = init(&io(&mut f), SPINS).unwrap();
    assert!(found.kbd && found.aux);
    assert_eq!(f.scancode_set, 2, "the keyboard was told set 2");
    assert!(f.kbd_stream && f.aux_stream);
    assert!(f.kbd_on && f.aux_on);
    assert_eq!(f.cfg & 0x40, 0, "translation is off: the keyboard's own set arrives");
    assert_eq!(f.cfg & 0x03, 0, "no interrupt until the lines are routed");
    assert_eq!(f.cfg & 0x30, 0, "both clocks run");
    assert!(f.out.is_empty(), "nothing left in the output buffer");
}

#[test]
fn a_wheel_mouse_is_found_by_the_knock_and_a_plain_one_is_not() {
    let mut f = Fake::pc();
    f.aux_wheel = true;
    let found = init(&io(&mut f), SPINS).unwrap();
    assert!(found.wheel && found.aux, "200, 100, 80, then id 3");
    assert!(f.aux_stream, "and it still streams");
    // The plain mouse answers a resend to the rate command: no wheel, but
    // it still comes up.
    let mut f = Fake::pc();
    let found = init(&io(&mut f), SPINS).unwrap();
    assert!(!found.wheel && found.aux && f.aux_stream);
    assert!(f.out.is_empty(), "the refused knock left nothing in the buffer");
}

#[test]
fn interrupts_are_enabled_in_a_second_step_from_the_configuration_init_left() {
    let mut f = Fake::pc();
    let found = init(&io(&mut f), SPINS).unwrap();
    enable_irqs(&io(&mut f), SPINS, &found).unwrap();
    assert_eq!(f.cfg & 0x03, 0x03);
    assert_eq!(f.cfg & 0x40, 0, "still no translation");
    // Only writes: no command read the configuration back.
    let n = f.cmds.len();
    assert_eq!(f.cmds[n - 1], 0x60);
}

/// **Discriminates**: a self-test that resets the configuration byte
/// (translation and the keyboard interrupt back on) must not leave either
/// on while the devices are being talked to by polling.
#[test]
fn the_configuration_is_written_again_after_the_self_test() {
    let mut f = Fake::pc();
    f.cfg_after_selftest = Some(0x65);
    init(&io(&mut f), SPINS).unwrap();
    assert_eq!(f.cfg & 0x40, 0);
    assert!(!f.irq_on_during_device_talk, "no interrupt bit while the devices are polled");
}

#[test]
fn a_floating_bus_is_no_controller_and_costs_one_read() {
    let bus = FakePorts::new();
    assert_eq!(init(&bus, SPINS), Err(Fail::Floating));
    assert_eq!(
        bus.take_log(),
        [PortAccess::In { port: PORT_CMD, val: 0xFF }],
        "one status read, nothing written to a bus that floats"
    );
}

#[test]
fn a_wrong_self_test_answer_is_a_failure_carrying_the_answer() {
    let mut f = Fake::pc();
    f.selftest = 0xFC;
    assert_eq!(init(&io(&mut f), SPINS), Err(Fail::SelfTest(0xFC)));
}

#[test]
fn a_controller_that_never_answers_times_out_within_the_bound() {
    struct Dead(u32);
    impl Model for Dead {
        fn inb(&mut self, _p: u16) -> u8 { self.0 += 1; ST_IBF } // never takes a byte
        fn outb(&mut self, _p: u16, _v: u8) {}
    }
    let mut d = Dead(0);
    assert!(matches!(init(&io(&mut d), SPINS), Err(Fail::Timeout(_))));
    assert!(d.0 <= SPINS + 2, "the wait is bounded by `spins` ({} reads)", d.0);
}

#[test]
fn a_single_channel_controller_has_a_keyboard_and_no_mouse() {
    let mut f = Fake::pc();
    f.dual = false;
    let found = init(&io(&mut f), SPINS).unwrap();
    assert!(found.kbd && !found.aux);
    assert!(!f.aux_stream);
    enable_irqs(&io(&mut f), SPINS, &found).unwrap();
    assert_eq!(f.cfg & 0x03, 0x01, "only the keyboard's interrupt");
}

#[test]
fn a_missing_mouse_leaves_its_port_off_and_the_keyboard_works() {
    let mut f = Fake::pc();
    f.aux_dev = false;
    let found = init(&io(&mut f), SPINS).unwrap();
    assert!(found.kbd && !found.aux);
    assert!(!f.aux_on, "an unanswering port is disabled");
    assert_ne!(f.cfg & 0x20, 0);
    enable_irqs(&io(&mut f), SPINS, &found).unwrap();
    assert_eq!(f.cfg & 0x03, 0x01);
}

#[test]
fn a_missing_keyboard_leaves_the_mouse_alone() {
    let mut f = Fake::pc();
    f.kbd_dev = false;
    let found = init(&io(&mut f), SPINS).unwrap();
    assert!(!found.kbd && found.aux);
    assert!(!f.kbd_on);
}

#[test]
fn no_device_on_either_port_is_a_failure() {
    let mut f = Fake::pc();
    f.kbd_dev = false;
    f.aux_dev = false;
    assert_eq!(init(&io(&mut f), SPINS), Err(Fail::NoDevice));
    let mut f = Fake::pc();
    f.port_test = [1, 1];
    assert_eq!(init(&io(&mut f), SPINS), Err(Fail::NoDevice), "both interface tests failed");
}

#[test]
fn a_device_that_asks_for_a_resend_is_sent_the_byte_again() {
    // The keyboard answers its first command with 0xFE once.
    struct Resend(Fake, bool);
    impl Model for Resend {
        fn inb(&mut self, p: u16) -> u8 { self.0.inb(p) }
        fn outb(&mut self, p: u16, v: u8) {
            if p == PORT_DATA && v == 0xF4 && !self.1 && self.0.pending == Pending::None {
                self.1 = true;
                self.0.out.push_back((0xFE, false));
                return;
            }
            self.0.outb(p, v);
        }
    }
    let mut r = Resend(Fake::pc(), false);
    let found = init(&io(&mut r), SPINS).unwrap();
    assert!(found.kbd && r.0.kbd_stream, "the second try got through");
}
