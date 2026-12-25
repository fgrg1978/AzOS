// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PS/2 and virtio-input over fake devices, from the interrupt to the console and to the digits kept for a trusted code.

use super::i8042::{PORT_CMD, ST_OBF};
use super::input_events::TURN;
use super::uart::RX;
use super::virtio::input_cfg::Kind;
use super::virtio::{input, VirtqUsedElem};
use super::virtq_tests::queue;
use super::vouch::KEYS;
use super::{events, ps2};
use azos_drvkit::PortIo;
use azos_input_wire::event::{EV_KEY, KEY_LEFTALT, KEY_LEFTCTRL};
use std::cell::RefCell;
use std::collections::VecDeque;

const KEY_4: u16 = 5;
const KEY_7: u16 = 8;
const LINE: u32 = 40;
const EVENTS: usize = 16;

/// What the console got, taken.
fn console() -> Vec<u8> {
    RX.with(|r| std::mem::take(&mut *r.borrow_mut()))
}

fn kept() -> Vec<(u8, bool)> {
    KEYS.take().collect()
}

/// A keyboard types `4`, `4` with Ctrl and Alt held, and `7`. `key(code, down)` is one of its events.
fn types_a_code(mut key: impl FnMut(u16, bool)) {
    let _turn = TURN.lock();
    assert!(events::console_holds());
    let mut stroke = |code| {
        key(code, true);
        key(code, false);
    };
    console();
    KEYS.watch(true);
    stroke(KEY_4);
    assert_eq!((console(), kept()), (b"4".to_vec(), vec![(b'4', false)]), "typed plainly: the console's, and noted");
    key(KEY_LEFTCTRL, true);
    key(KEY_LEFTALT, true);
    key(KEY_4, true);
    key(KEY_4, false);
    assert_eq!((console(), kept()), (vec![], vec![(b'4', true)]), "for the new device alone");
    key(KEY_LEFTALT, false);
    key(KEY_LEFTCTRL, false);
    KEYS.watch(false);
    key(KEY_7, true);
    key(KEY_7, false);
    assert_eq!((console(), kept()), (b"7".to_vec(), vec![]), "no code on the screen");
}

/// The i8042 with these bytes from its keyboard.
struct Ports(RefCell<VecDeque<u8>>);

impl PortIo for Ports {
    fn inb(&self, port: u16) -> u8 {
        let mut q = self.0.borrow_mut();
        if port == PORT_CMD { if q.is_empty() { 0 } else { ST_OBF } } else { q.pop_front().unwrap_or(0) }
    }
    fn outb(&self, _port: u16, _v: u8) {}
}

#[test]
fn ps2_shows_its_keys_first() {
    types_a_code(|code, down| {
        // Scancode set 2.
        let make = match code {
            KEY_4 => 0x25,
            KEY_7 => 0x3d,
            KEY_LEFTCTRL => 0x14,
            _ => 0x11,
        };
        let bytes = if down { vec![make] } else { vec![0xf0, make] };
        ps2::drain(&Ports(RefCell::new(bytes.into())));
    });
}

#[test]
fn virtio_input_shows_its_keys_first() {
    let regs = Box::leak(Box::new([0u32; 256])).as_mut_ptr();
    let vq = queue(EVENTS as u16);
    let (used, avail) = (vq.used, vq.avail);
    let buf = input::adopt(0, regs, vq, Kind::Keyboard, LINE);
    let mut sent = 0u16;
    types_a_code(|code, down| {
        // SAFETY: the rings are leaked and the buffer is the driver's static; nothing else touches them now.
        unsafe {
            buf.write_volatile([EV_KEY as u32 | (code as u32) << 16, down as u32]);
            (*used).ring[sent as usize % EVENTS] = VirtqUsedElem { id: 0, len: 8 };
            sent += 1;
            (*used).idx = sent;
        }
        assert!(input::irq(LINE).is_some(), "the line is the device's");
        // SAFETY: as above.
        assert_eq!(unsafe { (*avail).idx }, sent, "the buffer goes back, whoever got the key");
    });
    input::irq_line_off(0);
}
