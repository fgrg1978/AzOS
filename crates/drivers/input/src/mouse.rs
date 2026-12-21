// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PS/2 mouse packets, turned into evdev events.
//! Device Y grows upward, and the wheel grows toward the user. Evdev `REL_Y`
//! and `REL_WHEEL` grow the other way, so both are negated.
//! A leading byte with the sync bit clear is not a packet start. Drop it and
//! wait for a byte that has the bit.
//! An overflow bit means that axis moved past 9 bits. Drop the axis. The
//! buttons in the same packet are still reported.
//! Nothing downstream reads `EV_SYN`, so none is emitted.

pub use super::keymap::{BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, REL_WHEEL, REL_X, REL_Y};
use super::keymap::{EV_KEY, EV_REL};

const SYNC: u8 = 0x08;

#[derive(Clone, Copy, Debug, Default)]
pub struct Decoder {
    pkt: [u8; 4],
    have: usize,
    /// Four-byte packets (IntelliMouse). Three bytes when this is clear.
    wheel: bool,
    /// Last button mask: bit 0 left, 1 right, 2 middle.
    buttons: u8,
    pub resyncs: u32,
}

impl Decoder {
    pub const fn new() -> Self {
        Decoder { pkt: [0; 4], have: 0, wheel: false, buttons: 0, resyncs: 0 }
    }

    /// Four-byte packets when the mouse answered as a wheel mouse.
    pub fn set_wheel(&mut self, on: bool) {
        self.wheel = on;
        self.have = 0;
    }

    /// One byte from the mouse. A finished packet calls `emit` once per event.
    pub fn feed(&mut self, b: u8, mut emit: impl FnMut(u16, u16, u32)) {
        if self.have == 0 && b & SYNC == 0 {
            self.resyncs += 1;
            return;
        }
        self.pkt[self.have] = b;
        self.have += 1;
        if self.have < if self.wheel { 4 } else { 3 } {
            return;
        }
        self.have = 0;
        let [flags, x, y, z] = self.pkt;
        if flags & 0x40 == 0 {
            let dx = x as i32 - if flags & 0x10 != 0 { 256 } else { 0 };
            if dx != 0 {
                emit(EV_REL, REL_X, dx as u32);
            }
        }
        if flags & 0x80 == 0 {
            let dy = -(y as i32 - if flags & 0x20 != 0 { 256 } else { 0 });
            if dy != 0 {
                emit(EV_REL, REL_Y, dy as u32);
            }
        }
        if self.wheel {
            let dz = ((z << 4) as i8 >> 4) as i32;
            if dz != 0 {
                emit(EV_REL, REL_WHEEL, (-dz) as u32);
            }
        }
        let now = flags & 0x07;
        let changed = now ^ self.buttons;
        self.buttons = now;
        for (bit, code) in [(0x01, BTN_LEFT), (0x02, BTN_RIGHT), (0x04, BTN_MIDDLE)] {
            if changed & bit != 0 {
                emit(EV_KEY, code, (now & bit != 0) as u32);
            }
        }
    }
}
