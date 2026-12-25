// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A PL061 by its manual (DDI 0190): an edge latches raw status whatever the mask, the line is raw AND mask, a 1 to `IC` clears.

use super::pl061::{Key, ID};
use std::cell::RefCell;

#[derive(Default)]
struct Block {
    dir: u32,
    is: u32,
    ibe: u32,
    iev: u32,
    ie: u32,
    ris: u32,
    level: u32,
    other: bool,
}

#[derive(Default)]
struct Pl061(RefCell<Block>);

impl Pl061 {
    fn read(&self, off: usize) -> u32 {
        let b = self.0.borrow();
        match off {
            0x400 => b.dir,
            0x404 => b.is,
            0x408 => b.ibe,
            0x40c => b.iev,
            0x410 => b.ie,
            0x418 => b.ris & b.ie,
            0xfe0..=0xffc => u32::from(ID[(off - 0xfe0) / 4]) ^ u32::from(b.other),
            _ => panic!("read of {off:#x}"),
        }
    }
    fn write(&self, off: usize, v: u32) {
        let mut b = self.0.borrow_mut();
        match off {
            0x400 => b.dir = v,
            0x404 => b.is = v,
            0x408 => b.ibe = v,
            0x40c => b.iev = v,
            0x410 => b.ie = v,
            0x41c => b.ris &= !v,
            _ => panic!("write of {off:#x}"),
        }
    }
    fn drive(&self, pin: u32, high: bool) {
        let mut b = self.0.borrow_mut();
        let bit = 1 << pin;
        let moved = (b.level & bit != 0) != high;
        b.level = if high { b.level | bit } else { b.level & !bit };
        if moved && b.is & bit == 0 && (b.ibe & bit != 0 || (b.iev & bit != 0) == high) {
            b.ris |= bit;
        }
    }
    fn line(&self) -> bool {
        self.read(0x418) != 0
    }
}
registers32!(Pl061, read, write);

/// Canary `power-key-release-counts`: the release of the key is a second press.
#[test]
fn one_press_one_take() {
    for active_low in [false, true] {
        let dev = Pl061::default();
        // What a firmware may leave: every pin an unmasked level output, with a latched edge.
        *dev.0.borrow_mut() = Block { dir: 0xff, is: 0xff, ibe: 0xff, iev: 0, ie: 0xff, ris: 0xff, level: if active_low { 0xff } else { 0 }, other: false };
        let key = Key::arm(&dev, 3, active_low).unwrap();
        assert!(!dev.line() && !key.take(), "no press yet");
        assert_eq!((dev.0.borrow().dir & 8, dev.0.borrow().ie), (0, 8), "an input, and the only pin that interrupts");
        dev.drive(3, !active_low);
        assert!(dev.line() && key.take());
        assert!(!dev.line() && !key.take(), "the line drops with the take");
        dev.drive(3, active_low);
        dev.drive(5, active_low);
        dev.drive(5, !active_low);
        assert!(!dev.line() && !key.take(), "a release, and another pin");
    }
    assert!(Key::arm(&Pl061::default(), 8, false).is_none());
    let other = Pl061::default();
    other.0.borrow_mut().other = true;
    assert!(Key::arm(&other, 3, false).is_none(), "another block's registers");
    assert_eq!(other.0.borrow().ie, 0);
}
