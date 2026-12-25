// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A controller that writes events as fast as they are read.

use std::cell::Cell;
use std::rc::Rc;

use azos_usb::hw::{DmaBuf, Memory};
use azos_usb::xhci::dbc::Dbc;
use azos_usb::xhci::Xhci;

use crate::mock::{Config, Hw, MockMem};

const LAP: u32 = 256;

/// While `on`, each event the driver is about to read has just been written: a command completion nobody waits for.
#[derive(Clone)]
struct Tap {
    on: Rc<Cell<bool>>,
    read: Rc<Cell<u32>>,
    cycle: Rc<Cell<bool>>,
}

struct Flood(MockMem, Tap);

impl Memory for Flood {
    fn aim(&mut self, index: u8) -> Option<u64> {
        self.0.aim(index)
    }
    fn alloc_region(&self, len: usize, align: usize, mask: u64) -> Option<DmaBuf> {
        self.0.alloc_region(len, align, mask)
    }
    fn free_region(&self, b: DmaBuf) {
        self.0.free_region(b)
    }
    fn quarantine(&self) {
        self.0.quarantine()
    }
    fn enable(&self) -> bool {
        self.0.enable()
    }
    fn to_device(&self, cpu: *const u8, len: usize) {
        self.0.to_device(cpu, len)
    }
    fn from_device(&self, cpu: *const u8, len: usize) {
        self.0.from_device(cpu, len);
        let t = &self.1;
        if len != 16 || !t.on.get() {
            return;
        }
        t.read.set(t.read.get() + 1);
        assert!(t.read.get() < 10_000_000, "it never stops reading");
        let words = [0, 0, 1 << 24, 33 << 10 | t.cycle.get() as u32];
        for (i, w) in words.into_iter().enumerate() {
            // SAFETY: the driver is about to read these 16 bytes of its event ring.
            unsafe { std::ptr::write_volatile((cpu as *mut u32).add(i), w) };
        }
        if cpu as usize % 4096 == 4096 - 16 {
            t.cycle.set(!t.cycle.get());
        }
    }
}

fn flood(hw: &Rc<Hw>) -> (Flood, Tap) {
    let t = Tap { on: Rc::new(Cell::new(false)), read: Rc::default(), cycle: Rc::new(Cell::new(true)) };
    (Flood(hw.mem(), t.clone()), t)
}

#[test]
fn endless_events_end_a_look() {
    let hw = Hw::new(Config::default());
    let (mem, tap) = flood(&hw);
    let mut x = Xhci::new(hw.regs(), hw.window(), mem, hw.clock(), u64::MAX, false).unwrap();
    tap.on.set(true);
    for look in 1..=3 {
        x.poll();
        assert!(tap.read.get() <= look * LAP, "{} events in {look} looks", tap.read.get());
    }
}

#[test]
fn endless_events_end_last_words() {
    let hw = Hw::new(Config { dbc: true, ..Config::default() });
    let (mem, tap) = flood(&hw);
    assert!(mem.enable());
    let mut d = Dbc::new(hw.regs(), hw.window(), mem, hw.clock(), u64::MAX, false).ok().expect("a debug capability");
    hw.debug_cable(true);
    tap.on.set(true);
    let (start, mut said) = (hw.now.get(), false);
    let sent = d.write_now(|b| {
        let n = if said { 0 } else { 4 };
        b[..n].copy_from_slice(&b"halt"[..n]);
        said = true;
        n
    });
    assert!(!sent && hw.now.get() - start < 50_000);
}
