// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The Intel SMBus controller over a model of its ports: the semaphore that a read takes, a transaction that runs when
//! START is written and ends some looks later, and devices with 256 registers behind it.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

use azos_drvkit::PortIo;

use crate::smbus_i801::{io_base, kind_name, may_write, module_kind, Fault, Host};

const BASE: u16 = 0xB100;
const IN_USE: u8 = 1 << 6;

#[derive(Default)]
struct Chipset {
    regs: RefCell<[u8; 16]>,
    in_use: Cell<bool>,
    left: Cell<u32>,
    hang: Cell<bool>,
    outcome: Cell<u8>,
    devices: RefCell<BTreeMap<u8, Vec<u8>>>,
    /// Address byte and control byte of every transaction started.
    bus: RefCell<Vec<(u8, u8)>>,
}

impl Chipset {
    fn with(devices: &[(u8, Vec<u8>)]) -> Self {
        let c = Chipset::default();
        c.devices.borrow_mut().extend(devices.iter().cloned());
        c
    }

    fn transact(&self, cnt: u8) {
        let mut r = self.regs.borrow_mut();
        self.bus.borrow_mut().push((r[4], cnt));
        self.left.set(3);
        let (addr, read, reg) = (r[4] >> 1, r[4] & 1 != 0, usize::from(r[3]));
        let mut devices = self.devices.borrow_mut();
        let Some(d) = devices.get_mut(&addr) else { return self.outcome.set(1 << 2) };
        let n = match cnt >> 2 & 7 { 1 => 0, 2 => 1, 3 => 2, p => panic!("protocol {p} is not one of the driver's") };
        for i in 0..n {
            if read { r[5 + i] = d[(reg + i) & 0xFF] } else { d[(reg + i) & 0xFF] = r[5 + i] }
        }
        self.outcome.set(1 << 1);
    }
}

impl PortIo for Chipset {
    fn inb(&self, port: u16) -> u8 {
        let reg = usize::from(port - BASE);
        if reg != 0 {
            return self.regs.borrow()[reg];
        }
        let busy = self.left.get() != 0;
        if busy && !self.hang.get() {
            self.left.set(self.left.get() - 1);
            if self.left.get() == 0 {
                self.regs.borrow_mut()[0] |= self.outcome.get();
            }
        }
        let held = self.in_use.replace(true);
        self.regs.borrow()[0] | u8::from(self.left.get() != 0) | if held { IN_USE } else { 0 }
    }

    fn outb(&self, port: u16, v: u8) {
        let reg = usize::from(port - BASE);
        match reg {
            0 => {
                self.regs.borrow_mut()[0] &= !v;
                if v & IN_USE != 0 {
                    self.in_use.set(false);
                }
            }
            2 if v & 2 != 0 => self.left.set(0),
            2 if v & 1 << 6 != 0 => self.transact(v),
            _ => self.regs.borrow_mut()[reg] = v,
        }
    }
}

fn looks(n: u32) -> impl FnMut() -> bool {
    let mut left = n;
    move || {
        left = left.saturating_sub(1);
        left != 0
    }
}

fn counting() -> Vec<u8> {
    (0..=255).collect()
}

// covers: CONFIG_SMBUS_I801 test
#[test]
fn smbus_reads_words_then_byte() {
    let c = Chipset::with(&[(0x2C, counting())]);
    let h = Host::new(&c, BASE);
    let mut buf = [0; 5];
    assert_eq!(h.read(0x2C, 0x10, &mut buf, &mut looks(100)), Ok(()));
    assert_eq!(buf, [0x10, 0x11, 0x12, 0x13, 0x14]);
    assert_eq!(*c.bus.borrow(), [(0x59, 0x4C), (0x59, 0x4C), (0x59, 0x48)]);
    assert!(!c.in_use.get(), "the semaphore goes back to the firmware");
    assert_eq!(h.read(0x2C, 0xFF, &mut [0; 2], &mut looks(100)), Err(Fault::BadLength));
    assert_eq!(h.read(0x2C, 0, &mut [], &mut looks(100)), Err(Fault::BadLength));
}

#[test]
fn smbus_writes_reach_the_register() {
    let c = Chipset::with(&[(0x2C, vec![0; 256])]);
    let h = Host::new(&c, BASE);
    assert_eq!(h.write(0x2C, &[4, 0xAA], &mut looks(100)), Ok(()));
    assert_eq!(h.write(0x2C, &[8, 0xBB, 0xCC], &mut looks(100)), Ok(()));
    let d = c.devices.borrow()[&0x2C].clone();
    assert_eq!((d[4], d[5], d[8], d[9]), (0xAA, 0, 0xBB, 0xCC));
    assert_eq!(h.write(0x2C, &[0, 1, 2, 3], &mut looks(100)), Err(Fault::BadLength));
    assert_eq!(h.write(0x2D, &[4, 1], &mut looks(100)), Err(Fault::NoAnswer));
}

#[test]
fn memory_modules_are_never_written() {
    let c = Chipset::with(&[(0x50, counting()), (0x36, counting()), (0x31, counting())]);
    let h = Host::new(&c, BASE);
    for (addr, data) in [(0x50, &[0, 0][..]), (0x50, &[0]), (0x57, &[0, 0, 0]), (0x31, &[0]), (0x36, &[0, 0])] {
        assert_eq!(h.write(addr, data, &mut looks(100)), Err(Fault::Protected), "{addr:#x} {data:?}");
    }
    assert!(c.bus.borrow().is_empty(), "refused before the bus");
    assert_eq!(h.write(0x36, &[0], &mut looks(100)), Ok(()), "a DDR4 module's page select");
    let open: Vec<u8> = (0..0x80).filter(|&a| may_write(a, 2)).collect();
    let others: Vec<u8> = (0..0x10).chain(0x20..0x30).chain(0x38..0x40).chain(0x68..0x80).collect();
    assert_eq!(open, others, "every address with no chip of a module, and no other");
}

/// Nothing goes out on the bus to any slot of the chip whose type code is `code`.
fn chip_takes_no_write(code: u8) {
    let slots: Vec<(u8, Vec<u8>)> = (0..8).map(|slot| (code << 3 | slot, counting())).collect();
    let c = Chipset::with(&slots);
    let h = Host::new(&c, BASE);
    for (addr, _) in &slots {
        for data in [&[0, 0][..], &[0, 0, 0]] {
            assert_eq!(h.write(*addr, data, &mut looks(100)), Err(Fault::Protected), "{addr:#x}");
        }
    }
    assert!(c.bus.borrow().is_empty());
}

#[test]
fn module_sensors_refuse_writes() {
    chip_takes_no_write(0b0010);
}

#[test]
fn ddr4_sensors_refuse_writes() {
    chip_takes_no_write(0b0011);
}

#[test]
fn second_sensors_refuse_writes() {
    chip_takes_no_write(0b0110);
}

#[test]
fn first_regulators_refuse_writes() {
    chip_takes_no_write(0b1001);
}

#[test]
fn second_regulators_refuse_writes() {
    chip_takes_no_write(0b1000);
}

#[test]
fn third_regulators_refuse_writes() {
    chip_takes_no_write(0b1100);
}

#[test]
fn module_hubs_refuse_writes() {
    chip_takes_no_write(0b1010);
}

#[test]
fn clock_drivers_refuse_writes() {
    chip_takes_no_write(0b1011);
}

#[test]
fn held_controller_is_not_touched() {
    let c = Chipset::with(&[(0x2C, counting())]);
    c.in_use.set(true);
    let h = Host::new(&c, BASE);
    assert_eq!(h.read(0x2C, 0, &mut [0], &mut looks(20)), Err(Fault::Busy));
    assert!(c.bus.borrow().is_empty() && c.in_use.get());
    assert!(h.reset(&mut looks(20)), "attach frees what the firmware left");
    assert_eq!(h.read(0x2C, 0, &mut [0], &mut looks(20)), Ok(()));
}

#[test]
fn busy_controller_is_left_alone() {
    let c = Chipset::with(&[]);
    c.left.set(1);
    c.hang.set(true);
    assert!(!Host::new(&c, BASE).reset(&mut looks(20)));
    assert_eq!(c.left.get(), 1, "another owner's transaction was killed");
    c.hang.set(false);
    assert!(Host::new(&c, BASE).reset(&mut looks(20)), "it ended in time");
}

#[test]
fn hung_transaction_is_killed() {
    let c = Chipset::with(&[(0x2C, counting())]);
    let h = Host::new(&c, BASE);
    c.hang.set(true);
    assert_eq!(h.read(0x2C, 0, &mut [0], &mut looks(20)), Err(Fault::Timeout));
    c.hang.set(false);
    assert_eq!(h.read(0x2C, 7, &mut [0], &mut looks(20)), Ok(()), "the next one runs");
}

#[test]
fn absent_device_does_not_answer() {
    let c = Chipset::with(&[(0x2C, counting())]);
    let h = Host::new(&c, BASE);
    assert!(h.present(0x2C, &mut looks(100)) && !h.present(0x2D, &mut looks(100)));
    assert!(c.bus.borrow().iter().all(|(a, _)| a & 1 == 1), "a probe only reads");
}

#[test]
fn module_types_ddr4_and_ddr5() {
    let mut ddr4 = vec![0; 256];
    ddr4[..3].copy_from_slice(&[0x23, 0x11, 0x0C]);
    let mut ddr5 = vec![0; 256];
    ddr5[..3].copy_from_slice(&[0x51, 0x18, 0x0C]);
    ddr5[0x82] = 0x12;
    let kind = |m: &[u8]| module_kind(|r| Some(m[usize::from(r)])).map(kind_name);
    assert_eq!((kind(&ddr4), kind(&ddr5), kind(&[0; 256])), (Some("DDR4"), Some("DDR5"), Some("blank")));
    assert_eq!(module_kind(|_| None), None);
}

#[test]
fn smbus_base_must_be_programmed() {
    assert_eq!(io_base(0xB101), Some(BASE));
    for bar in [0, 1, 0xB100, 0xFFFF_FFFF] {
        assert_eq!(io_base(bar), None, "{bar:#x}");
    }
}
