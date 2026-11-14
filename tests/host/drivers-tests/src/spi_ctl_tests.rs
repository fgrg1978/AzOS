// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `crates/drivers/bus/src/spi_ctl.rs`: the bus rules every SPI master runs
//! under, the `cs-gpios` decoding, and the GPIO pins the chip-select tests of
//! both drivers read (`pins`).

use crate::spi_ctl::{
    decode_cs_gpios, wire_budget_us, Bus, Cs, CsEntry, CsGpioSpec, CsGpios, Lines, Master, Setup, SpiError, MAX_CS,
};

/// The GPIO pins a test's chip selects drive: one level per pin and every
/// change in order, per test thread.
pub mod pins {
    use std::cell::RefCell;
    use std::collections::HashMap;

    thread_local! {
        static LEVEL: RefCell<HashMap<u32, bool>> = RefCell::new(HashMap::new());
        static LOG: RefCell<Vec<(u32, bool)>> = const { RefCell::new(Vec::new()) };
        static BROKEN: RefCell<Vec<u32>> = const { RefCell::new(Vec::new()) };
    }

    /// The `CsDrive` the tests hand the drivers.
    pub fn drive(pin: u32, high: bool) -> bool {
        if BROKEN.with(|b| b.borrow().contains(&pin)) {
            return false;
        }
        LEVEL.with(|l| l.borrow_mut().insert(pin, high));
        LOG.with(|l| l.borrow_mut().push((pin, high)));
        true
    }

    /// The pin's level; a pin never driven floats high (pulled up).
    pub fn high(pin: u32) -> bool {
        LEVEL.with(|l| l.borrow().get(&pin).copied().unwrap_or(true))
    }

    pub fn take_log() -> Vec<(u32, bool)> {
        LOG.with(|l| core::mem::take(&mut *l.borrow_mut()))
    }

    pub fn break_pin(pin: u32) {
        BROKEN.with(|b| b.borrow_mut().push(pin));
    }
}

/// A master that records what the bus asked of it and drives its chip
/// select through the lines, as both drivers do.
struct Fake {
    lines: Lines,
    frame: usize,
    slowest: u32,
    calls: Vec<(Cs, Setup, usize, bool)>,
    fail: bool,
}

impl Master for Fake {
    fn lines(&self) -> &Lines {
        &self.lines
    }
    fn rate(&self, hz: u32) -> Option<u32> {
        (hz >= self.slowest).then_some(hz)
    }
    fn xfer(&mut self, cs: Cs, s: Setup, tx: &[u8], rx: &mut [u8], keep: bool) -> Result<(), SpiError> {
        self.calls.push((cs, s, tx.len(), keep));
        self.lines.set(cs, true);
        rx.copy_from_slice(tx);
        if self.fail || !keep {
            self.lines.set(cs, false);
        }
        if self.fail { Err(SpiError::Timeout) } else { Ok(()) }
    }
    fn native_frame(&self) -> usize {
        self.frame
    }
}

/// Native line 0, GPIO 7 at index 1, nothing at index 2.
fn bus() -> Bus<Fake> {
    let mut g = CsGpios { drive: Some(pins::drive), ..CsGpios::default() };
    g.entries[0] = Some(CsEntry::Native);
    g.entries[1] = Some(CsEntry::Gpio(7));
    g.entries[2] = Some(CsEntry::Unusable);
    let lines = Lines::build(3, &g);
    Bus::new(Fake { lines, frame: 8, slowest: 1_000, calls: Vec::new(), fail: false })
}

#[test]
fn the_lines_follow_cs_gpios_index_by_index() {
    let b = bus();
    let l = b.m.lines();
    assert_eq!(l.get(0), Some(Cs::Native(0)));
    assert_eq!(l.get(1), Some(Cs::Gpio(7)), "a GPIO entry takes its index");
    assert_eq!(l.get(2), None, "a GPIO the kernel cannot drive is no chip select, not the native line");
    assert_eq!(l.get(3), None, "past the native lines and the list: none");
}

#[test]
fn cs_gpios_decodes_by_each_controllers_cell_count() {
    let be = |v: &[u32]| v.iter().flat_map(|c| c.to_be_bytes()).collect::<Vec<u8>>();
    // <&gpio 49 1>, <0>, <&gpio3 2 5 0>: two cells under phandle 1, three under 9.
    let v = be(&[1, 49, 1, 0, 9, 2, 5, 0]);
    let cells = |ph: u32| match ph {
        1 => Some(2),
        9 => Some(3),
        _ => None,
    };
    let (specs, n) = decode_cs_gpios(&v, cells).expect("parses");
    assert_eq!(n, 3);
    assert_eq!(specs[0], Some(CsGpioSpec { parent: 1, cells: [49, 1, 0], n: 2 }));
    assert_eq!(specs[1], None, "a 0 phandle is the native line of that index");
    assert_eq!(specs[2], Some(CsGpioSpec { parent: 9, cells: [2, 5, 0], n: 3 }));
    assert!(decode_cs_gpios(&be(&[4, 1, 0]), cells).is_none(), "an unknown controller");
    assert!(decode_cs_gpios(&be(&[1, 49]), cells).is_none(), "a short entry");
    assert!(decode_cs_gpios(&be(&[0; MAX_CS + 1]), cells).is_none(), "more entries than chip selects");
}

/// **Canary** `spi-hold-canary`: the bus lets another chip select clock while
/// one is held, and the third assertion goes red.
#[test]
fn a_held_chip_select_owns_the_bus_until_it_is_given_back() {
    let mut b = bus();
    let _ = pins::take_log();
    assert_eq!(b.apply(0, 0, 1_000_000, true), Err(SpiError::CannotHold), "a native line cannot be held");
    assert_eq!(b.apply(1, 0, 1_000_000, true), Ok(()));
    assert_eq!(b.apply(0, 0, 1_000_000, false), Err(SpiError::Held), "another chip select while one is held");
    let (mut rx1, mut rx2) = ([0u8; 3], [0u8; 2]);
    assert_eq!(b.transfer(1, &[1, 2, 3], &mut rx1), Ok(()));
    assert_eq!(b.transfer(1, &[4, 5], &mut rx2), Ok(()));
    assert!(!pins::high(7), "held between the transfers");
    assert_eq!(b.transfer(0, &[9], &mut [0]), Err(SpiError::Held));
    assert_eq!(b.apply(1, 0, 1_000_000, false), Ok(()));
    assert!(pins::high(7), "given back: released");
    assert_eq!(b.held(), None);
    assert_eq!(b.apply(0, 0, 1_000_000, false), Ok(()), "the bus is free again");
    assert!(b.m.calls.iter().all(|c| c.3), "both transfers kept the line");
}

#[test]
fn a_failed_transfer_ends_the_hold() {
    let mut b = bus();
    b.apply(1, 0, 1_000_000, true).unwrap();
    b.m.fail = true;
    assert_eq!(b.transfer(1, &[1], &mut [0]), Err(SpiError::Timeout));
    assert_eq!(b.held(), None, "a torn transaction does not keep the bus");
    assert!(pins::high(7));
}

#[test]
fn a_setup_is_refused_whole() {
    let mut b = bus();
    assert_eq!(b.apply(5, 0, 1_000_000, false), Err(SpiError::NoChipSelect));
    assert_eq!(b.apply(0, 4, 1_000_000, false), Err(SpiError::Mode));
    assert_eq!(b.apply(0, 0, 999, false), Err(SpiError::Clock), "below the slowest the divider makes");
    assert_eq!(b.programmed(), None, "nothing kept from a refusal");
    b.apply(0, 3, 2_000_000, false).unwrap();
    assert_eq!(b.programmed(), Some((0, Setup { mode: 3, hz: 2_000_000 })));
    assert_eq!(b.transfer(0, &[1, 2], &mut [0]), Err(SpiError::Length));
    assert_eq!(b.transfer(0, &[], &mut []), Err(SpiError::Length));
}

/// **Canary** `spi-native-frame-canary`: a native chip select is handed more
/// than one FIFO, and the first assertion goes red.
#[test]
fn a_native_chip_select_frames_one_fifo() {
    let mut b = bus();
    b.apply(0, 0, 1_000_000, false).unwrap();
    assert_eq!(b.transfer(0, &[0; 9], &mut [0; 9]), Err(SpiError::TooLong));
    assert_eq!(b.transfer(0, &[0; 8], &mut [0; 8]), Ok(()));
    b.apply(1, 0, 1_000_000, false).unwrap();
    assert_eq!(b.transfer(1, &[0; 64], &mut [0; 64]), Ok(()), "a GPIO frames any length");
}

#[test]
fn the_wait_bound_follows_the_wire_time() {
    assert_eq!(wire_budget_us(1, 8_000_000), 2 + 50);
    assert_eq!(wire_budget_us(64, 1_000_000), 2 * 512 + 50);
    assert_eq!(wire_budget_us(3, 1_000), 2 * 24_000 + 50);
}
