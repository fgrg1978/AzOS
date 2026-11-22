// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SpacemiT K1 GPIO (`spacemit,k1-gpio`, `gpio@d4019000`).
//!
//! PXA-family block. Four banks of 32 pins, and every register is a set of
//! words, one per bank. Offsets come from Linux v7.2.9
//! `drivers/gpio/gpio-spacemit-k1.c` (`spacemit_gpio_k1_offsets`,
//! `k1_gpio_data`) and the binding `spacemit,k1-gpio.yaml`.
//!
//! | register | offset | access | use here |
//! |----------|--------|--------|----------|
//! | `GPLR` (port level)        | 0x00 | R  | [`K1Gpio::level`] |
//! | `GPDR` (port direction)    | 0x0c | RW | [`K1Gpio::set_output`] (1 = output. Linux calls it the `dirout` register of the generic chip) |
//! | `GPSR` (port set)          | 0x18 | W  | [`K1Gpio::set_level`] high (Linux passes it as `set`, with `GPIO_GENERIC_UNREADABLE_REG_SET`) |
//! | `GPCR` (port clear)        | 0x24 | W  | [`K1Gpio::set_level`] low (`clr`) |
//!
//! The bank of pin `n` is `n / 32`. Its word sits at `bank_offsets[bank] +
//! register`, with `bank_offsets = {0x0, 0x4, 0x8, 0x100}` (`k1_gpio_data`).
//! Banks 0..2 interleave. The three words of one register are 4 bytes apart,
//! and the registers themselves are 0x0c apart. Bank 3 has a set of its own
//! at 0x100.
//!
//! The edge block is for the kill switch. One shared line (the node's
//! `interrupts`). The binding allows edges only, no level interrupts. Verify
//! on silicon.
//!
//! | register | offset | access | use here |
//! |----------|--------|--------|----------|
//! | `GEDR` (edge detect status) | 0x48 | R/W1C | [`K1Gpio::take`], [`K1Gpio::ack`] |
//! | `GSRER`/`GCRER` (set/clear rising-edge detect)  | 0x6c / 0x78 | W | [`K1Gpio::set_both_edges`] |
//! | `GSFER`/`GCFER` (set/clear falling-edge detect) | 0x84 / 0x90 | W | [`K1Gpio::set_both_edges`] |
//! | `GAPMASK` (interrupt mask, 1 = unmasked)        | 0x9c | RW | [`K1Gpio::set_unmasked`] |
//!
//! An enabled edge latches `GEDR` even when the pin is masked. The Linux
//! handler reads `GEDR` and keeps the bits its own mask allows, so an edge
//! that arrives masked is still there at unmask. These registers stay
//! untouched until [`K1Gpio::edge_irq_init`], and the kernel calls that
//! before it routes the line. A pin the firmware left armed raises nothing
//! in the meantime.
//!
//! `GPSR` and `GPCR` are set/clear registers. Writing bit `b` changes pin `b`
//! only. There is no read-modify-write of a word shared with 31 other pins
//! on the level path, so `gpio_write_panic` (the panic handler's e-stop
//! drive) needs no lock and cannot lose a neighbour's update. Direction is
//! the exception. It reads and writes `GPDR`, and the caller serializes that.
//!
//! The window is the controller's `azos_drvkit::Mmio`. Host tests
//! (`tests/host/drivers-tests`, `gpio_k1_tests`) run this file against a
//! model of the registers.

use azos_drvkit::Mmio;

/// Four banks of 32. The kernel exposes the first `gpio::GPIO_MAX_PINS`.
pub const PINS: u32 = 128;
pub const PINS_PER_BANK: u32 = 32;

/// Linux `k1_gpio_data.bank_offsets`. Bank 3 is off on its own at 0x100.
const BANK_OFFSETS: [usize; 4] = [0x00, 0x04, 0x08, 0x100];

/// Linux `spacemit_gpio_k1_offsets`.
mod reg {
    pub const GPLR: usize = 0x00;
    pub const GPDR: usize = 0x0c;
    pub const GPSR: usize = 0x18;
    pub const GPCR: usize = 0x24;
    pub const GEDR: usize = 0x48;
    pub const GSRER: usize = 0x6c;
    pub const GCRER: usize = 0x78;
    pub const GSFER: usize = 0x84;
    pub const GCFER: usize = 0x90;
    pub const GAPMASK: usize = 0x9c;
}


/// Byte offset of `register` for `pin`'s bank, and `pin`'s bit. `None` when
/// `pin` is not on this controller.
const fn locate(register: usize, pin: u32) -> Option<(usize, u32)> {
    if pin >= PINS {
        return None;
    }
    Some((BANK_OFFSETS[(pin / PINS_PER_BANK) as usize] + register, 1 << (pin % PINS_PER_BANK)))
}

/// Register window of `spacemit,k1-gpio`.
pub struct K1Gpio<B> {
    bus: B,
}

impl<B: Mmio> K1Gpio<B> {
    /// Wrap `bus` and write nothing. Direction and level stay as the firmware
    /// left them. Reset and power-enable lines are among those pins.
    pub const fn new(bus: B) -> Self {
        Self { bus }
    }

    /// `GPLR`, whichever direction the pin has. `None` if `pin` is not on
    /// this controller.
    pub fn level(&self, pin: u32) -> Option<bool> {
        let (off, bit) = locate(reg::GPLR, pin)?;
        Some(self.bus.read32(off) & bit != 0)
    }

    /// Drive the output latch high or low. One store to `GPSR` or `GPCR`.
    /// Nothing is read, so there is no lock and no neighbour in the word.
    pub fn set_level(&self, pin: u32, high: bool) -> bool {
        let Some((off, bit)) = locate(if high { reg::GPSR } else { reg::GPCR }, pin) else {
            return false;
        };
        self.bus.write32(off, bit);
        true
    }

    /// Read the level and write the other one. Two harts toggling this pin
    /// can disagree about where it ends. Each store still changes only this pin.
    pub fn toggle(&self, pin: u32) -> bool {
        match self.level(pin) {
            Some(now) => self.set_level(pin, !now),
            None => false,
        }
    }

    /// `output` sets the `GPDR` bit, otherwise it is cleared. The bank word
    /// is shared with 31 other pins, so the caller serializes direction
    /// changes (`gpio.rs` holds a lock). The word is read back. True only
    /// when `pin` ended up in the direction asked for. A stopped clock, or a
    /// pin this block does not have, comes back false.
    pub fn set_output(&self, pin: u32, output: bool) -> bool {
        let Some((off, bit)) = locate(reg::GPDR, pin) else {
            return false;
        };
        let cur = self.bus.read32(off);
        self.bus.write32(off, if output { cur | bit } else { cur & !bit });
        (self.bus.read32(off) & bit != 0) == output
    }

    /// `GPDR` bit for `pin`.
    pub fn is_output(&self, pin: u32) -> Option<bool> {
        let (off, bit) = locate(reg::GPDR, pin)?;
        Some(self.bus.read32(off) & bit != 0)
    }

    /// Run before the line is routed. In every bank, mask every pin, turn
    /// edge detect off, and clear edges the firmware left latched. Level and
    /// direction registers are left alone.
    pub fn edge_irq_init(&self) {
        for bank in BANK_OFFSETS {
            self.bus.write32(bank + reg::GAPMASK, 0);
            self.bus.write32(bank + reg::GCRER, !0);
            self.bus.write32(bank + reg::GCFER, !0);
            self.bus.write32(bank + reg::GEDR, !0);
        }
    }

    /// `on` arms both edges, otherwise neither. One store per edge, to a set
    /// or a clear register.
    pub fn set_both_edges(&self, pin: u32, on: bool) -> bool {
        let (rise, fall) = if on { (reg::GSRER, reg::GSFER) } else { (reg::GCRER, reg::GCFER) };
        let (Some((r, bit)), Some((f, _))) = (locate(rise, pin), locate(fall, pin)) else {
            return false;
        };
        self.bus.write32(r, bit);
        self.bus.write32(f, bit);
        true
    }

    /// `on` unmasks `pin`. `GAPMASK` is a read-modify-write of the bank word,
    /// so the caller serializes it. The handler masks under that same lock.
    pub fn set_unmasked(&self, pin: u32, on: bool) -> bool {
        let Some((off, bit)) = locate(reg::GAPMASK, pin) else { return false };
        let cur = self.bus.read32(off);
        self.bus.write32(off, if on { cur | bit } else { cur & !bit });
        true
    }

    /// Handler step for `pin`. If the edge is latched and the pin is unmasked
    /// (that is what raised the line), clear this bit of `GEDR` and mask the
    /// pin. The caller samples and unmasks later. An edge that latches during
    /// the mask stays in `GEDR` until then.
    pub fn take(&self, pin: u32) -> bool {
        let (Some((off, bit)), Some((mask, _))) = (locate(reg::GEDR, pin), locate(reg::GAPMASK, pin)) else {
            return false;
        };
        if self.bus.read32(off) & bit == 0 || self.bus.read32(mask) & bit == 0 {
            return false;
        }
        self.ack(pin);
        self.set_unmasked(pin, false)
    }

    /// Handler step for a pin that is only being counted. If the edge is
    /// latched and the pin is unmasked, clear it and leave the mask as it was.
    pub fn take_counted(&self, pin: u32) -> bool {
        let (Some((off, bit)), Some((mask, _))) = (locate(reg::GEDR, pin), locate(reg::GAPMASK, pin)) else {
            return false;
        };
        self.bus.read32(off) & bit != 0 && self.bus.read32(mask) & bit != 0 && self.ack(pin)
    }

    /// Clear `pin`'s latched edge. One store of its bit to `GEDR`
    /// (write-1-to-clear). No other pin is touched.
    pub fn ack(&self, pin: u32) -> bool {
        let Some((off, bit)) = locate(reg::GEDR, pin) else { return false };
        self.bus.write32(off, bit);
        true
    }
}
