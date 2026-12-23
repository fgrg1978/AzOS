// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SpacemiT K1 GPIO (`spacemit,k1-gpio`, `gpio@d4019000`). Offsets from Linux v7.3.10 `gpio-spacemit-k1.c` and `spacemit,k1-gpio.yaml`.
//! Banks 0..2 interleave: the three words of one register are 4 bytes apart, and the registers are 0x0c apart. Bank 3 sits at 0x100.
//! `GPLR` is read-only. `GPDR` is read-write, 1 = output. `GPSR` and `GPCR` are write-only set/clear: bit `b` changes pin `b` only. `GEDR` is write-1-to-clear. `GAPMASK` is read-write, 1 = unmasked.
//! An enabled edge latches in `GEDR` even while the pin is masked, so it is still there at unmask. The binding allows edges only, no level interrupts. Verify on silicon.
//! Edge registers stay untouched until [`K1Gpio::edge_irq_init`], before the line is routed, so a pin the firmware left armed raises nothing until then. `GPDR` is the one read-modify-write, and the caller serializes it.

use azos_drvkit::Mmio;

/// Four banks of 32. The kernel exposes the first `gpio::GPIO_MAX_PINS`.
pub const PINS: u32 = 128;
pub const PINS_PER_BANK: u32 = 32;

/// Linux `k1_gpio_data.bank_offsets`. Bank 3 is alone at 0x100.
const BANK_OFFSETS: [usize; 4] = [0x00, 0x04, 0x08, 0x100];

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


const fn locate(register: usize, pin: u32) -> Option<(usize, u32)> {
    if pin >= PINS {
        return None;
    }
    Some((BANK_OFFSETS[(pin / PINS_PER_BANK) as usize] + register, 1 << (pin % PINS_PER_BANK)))
}

pub struct K1Gpio<B> {
    bus: B,
}

impl<B: Mmio> K1Gpio<B> {
    /// Wrap `bus` and write nothing. Reset and power-enable lines keep the direction and level the firmware left.
    pub const fn new(bus: B) -> Self {
        Self { bus }
    }

    /// Level from `GPLR`, input or output. `None` if `pin` is not on this controller.
    pub fn level(&self, pin: u32) -> Option<bool> {
        let (off, bit) = locate(reg::GPLR, pin)?;
        Some(self.bus.read32(off) & bit != 0)
    }

    /// One store to `GPSR` or `GPCR`. Nothing is read, so there is no lock and the write cannot disturb a neighbour.
    pub fn set_level(&self, pin: u32, high: bool) -> bool {
        let Some((off, bit)) = locate(if high { reg::GPSR } else { reg::GPCR }, pin) else {
            return false;
        };
        self.bus.write32(off, bit);
        true
    }

    /// Read the level, then write the other one. Two harts toggling this pin can disagree about where it ends. Each store still changes only this pin.
    pub fn toggle(&self, pin: u32) -> bool {
        match self.level(pin) {
            Some(now) => self.set_level(pin, !now),
            None => false,
        }
    }

    /// Set or clear the `GPDR` bit. The bank word is shared with 31 other pins, so the caller serializes. True only when the read-back matches. A stopped clock, or a pin this block does not have, comes back false.
    pub fn set_output(&self, pin: u32, output: bool) -> bool {
        let Some((off, bit)) = locate(reg::GPDR, pin) else {
            return false;
        };
        let cur = self.bus.read32(off);
        self.bus.write32(off, if output { cur | bit } else { cur & !bit });
        (self.bus.read32(off) & bit != 0) == output
    }

    pub fn is_output(&self, pin: u32) -> Option<bool> {
        let (off, bit) = locate(reg::GPDR, pin)?;
        Some(self.bus.read32(off) & bit != 0)
    }

    /// Call before the line is routed. In every bank, mask every pin, turn edge detect off, and clear edges the firmware left latched. Level and direction stay as they are.
    pub fn edge_irq_init(&self) {
        for bank in BANK_OFFSETS {
            self.bus.write32(bank + reg::GAPMASK, 0);
            self.bus.write32(bank + reg::GCRER, !0);
            self.bus.write32(bank + reg::GCFER, !0);
            self.bus.write32(bank + reg::GEDR, !0);
        }
    }

    /// `on` arms both edges, otherwise neither. Each edge is one store to a set or clear register.
    pub fn set_both_edges(&self, pin: u32, on: bool) -> bool {
        let (rise, fall) = if on { (reg::GSRER, reg::GSFER) } else { (reg::GCRER, reg::GCFER) };
        let (Some((r, bit)), Some((f, _))) = (locate(rise, pin), locate(fall, pin)) else {
            return false;
        };
        self.bus.write32(r, bit);
        self.bus.write32(f, bit);
        true
    }

    /// `on` unmasks `pin` (`GAPMASK` 1 = unmasked). The bank word is a read-modify-write, so the caller serializes it. The handler masks under that same lock.
    pub fn set_unmasked(&self, pin: u32, on: bool) -> bool {
        let Some((off, bit)) = locate(reg::GAPMASK, pin) else { return false };
        let cur = self.bus.read32(off);
        self.bus.write32(off, if on { cur | bit } else { cur & !bit });
        true
    }

    /// If the edge is latched and the pin is unmasked, clear that `GEDR` bit and mask the pin. The caller samples and unmasks later. An edge that latches during the mask stays in `GEDR`.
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

    /// If the edge is latched and the pin is unmasked, clear it and leave the mask alone.
    pub fn take_counted(&self, pin: u32) -> bool {
        let (Some((off, bit)), Some((mask, _))) = (locate(reg::GEDR, pin), locate(reg::GAPMASK, pin)) else {
            return false;
        };
        self.bus.read32(off) & bit != 0 && self.bus.read32(mask) & bit != 0 && self.ack(pin)
    }

    /// Clear `pin`'s latched edge with one write-1-to-clear store of its bit. No other pin is touched.
    pub fn ack(&self, pin: u32) -> bool {
        let Some((off, bit)) = locate(reg::GEDR, pin) else { return false };
        self.bus.write32(off, bit);
        true
    }
}
