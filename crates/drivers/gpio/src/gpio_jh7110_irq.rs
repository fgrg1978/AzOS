// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! GPIO interrupt registers of the StarFive JH7110 sys pin controller
//! (`starfive,jh7110-sys-pinctrl`, `sysgpio: pinctrl@13040000`).
//!
//! `DOUT`, `DOEN` and `GPIOIN` live in `gpio.rs`. SoC pinctrl leaves this
//! block alone (`crates/drivers/soc/src/jh7110/iomux.rs` says "Not modelled").
//! Offsets are U-Boot v2025.07 `drivers/pinctrl/starfive/pinctrl-jh7110-sys.c`
//! (`JH7110_SYS_GPIOEN` through `JH7110_SYS_GPIOMIS1`). What each bit means
//! follows Linux `drivers/pinctrl/starfive/pinctrl-starfive-jh7110.c`
//! (`jh7110_irq_set_type`, `jh7110_irq_ack`, `jh7110_irq_mask`,
//! `jh7110_gpio_irq_handler`, and the sys driver's init). Verify on silicon.
//!
//! | register | offset | per pin | use here |
//! |----------|--------|---------|----------|
//! | `GPIOEN`  | 0x0dc | n/a | 1 = the block raises its interrupt at all |
//! | `GPIOIS`  | 0x0e0 | bit | 1 = edge-triggered (0 = level) |
//! | `GPIOIC`  | 0x0e8 | bit | clear the pin's latched edge: written 0 then 1 |
//! | `GPIOIBE` | 0x0f0 | bit | 1 = both edges (`GPIOIEV` ignored) |
//! | `GPIOIEV` | 0x0f8 | bit | 1 = rising / high, 0 = falling / low |
//! | `GPIOIE`  | 0x100 | bit | 1 = unmasked |
//! | `GPIOMIS` | 0x110 | bit | latched AND unmasked: what the handler reads |
//!
//! Each of those is two words, pins 0..31 then 32..63. Word
//! `4 * (pin / 32)`, bit `pin % 32`. Every per-pin register except `GPIOMIS`
//! is a read-modify-write of a word shared with 31 other pins. The caller
//! serializes them. `gpio.rs` holds one lock, taken with interrupts off,
//! around every call here, and the handler calls [`Jh7110Irq::take`] under
//! that same lock.
//!
//! The registers are the pin controller's `azos_drvkit::Mmio` window. Host
//! tests (`tests/host/drivers-tests`, `gpio_jh7110_irq_tests`) run this file
//! against a model of the part.

use azos_drvkit::Mmio;

/// Pins on this controller.
pub const PINS: u32 = 64;

mod reg {
    pub const GPIOEN: usize = 0x0dc;
    pub const GPIOIS: usize = 0x0e0;
    pub const GPIOIC: usize = 0x0e8;
    pub const GPIOIBE: usize = 0x0f0;
    pub const GPIOIE: usize = 0x100;
    pub const GPIOMIS: usize = 0x110;
}

/// Word offset from the register's first word, and the pin's bit. `None`
/// when `pin` is past the block.
pub const fn irq_word_and_bit(pin: u32) -> Option<(usize, u32)> {
    if pin >= PINS {
        return None;
    }
    Some((4 * (pin as usize / 32), 1 << (pin % 32)))
}

/// Interrupt half of the controller.
pub struct Jh7110Irq<B> {
    bus: B,
}

impl<B: Mmio> Jh7110Irq<B> {
    /// Wrap `bus`. Does not program the block.
    pub const fn new(bus: B) -> Self {
        Self { bus }
    }

    /// Call before the line is routed. Mask every pin, clear edges the
    /// firmware left latched, then enable the block interrupt. Linux's sys
    /// driver does those three writes at probe.
    pub fn init(&self) {
        for w in [0, 4] {
            self.bus.write32(reg::GPIOIE + w, 0);
            self.bus.write32(reg::GPIOIC + w, !0);
        }
        self.bus.write32(reg::GPIOEN, 1);
    }

    fn rmw(&self, base: usize, pin: u32, set: bool) -> bool {
        let Some((w, bit)) = irq_word_and_bit(pin) else { return false };
        let cur = self.bus.read32(base + w);
        self.bus.write32(base + w, if set { cur | bit } else { cur & !bit });
        true
    }

    /// Both edges on `pin` (`IRQ_TYPE_EDGE_BOTH`). Left masked.
    pub fn set_both_edges(&self, pin: u32) -> bool {
        self.rmw(reg::GPIOIS, pin, true) && self.rmw(reg::GPIOIBE, pin, true)
    }

    /// Ack `pin` the way `jh7110_irq_ack` does. Write the bit as 0, then as
    /// 1, and leave the rest of the word as it was read.
    pub fn ack(&self, pin: u32) -> bool {
        let Some((w, bit)) = irq_word_and_bit(pin) else { return false };
        let cur = self.bus.read32(reg::GPIOIC + w) & !bit;
        self.bus.write32(reg::GPIOIC + w, cur);
        self.bus.write32(reg::GPIOIC + w, cur | bit);
        true
    }

    /// `on` unmasks `pin`. Otherwise the pin stays quiet.
    pub fn set_unmasked(&self, pin: u32, on: bool) -> bool {
        self.rmw(reg::GPIOIE, pin, on)
    }

    /// Handler step for the kill-switch pin. If `GPIOMIS` shows the edge,
    /// ack it and mask the pin. The caller reads the level and unmasks
    /// later ([`Self::set_unmasked`]). An edge during the mask stays latched
    /// and shows up on the unmask.
    pub fn take(&self, pin: u32) -> bool {
        let Some((w, bit)) = irq_word_and_bit(pin) else { return false };
        if self.bus.read32(reg::GPIOMIS + w) & bit == 0 {
            return false;
        }
        self.ack(pin);
        self.set_unmasked(pin, false);
        true
    }

    /// Handler step for a pin that is only being counted. Ack the edge and
    /// leave the pin unmasked, so the next pulse still comes through.
    pub fn take_counted(&self, pin: u32) -> bool {
        let Some((w, bit)) = irq_word_and_bit(pin) else { return false };
        self.bus.read32(reg::GPIOMIS + w) & bit != 0 && self.ack(pin)
    }
}
