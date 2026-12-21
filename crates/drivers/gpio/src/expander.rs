// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Stand-in second `Gpio` for dev builds (`GPIO_SOFT_EXPANDER`). A board with only the on-board controller can still run that path under QEMU, on any ISA.
//! PCA9555-style, 16 lines. A set config bit is an input. Reset is all inputs. An output read returns the latch. An input read returns low, because nothing outside drives the lines. Each register is one word, so an op is one atomic update and needs no lock.

use crate::chips::{Fault, GpioChip};
use crate::gpio::GpioDir;
use core::sync::atomic::{AtomicU16, Ordering};

pub const PINS: u32 = 16;

pub struct SoftExpander {
    output: AtomicU16,
    config: AtomicU16,
}

impl SoftExpander {
    /// Reset. Every line is an input and the latch is low.
    pub const fn new() -> Self {
        SoftExpander { output: AtomicU16::new(0), config: AtomicU16::new(u16::MAX) }
    }

    fn bit(pin: u32) -> Result<u16, Fault> {
        if pin < PINS { Ok(1 << pin) } else { Err(Fault) }
    }
}

impl GpioChip for SoftExpander {
    fn pins(&self) -> u32 {
        PINS
    }

    fn read(&self, pin: u32) -> Result<u32, Fault> {
        let b = Self::bit(pin)?;
        let input = self.config.load(Ordering::Acquire) & b != 0;
        Ok((!input && self.output.load(Ordering::Acquire) & b != 0) as u32)
    }

    fn write(&self, pin: u32, level: u32) -> Result<(), Fault> {
        let b = Self::bit(pin)?;
        if self.config.load(Ordering::Acquire) & b != 0 {
            return Err(Fault);
        }
        if level & 1 != 0 {
            self.output.fetch_or(b, Ordering::AcqRel);
        } else {
            self.output.fetch_and(!b, Ordering::AcqRel);
        }
        Ok(())
    }

    fn set_dir(&self, pin: u32, dir: GpioDir) -> Result<(), Fault> {
        let b = Self::bit(pin)?;
        match dir {
            GpioDir::Input => self.config.fetch_or(b, Ordering::AcqRel),
            GpioDir::Output => self.config.fetch_and(!b, Ordering::AcqRel),
        };
        Ok(())
    }

    fn may_sleep(&self) -> bool {
        false
    }
}

pub static EXPANDER: SoftExpander = SoftExpander::new();
