// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Goldfish RTC (`google,goldfish-rtc`): nanoseconds since the epoch in two 32-bit registers.
//! Read `TIME_LOW` first. It latches `TIME_HIGH`, and a carry between the two reads is 4.29 seconds off. A set writes high first. The low word commits both.
//! An alarm is written the same way (`ALARM_HIGH`, then `ALARM_LOW`, which arms it) and fires once. The device has no readable pending bit: the alarm has fired when `ALARM_STATUS` (running) is back to zero.

use crate::{Alarm, Error, Rtc, NS_PER_SEC};
use azos_drvkit::Mmio;

pub const TIME_LOW: usize = 0x00;
pub const TIME_HIGH: usize = 0x04;
pub const ALARM_LOW: usize = 0x08;
pub const ALARM_HIGH: usize = 0x0c;
pub const IRQ_ENABLED: usize = 0x10;
pub const CLEAR_ALARM: usize = 0x14;
pub const ALARM_STATUS: usize = 0x18;
pub const CLEAR_INTERRUPT: usize = 0x1c;

pub struct Goldfish<M: Mmio> {
    m: M,
    armed: bool,
}

impl<M: Mmio> Goldfish<M> {
    pub fn new(m: M) -> Self {
        Goldfish { m, armed: false }
    }
}

impl<M: Mmio> Rtc for Goldfish<M> {
    fn name(&self) -> &'static str {
        "goldfish-rtc"
    }

    fn read(&mut self) -> Result<u64, Error> {
        let lo = self.m.read32(TIME_LOW) as u64;
        let hi = self.m.read32(TIME_HIGH) as u64;
        match (hi << 32 | lo) / NS_PER_SEC {
            // A count of zero is a device nobody gave a host clock.
            0 => Err(Error::Lost),
            secs => Ok(secs),
        }
    }

    fn set(&mut self, unix_secs: u64) -> Result<(), Error> {
        let ns = unix_secs.checked_mul(NS_PER_SEC).ok_or(Error::Range)?;
        self.m.write32(TIME_HIGH, (ns >> 32) as u32);
        self.m.write32(TIME_LOW, ns as u32);
        Ok(())
    }
}

impl<M: Mmio> Alarm for Goldfish<M> {
    fn set_alarm(&mut self, unix_secs: u64) -> Result<(), Error> {
        if unix_secs <= self.read()? {
            return Err(Error::Range);
        }
        let ns = unix_secs.checked_mul(NS_PER_SEC).ok_or(Error::Range)?;
        self.m.write32(CLEAR_INTERRUPT, 1);
        if cfg!(feature = "rtc-goldfish-low-first-canary") {
            self.m.write32(ALARM_LOW, ns as u32);
            self.m.write32(ALARM_HIGH, (ns >> 32) as u32);
        } else {
            self.m.write32(ALARM_HIGH, (ns >> 32) as u32);
            self.m.write32(ALARM_LOW, ns as u32);
        }
        self.m.write32(IRQ_ENABLED, 1);
        self.armed = true;
        Ok(())
    }

    fn clear_alarm(&mut self) -> Result<(), Error> {
        self.m.write32(IRQ_ENABLED, 0);
        self.m.write32(CLEAR_ALARM, 1);
        self.m.write32(CLEAR_INTERRUPT, 1);
        self.armed = false;
        Ok(())
    }

    fn alarm_irq(&mut self) -> Result<bool, Error> {
        if !self.armed || self.m.read32(ALARM_STATUS) != 0 {
            return Ok(false);
        }
        self.m.write32(IRQ_ENABLED, 0);
        self.m.write32(CLEAR_INTERRUPT, 1);
        self.armed = false;
        Ok(true)
    }
}
