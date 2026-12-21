// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Goldfish RTC (`google,goldfish-rtc`): nanoseconds since the epoch in two 32-bit registers.
//! Read `TIME_LOW` first. It latches `TIME_HIGH`, and a carry between the two reads is 4.29 seconds off. A set writes high first. The low word commits both. Registers 0x08..0x1c stay free for whoever else holds the window.

use crate::{Error, Rtc, NS_PER_SEC};
use azos_drvkit::Mmio;

pub const TIME_LOW: usize = 0x00;
pub const TIME_HIGH: usize = 0x04;

pub struct Goldfish<M: Mmio> {
    m: M,
}

impl<M: Mmio> Goldfish<M> {
    pub fn new(m: M) -> Self {
        Goldfish { m }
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
