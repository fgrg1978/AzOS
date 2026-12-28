// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! ARM PrimeCell PL031 (`arm,pl031`): a free-running 32-bit counter of seconds. A write to `RTCLR` loads it and the count continues. Bit 0 of `RTCCR` starts it.
//! An alarm loads `RTCMR` and unmasks the interrupt: it fires when the counter reaches the match value, once. A counter that has passed it fires after 2^32 seconds, so an alarm one second ahead is checked against the counter after it is armed. Seconds since the epoch fit until 2106-02-07. A later time is [`Error::Range`].

use crate::{Alarm, Error, Rtc};
use azos_drvkit::Mmio;

pub const RTCDR: usize = 0x000;
pub const RTCMR: usize = 0x004;
pub const RTCLR: usize = 0x008;
pub const RTCCR: usize = 0x00c;
pub const RTCIMSC: usize = 0x010;
pub const RTCMIS: usize = 0x018;
pub const RTCICR: usize = 0x01c;
/// PrimeCell peripheral ID 0 and 1 (part number), then the four cell ID bytes.
const PERIPH_ID0: usize = 0xfe0;
const PERIPH_ID1: usize = 0xfe4;
const CELL_ID0: usize = 0xff0;

pub struct Pl031<M: Mmio> {
    m: M,
}

impl<M: Mmio> Pl031<M> {
    /// PrimeCell part 0x031 and cell ID 0xB105F00D. Any other window is [`Error::NoDevice`].
    pub fn probe(m: M) -> Result<Self, Error> {
        let id = |off| m.read32(off) & 0xff;
        let part = id(PERIPH_ID0) | (id(PERIPH_ID1) & 0x0f) << 8;
        let cell = (0..4).fold(0u32, |c, i| c | id(CELL_ID0 + 4 * i) << (8 * i));
        if part != 0x031 || cell != 0xb105_f00d {
            return Err(Error::NoDevice);
        }
        Ok(Pl031 { m })
    }
}

impl<M: Mmio> Rtc for Pl031<M> {
    fn name(&self) -> &'static str {
        "pl031"
    }

    fn read(&mut self) -> Result<u64, Error> {
        // A counter nobody started or loaded reads 0 (or where it was loaded): under any floor, which the boot step turns away.
        Ok(self.m.read32(RTCDR) as u64)
    }

    fn set(&mut self, unix_secs: u64) -> Result<(), Error> {
        let secs = u32::try_from(unix_secs).map_err(|_| Error::Range)?;
        self.m.write32(RTCLR, secs);
        if self.m.read32(RTCCR) & 1 == 0 {
            self.m.write32(RTCCR, 1);
        }
        Ok(())
    }
}

impl<M: Mmio> Alarm for Pl031<M> {
    fn set_alarm(&mut self, unix_secs: u64) -> Result<(), Error> {
        let at = u32::try_from(unix_secs).map_err(|_| Error::Range)?;
        if unix_secs <= self.read()? {
            return Err(Error::Range);
        }
        self.m.write32(RTCIMSC, 0);
        self.m.write32(RTCMR, at);
        self.m.write32(RTCICR, 1);
        if !cfg!(feature = "rtc-alarm-not-armed-canary") {
            self.m.write32(RTCIMSC, 1);
        }
        if self.m.read32(RTCDR) >= at && !cfg!(feature = "rtc-late-arm-canary") {
            self.clear_alarm()?;
            return Err(Error::Range);
        }
        Ok(())
    }

    fn clear_alarm(&mut self) -> Result<(), Error> {
        self.m.write32(RTCIMSC, 0);
        self.m.write32(RTCICR, 1);
        Ok(())
    }

    fn alarm_irq(&mut self) -> Result<bool, Error> {
        if self.m.read32(RTCMIS) & 1 == 0 {
            return Ok(false);
        }
        self.m.write32(RTCIMSC, 0);
        self.m.write32(RTCICR, 1);
        Ok(true)
    }
}
