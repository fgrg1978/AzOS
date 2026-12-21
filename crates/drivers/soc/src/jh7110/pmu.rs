// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! JH7110 PMU. Seven domains, one bit each. TRM 3.6, base `0x1703_0000`
//! (Table 2-4).
//!
//! A switch writes the domain mask, then three encourage writes (`0xff` and
//! two unlock words), then polls interrupt status. `0x0c` is software
//! turn-on power mode and `0x10` is software turn-off power mode. Bit n is
//! domain n (Tables 3-13 and 3-14). `0x44` is software encourage, bits
//! `[7:0]` (Table 3-19). Turn on writes `0xff`, `0x05`, `0x50`. Turn off
//! writes `0xff`, `0x0a`, `0xa0` (3.6.4, "Programming model").
//!
//! `0x80` is the current power mode, the same bit per domain (Table 3-26).
//! `0x8c` is interrupt status (Table 3-29): `[0]` sequence done, `[1]`
//! hardware request, `[3:2]` software failure, `[5:4]` hardware failure,
//! `[8:6]` P-channel failure. Bit order is SYSTOP, CPU, GPUA, VDEC, VOUT,
//! ISP, VENC.
//!
//! [verify] The driver writes `0x8c` after a sequence, as an acknowledge.
//! Table 3-29 calls that register read-only and describes no clear. Untested
//! on a board: whether the write lands, and whether a stale done bit is
//! still set on the next switch.

use crate::pd::PowerDomainOps;
use crate::{Error, Open, Result};
use azos_drvkit::Mmio;

pub const PMU_COMPATIBLE: &str = "starfive,jh7110-pmu";

const SW_TURN_ON_POWER: usize = 0x0c;
const SW_TURN_OFF_POWER: usize = 0x10;
const SW_ENCOURAGE: usize = 0x44;
const CURR_POWER_MODE: usize = 0x80;
const INT_STATUS: usize = 0x8c;

const ENCOURAGE_START: u32 = 0xff;
const ENCOURAGE_ON: [u32; 2] = [0x05, 0x50];
const ENCOURAGE_OFF: [u32; 2] = [0x0a, 0xa0];

const INT_SEQ_DONE: u32 = 1 << 0;
/// Software, hardware, and P-channel failure bits.
const INT_FAIL: u32 = 0x1fc;

/// Domains: SYSTOP, CPU, GPUA, VDEC, VOUT, ISP, VENC (ids 0..=6, Table 3-13).
pub const DOMAINS: u32 = 7;
/// Give up on a domain switch after this many status reads.
pub const POLL_BUDGET: u32 = 1000;

pub struct Jh7110Pmu<M> {
    win: M,
}

impl<M: Mmio> Jh7110Pmu<M> {
    pub const fn new(win: M) -> Self {
        Jh7110Pmu { win }
    }

    pub fn from_dt(fdt: &crate::Fdt<'_>, node: crate::NodeId, open: &mut impl Open<M>) -> Option<Self> {
        if !fdt.is_available(node) || !fdt.is_compatible(node, PMU_COMPATIBLE) {
            return None;
        }
        let (base, size) = fdt.reg(node)?;
        open.open(base, size).map(Jh7110Pmu::new)
    }

    fn switch(&mut self, id: u32, on: bool) -> Result<()> {
        if id >= DOMAINS {
            return Err(Error::BadSpec);
        }
        let mask = 1u32 << id;
        if (self.win.read32(CURR_POWER_MODE) & mask != 0) == on {
            return Ok(());
        }
        self.win.write32(if on { SW_TURN_ON_POWER } else { SW_TURN_OFF_POWER }, mask);
        let [lo, hi] = if on { ENCOURAGE_ON } else { ENCOURAGE_OFF };
        self.win.write32(SW_ENCOURAGE, ENCOURAGE_START);
        self.win.write32(SW_ENCOURAGE, lo);
        self.win.write32(SW_ENCOURAGE, hi);
        for _ in 0..POLL_BUDGET {
            let st = self.win.read32(INT_STATUS);
            if st & (INT_SEQ_DONE | INT_FAIL) != 0 {
                self.win.write32(INT_STATUS, st);
                return if st & INT_FAIL != 0 { Err(Error::Hardware) } else { Ok(()) };
            }
        }
        Err(Error::Timeout)
    }
}

impl<M: Mmio> PowerDomainOps for Jh7110Pmu<M> {
    fn count(&self) -> u32 {
        DOMAINS
    }
    fn power_on(&mut self, id: u32) -> Result<()> {
        self.switch(id, true)
    }
    fn power_off(&mut self, id: u32) -> Result<()> {
        self.switch(id, false)
    }
    fn is_on(&mut self, id: u32) -> Result<bool> {
        if id >= DOMAINS {
            return Err(Error::BadSpec);
        }
        Ok(self.win.read32(CURR_POWER_MODE) & (1 << id) != 0)
    }
}
