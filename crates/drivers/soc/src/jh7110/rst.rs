// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Writing 1 to the assert bit holds the line in reset. Status reads 1 once
//! the line is released. The TRM copies the assert wording into the status
//! tables and never says which polarity that is. SYSCRG bank 0 bit 0
//! (`rstn_u0_jtag2apb_presetn`) comes up assert 0, status 1. [verify]
//! Polarity, and whether any line is inverted, still needs a board read.
//!
//! Unnamed bits are holes. SYSCRG bank 0 skips 24, 25, 28 and 30. Bank 1
//! skips 11. Bank 3 is bits 0..=29. STGCRG is 0..=22. AONCRG is 0..=7. A hole
//! returns `BadSpec`. Tables (TRM 2.8.1, 2.8.2, 2.8.3): SYSCRG T2-240..T2-247,
//! STGCRG T2-277, T2-278, AONCRG T2-293, T2-294.

use crate::reset::ResetOps;
use crate::{Error, Open, Result};
use azos_drvkit::Mmio;

/// Give up on a release after this many status reads.
pub const POLL_BUDGET: u32 = 1000;

/// `starfive,jh7110-syscrg` is the clock controller as well.
pub const AONCRG_COMPATIBLE: &str = "starfive,jh7110-aoncrg";
pub const STGCRG_COMPATIBLE: &str = "starfive,jh7110-stgcrg";

const BANKS: usize = 4;

pub struct Jh7110Reset<M> {
    win: M,
    assert_off: usize,
    status_off: usize,
    /// Set bits are real lines. One mask per bank.
    lines: [u32; BANKS],
}

impl<M: Mmio> Jh7110Reset<M> {
    pub const fn sys(win: M) -> Self {
        Jh7110Reset {
            win,
            assert_off: 0x2f8,
            status_off: 0x308,
            lines: [0xacff_ffff, 0xffff_f7ff, 0xffff_ffff, 0x3fff_ffff],
        }
    }

    pub const fn aon(win: M) -> Self {
        Jh7110Reset { win, assert_off: 0x38, status_off: 0x3c, lines: [0xff, 0, 0, 0] }
    }

    pub const fn stg(win: M) -> Self {
        Jh7110Reset { win, assert_off: 0x74, status_off: 0x78, lines: [0x007f_ffff, 0, 0, 0] }
    }

    pub fn from_dt(fdt: &crate::Fdt<'_>, node: crate::NodeId, open: &mut impl Open<M>) -> Option<Self> {
        if !fdt.is_available(node) {
            return None;
        }
        let make: fn(M) -> Self = if fdt.is_compatible(node, super::SYSCRG_COMPATIBLE) {
            Self::sys
        } else if fdt.is_compatible(node, AONCRG_COMPATIBLE) {
            Self::aon
        } else if fdt.is_compatible(node, STGCRG_COMPATIBLE) {
            Self::stg
        } else {
            return None;
        };
        let (base, size) = fdt.reg(node)?;
        open.open(base, size).map(make)
    }

    fn assert_reg(&self, id: u32) -> usize {
        self.assert_off + 4 * (id / 32) as usize
    }

    fn status_reg(&self, id: u32) -> usize {
        self.status_off + 4 * (id / 32) as usize
    }

    fn check(&self, id: u32) -> Result<u32> {
        let bank = (id / 32) as usize;
        let bit = 1u32 << (id % 32);
        if bank >= BANKS || self.lines[bank] & bit == 0 {
            return Err(Error::BadSpec);
        }
        Ok(bit)
    }
}

impl<M: Mmio> ResetOps for Jh7110Reset<M> {
    fn count(&self) -> u32 {
        // One past the highest line.
        self.lines
            .iter()
            .enumerate()
            .rev()
            .find(|(_, m)| **m != 0)
            .map_or(0, |(bank, m)| bank as u32 * 32 + (32 - m.leading_zeros()))
    }

    fn assert(&mut self, id: u32) -> Result<()> {
        let bit = self.check(id)?;
        let a = self.assert_reg(id);
        let v = self.win.read32(a);
        self.win.write32(a, v | bit);
        Ok(())
    }

    fn deassert(&mut self, id: u32) -> Result<()> {
        let bit = self.check(id)?;
        let a = self.assert_reg(id);
        let v = self.win.read32(a);
        self.win.write32(a, v & !bit);
        for _ in 0..POLL_BUDGET {
            if self.win.read32(self.status_reg(id)) & bit != 0 {
                return Ok(());
            }
        }
        Err(Error::Timeout)
    }

    fn is_asserted(&mut self, id: u32) -> Result<bool> {
        let bit = self.check(id)?;
        Ok(self.win.read32(self.status_reg(id)) & bit == 0)
    }
}
