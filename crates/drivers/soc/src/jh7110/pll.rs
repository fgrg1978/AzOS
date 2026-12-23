// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! JH7110 PLL block (`starfive,jh7110-pll`). PLL0..2 feed the system clock
//! generator as `pll0_out`..`pll2_out` ([`super::clk`]).
//!
//! The node has no `reg`. It is a child of the system syscon
//! (`starfive,jh7110-sys-syscon`, `0x1303_0000` on the VisionFive 2) and the
//! registers belong to the parent. The only input is the oscillator, the
//! node's single `clocks` entry. The binding does not name it.
//!
//! Offsets are from the syscon base. The map is U-Boot
//! `drivers/clk/starfive/clk-jh7110-pll.c` (v2026.10):
//!
//! ```text
//!          dacpd dsmpd  fbdiv          frac   postdiv1  pd    prediv
//!  PLL0    0x18:24 :25  0x1c [11:0]    0x20 [23:0] [29:28] :27  0x24 [5:0]
//!  PLL1    0x24:15 :16  0x24 [28:17]   0x28 [23:0] [29:28] :27  0x2c [5:0]
//!  PLL2    0x2c:15 :16  0x2c [28:17]   0x30 [23:0] [29:28] :27  0x34 [5:0]
//! ```
//!
//! `rate = osc * (fbdiv + frac / 2^24) / prediv / 2^postdiv1`. Integer mode
//! is `dacpd` and `dsmpd` both 1, and `frac` is unused. Fractional mode is
//! both 0. Anything else has no rate. U-Boot's SPL programs PLL0 (1 GHz) and
//! PLL2 (1188 MHz) before the kernel runs. The kernel only reads them, so
//! this driver has no `set_rate`.

use crate::clk::{ClockOps, Parent};
use crate::{Error, Open, Result};
use azos_drvkit::Mmio;

pub const PLL_COMPATIBLE: &str = "starfive,jh7110-pll";

/// The binding's only input. No `clock-names`, so the tree resolves it by
/// position (`clk::input_entry`).
pub const INPUTS: &[&str] = &["osc"];

const PLLS: u32 = 3;
/// 1 powers the PLL down (`PLL_PD_OFF`). The bit sits in every PLL's frac word.
const PD: u32 = 1 << 27;
const FRAC_BITS: u32 = 24;
const FRAC_MASK: u32 = (1 << FRAC_BITS) - 1;
const POSTDIV1_SHIFT: u32 = 28;
const PREDIV_MASK: u32 = 0x3f;

/// Offsets of one PLL, counted from the syscon base.
struct Layout {
    /// Word with `dacpd` and `dsmpd`. The next two fields are bit indices.
    dsm: usize,
    dacpd: u32,
    dsmpd: u32,
    /// Word with `fbdiv`. `fbdiv_shift` is the field's shift. Width is 12 bits.
    fbdiv: usize,
    fbdiv_shift: u32,
    /// Word with `frac`, `pd`, and `postdiv1`.
    frac: usize,
    prediv: usize,
}

const FBDIV_MASK: u32 = 0xfff;

const LAYOUT: [Layout; PLLS as usize] = [
    Layout { dsm: 0x18, dacpd: 24, dsmpd: 25, fbdiv: 0x1c, fbdiv_shift: 0, frac: 0x20, prediv: 0x24 },
    Layout { dsm: 0x24, dacpd: 15, dsmpd: 16, fbdiv: 0x24, fbdiv_shift: 17, frac: 0x28, prediv: 0x2c },
    Layout { dsm: 0x2c, dacpd: 15, dsmpd: 16, fbdiv: 0x2c, fbdiv_shift: 17, frac: 0x30, prediv: 0x34 },
];

/// PLL registers in the syscon window.
pub struct Jh7110Pll<M> {
    win: M,
}

impl<M: Mmio> Jh7110Pll<M> {
    /// Offsets in `LAYOUT` are measured from the base of `win`.
    pub const fn new(win: M) -> Self {
        Jh7110Pll { win }
    }

    /// A `starfive,jh7110-pll` node. The window is the parent's `reg`.
    pub fn from_dt(fdt: &crate::Fdt<'_>, node: crate::NodeId, open: &mut impl Open<M>) -> Option<Self> {
        if !fdt.is_available(node) || !fdt.is_compatible(node, PLL_COMPATIBLE) {
            return None;
        }
        let parent = fdt.ancestors(node)?.parent()?;
        let (base, size) = fdt.reg(parent)?;
        open.open(base, size).map(Jh7110Pll::new)
    }

    fn layout(id: u32) -> Result<&'static Layout> {
        LAYOUT.get(id as usize).ok_or(Error::BadSpec)
    }
}

impl<M: Mmio> ClockOps for Jh7110Pll<M> {
    fn count(&self) -> u32 {
        PLLS
    }

    fn input_names(&self) -> &'static [&'static str] {
        INPUTS
    }

    fn parent(&mut self, id: u32) -> Result<Parent> {
        Self::layout(id)?;
        Ok(Parent::Input(0))
    }

    /// No gate bit. `pd` is power, and firmware owns it.
    fn gated(&self, _: u32) -> bool {
        false
    }

    fn enable(&mut self, _: u32) -> Result<()> {
        Err(Error::Unsupported)
    }

    fn disable(&mut self, _: u32) -> Result<()> {
        Err(Error::Unsupported)
    }

    fn is_enabled(&mut self, id: u32) -> Result<bool> {
        let l = Self::layout(id)?;
        Ok(self.win.read32(l.frac) & PD == 0)
    }

    fn rate(&mut self, id: u32, parent_rate: u64) -> Result<u64> {
        let l = Self::layout(id)?;
        let fw = self.win.read32(l.frac);
        // A powered-down PLL is a stopped clock.
        if fw & PD != 0 {
            return Ok(0);
        }
        let dsm = self.win.read32(l.dsm);
        let fbdiv = (self.win.read32(l.fbdiv) >> l.fbdiv_shift) & FBDIV_MASK;
        let frac = match ((dsm >> l.dacpd) & 1, (dsm >> l.dsmpd) & 1) {
            (1, 1) => 0,
            (0, 0) => fw & FRAC_MASK,
            _ => return Err(Error::Hardware),
        };
        let prediv = self.win.read32(l.prediv) & PREDIV_MASK;
        if prediv == 0 {
            // prediv is 1..=63. Zero is not a divisor this formula can use.
            return Err(Error::Hardware);
        }
        let postdiv1 = (fw >> POSTDIV1_SHIFT) & 0x3;
        // 24-bit fixed point. A 32-bit parent times a 36-bit multiplier
        // overflows u64, so the product stays in u128.
        let mult = ((fbdiv as u128) << FRAC_BITS) | frac as u128;
        let div = ((prediv as u128) << postdiv1) << FRAC_BITS;
        Ok((parent_rate as u128 * mult / div) as u64)
    }

    fn set_rate(&mut self, id: u32, _: u64, _: u64) -> Result<u64> {
        Self::layout(id)?;
        Err(Error::Unsupported)
    }
}
