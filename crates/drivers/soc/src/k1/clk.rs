// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! K1 CPU cluster clocks and the PLL tree under them. `set_rate` never reprograms a PLL (`CLK_SET_RATE_GATE`: a PLL must be off to change rate, and the cluster may be running from it). It picks the closest running mux input. Ties take the lower rate. Nothing running is [`Error::Constraint`].
//! A PLL rate is the `ccu-k1.c` row matching `SWCR1` and `SWCR3[30:0]`, or 0. ACE and TCM dividers (bits 8:6 and 11:9) and the HI select stay as the firmware left them. Linux `ccu_mix_determine_rate` likewise uses the parents' current rates.

use crate::clk::{ClockOps, Parent};
use crate::fdt::{Fdt, NodeId};
use crate::{Error, Open, Result};
use azos_drvkit::Mmio;

/// The clock controller whose node holds the CPU cluster clocks.
pub const APMU_COMPATIBLE: &str = "spacemit,k1-syscon-apmu";
/// The PLL block (`APBS` registers).
pub const PLL_COMPATIBLE: &str = "spacemit,k1-pll";

/// Device-tree ids (`spacemit,k1-syscon.h`): `CLK_CPU_C0_HI` .. `CLK_CPU_C1_CORE`.
pub const CLK_CPU_C0_HI: u32 = 1;
pub const CLK_CPU_C0_CORE: u32 = 2;
pub const CLK_CPU_C1_HI: u32 = 5;
pub const CLK_CPU_C1_CORE: u32 = 6;
/// APMU device-tree ids end at `CLK_EMMC_BUS` (61). Ids this provider invents for the tree under the clusters start above that.
const INTERNAL: u32 = 64;

const PLL1: u32 = INTERNAL;
const PLL2: u32 = INTERNAL + 1;
const PLL3: u32 = INTERNAL + 2;
const P1_D2: u32 = INTERNAL + 3;
const P1_D3: u32 = INTERNAL + 4;
const P1_D4: u32 = INTERNAL + 5;
const P1_D5: u32 = INTERNAL + 6;
const P1_D6: u32 = INTERNAL + 7;
const P2_D3: u32 = INTERNAL + 8;
const P3_D1: u32 = INTERNAL + 9;
const P3_D2: u32 = INTERNAL + 10;
const P3_D3: u32 = INTERNAL + 11;
const G_1228: u32 = INTERNAL + 12;
const G_819: u32 = INTERNAL + 13;
const G_614: u32 = INTERNAL + 14;
const G_491: u32 = INTERNAL + 15;
const G_409: u32 = INTERNAL + 16;
const COUNT: u32 = INTERNAL + 17;

// APMU (the node itself): `k1-syscon.h`.
const APMU_CPU_C0_CLK_CTRL: usize = 0x38c;
const APMU_CPU_C1_CLK_CTRL: usize = 0x390;
/// `[2:0]` of `APMU_CPU_Cn_CLK_CTRL`: the core mux (`ccu-k1.c`).
const CORE_SEL_MASK: u32 = 0x7;
/// Bit 12: frequency change, cleared by the hardware (`ccu-k1.c`, `BIT(12)`).
const CORE_FC: u32 = 1 << 12;
/// Bit 13: the HI select (`ccu-k1.c`: `CCU_MUX_DEFINE(cpu_c0_hi_clk, ..., 13, 1, 0)`).
const HI_SEL: u32 = 1 << 13;

// PLL block (`spacemit,k1-pll`): `k1-syscon.h` APBS offsets.
const APBS_PLL1_SWCR1: usize = 0x100;
const APBS_PLL2_SWCR1: usize = 0x118;
const APBS_PLL3_SWCR1: usize = 0x124;
/// `SWCR2` is `SWCR1 + 4`, `SWCR3` is `SWCR1 + 8` (`k1-syscon.h`, all three PLLs).
const SWCR2: usize = 4;
const SWCR3: usize = 8;
/// `ccu_pll.c`: `PLL_SWCR3_EN` and `PLL_SWCR3_MASK`.
const PLL_EN: u32 = 1 << 31;
const PLL_SWCR3_MASK: u32 = 0x7fff_ffff;

// MPMU: `k1-syscon.h`.
const MPMU_POSR: usize = 0x0010;
const MPMU_ACGR: usize = 0x1024;

/// Status reads before an FC switch or a PLL lock returns [`Error::Timeout`].
/// Linux polls every 5 us for 10 ms (`MIX_FC_TIMEOUT_US`) or 3 ms (`PLL_TIMEOUT_US`). With no delay here, the read budget stands in for that time.
pub const POLL_BUDGET: u32 = 20_000;

/// One row of a PLL's rate table (`ccu-k1.c`).
struct PllRate {
    hz: u64,
    swcr1: u32,
    swcr3: u32,
}

const PLL1_RATES: &[PllRate] = &[PllRate { hz: 2_457_600_000, swcr1: 0x0050_dd64, swcr3: 0x330c_cccd }];
const PLL2_RATES: &[PllRate] = &[PllRate { hz: 3_000_000_000, swcr1: 0x0050_dd66, swcr3: 0x3fe0_0000 }];
const PLL3_RATES: &[PllRate] = &[
    PllRate { hz: 1_600_000_000, swcr1: 0x0050_cd61, swcr3: 0x43ea_aaab },
    PllRate { hz: 1_800_000_000, swcr1: 0x0050_cd61, swcr3: 0x4b00_0000 },
    PllRate { hz: 2_000_000_000, swcr1: 0x0050_dd62, swcr3: 0x2aea_aaab },
    PllRate { hz: 2_457_600_000, swcr1: 0x0050_dd64, swcr3: 0x330c_cccd },
    PllRate { hz: 3_000_000_000, swcr1: 0x0050_dd66, swcr3: 0x3fe0_0000 },
    PllRate { hz: 3_200_000_000, swcr1: 0x0050_dd67, swcr3: 0x43ea_aaab },
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// PLL `n` (1..=3).
    Pll(u8),
    /// PLL `n` / `div`, gated by `bit` of `APBS_PLLn_SWCR2`.
    Div { n: u8, bit: u8, div: u32 },
    /// A gate in `MPMU_ACGR`.
    Gate { bit: u8 },
    Hi(u8),
    Core(u8),
}

#[derive(Clone, Copy)]
struct Desc {
    id: u32,
    kind: Kind,
    /// The one input, for the clocks that have one.
    parent: Parent,
}

const TREE: &[Desc] = &[
    Desc { id: CLK_CPU_C0_HI, kind: Kind::Hi(0), parent: Parent::None },
    Desc { id: CLK_CPU_C0_CORE, kind: Kind::Core(0), parent: Parent::None },
    Desc { id: CLK_CPU_C1_HI, kind: Kind::Hi(1), parent: Parent::None },
    Desc { id: CLK_CPU_C1_CORE, kind: Kind::Core(1), parent: Parent::None },
    // The 24 MHz crystal is the controller's input 0 ("vctcxo_24m").
    Desc { id: PLL1, kind: Kind::Pll(1), parent: Parent::Input(0) },
    Desc { id: PLL2, kind: Kind::Pll(2), parent: Parent::Input(0) },
    Desc { id: PLL3, kind: Kind::Pll(3), parent: Parent::Input(0) },
    Desc { id: P1_D2, kind: Kind::Div { n: 1, bit: 1, div: 2 }, parent: Parent::Local(PLL1) },
    Desc { id: P1_D3, kind: Kind::Div { n: 1, bit: 2, div: 3 }, parent: Parent::Local(PLL1) },
    Desc { id: P1_D4, kind: Kind::Div { n: 1, bit: 3, div: 4 }, parent: Parent::Local(PLL1) },
    Desc { id: P1_D5, kind: Kind::Div { n: 1, bit: 4, div: 5 }, parent: Parent::Local(PLL1) },
    Desc { id: P1_D6, kind: Kind::Div { n: 1, bit: 5, div: 6 }, parent: Parent::Local(PLL1) },
    Desc { id: P2_D3, kind: Kind::Div { n: 2, bit: 2, div: 3 }, parent: Parent::Local(PLL2) },
    Desc { id: P3_D1, kind: Kind::Div { n: 3, bit: 0, div: 1 }, parent: Parent::Local(PLL3) },
    Desc { id: P3_D2, kind: Kind::Div { n: 3, bit: 1, div: 2 }, parent: Parent::Local(PLL3) },
    Desc { id: P3_D3, kind: Kind::Div { n: 3, bit: 2, div: 3 }, parent: Parent::Local(PLL3) },
    // pll1_d2_1228p8, pll1_d3_819p2, pll1_d4_614p4, pll1_d5_491p52, pll1_d6_409p6
    Desc { id: G_1228, kind: Kind::Gate { bit: 16 }, parent: Parent::Local(P1_D2) },
    Desc { id: G_819, kind: Kind::Gate { bit: 14 }, parent: Parent::Local(P1_D3) },
    Desc { id: G_614, kind: Kind::Gate { bit: 15 }, parent: Parent::Local(P1_D4) },
    Desc { id: G_491, kind: Kind::Gate { bit: 21 }, parent: Parent::Local(P1_D5) },
    Desc { id: G_409, kind: Kind::Gate { bit: 0 }, parent: Parent::Local(P1_D6) },
];

/// Core mux inputs in select order (`cpu_c0_clk_parents`). `None` is the cluster's HI clock.
const CORE_INPUTS: [Option<u32>; 8] =
    [Some(G_614), Some(G_819), Some(G_409), Some(G_491), Some(G_1228), Some(P3_D3), Some(P2_D3), None];

/// The inputs of the controller that [`Parent::Input`] indexes.
pub const INPUTS: &[&str] = &["vctcxo_24m"];

fn desc(id: u32) -> Result<&'static Desc> {
    TREE.iter().find(|d| d.id == id).ok_or(Error::BadSpec)
}

fn hi_of(c: u8) -> u32 {
    if c == 0 { CLK_CPU_C0_HI } else { CLK_CPU_C1_HI }
}

pub struct K1Clk<M> {
    apmu: M,
    pll: M,
    mpmu: M,
}

impl<M: Mmio> K1Clk<M> {
    pub const fn new(apmu: M, pll: M, mpmu: M) -> Self {
        K1Clk { apmu, pll, mpmu }
    }

    /// Available APMU node. The PLL block is the first `spacemit,k1-pll`. The MPMU is the node its `spacemit,mpmu` names. All three need a `reg`.
    pub fn from_dt(fdt: &Fdt<'_>, node: NodeId, open: &mut impl Open<M>) -> Option<Self> {
        // Only the first APMU node is this complex. The boot step's window bound counts on one.
        if !fdt.is_available(node)
            || !fdt.is_compatible(node, APMU_COMPATIBLE)
            || fdt.find_compatible(APMU_COMPATIBLE) != Some(node)
        {
            return None;
        }
        let apmu = fdt.reg(node)?;
        let pll_node: NodeId = fdt.find_compatible(PLL_COMPATIBLE)?;
        let pll = fdt.reg(pll_node)?;
        let mpmu = fdt.reg(fdt.by_phandle(fdt.u32_prop(pll_node, "spacemit,mpmu")?)?)?;
        // Every window is requested, so one refusal does not hide the others from the mapping count.
        let wins = [apmu, pll, mpmu].map(|(base, size)| open.open(base, size));
        let [Some(apmu), Some(pll), Some(mpmu)] = wins else { return None };
        Some(K1Clk { apmu, pll, mpmu })
    }

    fn ctrl(c: u8) -> usize {
        if c == 0 { APMU_CPU_C0_CLK_CTRL } else { APMU_CPU_C1_CLK_CTRL }
    }

    fn pll_regs(n: u8) -> usize {
        [APBS_PLL1_SWCR1, APBS_PLL2_SWCR1, APBS_PLL3_SWCR1][(n - 1) as usize]
    }

    fn pll_rates(n: u8) -> &'static [PllRate] {
        [PLL1_RATES, PLL2_RATES, PLL3_RATES][(n - 1) as usize]
    }

    /// `POSR_PLLn_LOCK` is bit 26 + n (`k1-syscon.h`: 27, 28, 29).
    fn locked(&self, n: u8) -> bool {
        self.mpmu.read32(MPMU_POSR) & (1 << (26 + n as u32)) != 0
    }

    fn pll_rate(&self, n: u8) -> u64 {
        let r = Self::pll_regs(n);
        let swcr1 = self.pll.read32(r);
        let swcr3 = self.pll.read32(r + SWCR3) & PLL_SWCR3_MASK;
        Self::pll_rates(n).iter().find(|e| e.swcr1 == swcr1 && e.swcr3 == swcr3).map_or(0, |e| e.hz)
    }

    fn gate_enabled(&self, d: &Desc) -> bool {
        match d.kind {
            Kind::Pll(n) => self.pll.read32(Self::pll_regs(n) + SWCR3) & PLL_EN != 0,
            Kind::Div { n, bit, .. } => self.pll.read32(Self::pll_regs(n) + SWCR2) & (1 << bit) != 0,
            Kind::Gate { bit } => self.mpmu.read32(MPMU_ACGR) & (1 << bit) != 0,
            Kind::Hi(_) | Kind::Core(_) => true,
        }
    }

    fn rmw(win: &M, off: usize, mask: u32, val: u32) {
        let v = win.read32(off);
        win.write32(off, (v & !mask) | (val & mask));
    }

    /// Rate of core-mux input `sel` now, and whether its chain is running (every gate open, the PLL enabled and locked).
    /// Rate 0 and "not running" are both unusable.
    fn source(&self, c: u8, sel: usize) -> Result<(u64, bool)> {
        let mut cur = match CORE_INPUTS[sel] {
            Some(id) => id,
            None => hi_of(c),
        };
        let mut div = 1u64;
        let mut running = true;
        for _ in 0..crate::clk::MAX_DEPTH {
            let d = desc(cur)?;
            match d.kind {
                Kind::Pll(n) => {
                    running &= self.gate_enabled(d) && self.locked(n);
                    let hz = self.pll_rate(n);
                    return Ok((hz / div, running && hz != 0));
                }
                Kind::Div { div: dv, .. } => {
                    running &= self.gate_enabled(d);
                    div *= dv as u64;
                    cur = local(d.parent)?;
                }
                Kind::Gate { .. } => {
                    running &= self.gate_enabled(d);
                    cur = local(d.parent)?;
                }
                Kind::Hi(_) => {
                    let sel = self.apmu.read32(Self::ctrl(c)) & HI_SEL != 0;
                    cur = if sel { P3_D1 } else { P3_D2 };
                }
                Kind::Core(_) => return Err(Error::Hardware),
            }
        }
        Err(Error::Depth)
    }

    /// Select whose running input is closest to `rate`, and the rate that input makes.
    fn best(&self, c: u8, rate: u64) -> Result<(usize, u64)> {
        let mut best: Option<(usize, u64)> = None;
        for sel in 0..CORE_INPUTS.len() {
            let (hz, running) = self.source(c, sel)?;
            if !running {
                continue;
            }
            let better = match best {
                None => true,
                Some((_, b)) => {
                    let (dn, db) = (hz.abs_diff(rate), b.abs_diff(rate));
                    dn < db || (dn == db && hz < b)
                }
            };
            if better {
                best = Some((sel, hz));
            }
        }
        best.ok_or(Error::Constraint)
    }
}

fn local(p: Parent) -> Result<u32> {
    match p {
        Parent::Local(id) => Ok(id),
        _ => Err(Error::Hardware),
    }
}

impl<M: Mmio> ClockOps for K1Clk<M> {
    fn count(&self) -> u32 {
        COUNT
    }

    fn modelled(&self, id: u32) -> bool {
        desc(id).is_ok()
    }

    fn input_names(&self) -> &'static [&'static str] {
        INPUTS
    }

    fn parent(&mut self, id: u32) -> Result<Parent> {
        let d = desc(id)?;
        match d.kind {
            Kind::Core(c) => {
                let sel = (self.apmu.read32(Self::ctrl(c)) & CORE_SEL_MASK) as usize;
                Ok(match CORE_INPUTS[sel] {
                    Some(src) => Parent::Local(src),
                    None => Parent::Local(hi_of(c)),
                })
            }
            Kind::Hi(c) => Ok(Parent::Local(if self.apmu.read32(Self::ctrl(c)) & HI_SEL != 0 { P3_D1 } else { P3_D2 })),
            _ => Ok(d.parent),
        }
    }

    fn gated(&self, id: u32) -> bool {
        desc(id).is_ok_and(|d| matches!(d.kind, Kind::Pll(_) | Kind::Div { .. } | Kind::Gate { .. }))
    }

    fn enable(&mut self, id: u32) -> Result<()> {
        let d = *desc(id)?;
        match d.kind {
            Kind::Pll(n) => {
                Self::rmw(&self.pll, Self::pll_regs(n) + SWCR3, PLL_EN, PLL_EN);
                for _ in 0..POLL_BUDGET {
                    if self.locked(n) {
                        return Ok(());
                    }
                }
                Err(Error::Timeout)
            }
            Kind::Div { n, bit, .. } => {
                Self::rmw(&self.pll, Self::pll_regs(n) + SWCR2, 1 << bit, 1 << bit);
                Ok(())
            }
            Kind::Gate { bit } => {
                Self::rmw(&self.mpmu, MPMU_ACGR, 1 << bit, 1 << bit);
                Ok(())
            }
            Kind::Hi(_) | Kind::Core(_) => Err(Error::Unsupported),
        }
    }

    fn disable(&mut self, id: u32) -> Result<()> {
        let d = *desc(id)?;
        match d.kind {
            Kind::Pll(n) => Self::rmw(&self.pll, Self::pll_regs(n) + SWCR3, PLL_EN, 0),
            Kind::Div { n, bit, .. } => Self::rmw(&self.pll, Self::pll_regs(n) + SWCR2, 1 << bit, 0),
            Kind::Gate { bit } => Self::rmw(&self.mpmu, MPMU_ACGR, 1 << bit, 0),
            Kind::Hi(_) | Kind::Core(_) => return Err(Error::Unsupported),
        }
        Ok(())
    }

    fn is_enabled(&mut self, id: u32) -> Result<bool> {
        let d = *desc(id)?;
        Ok(self.gate_enabled(&d))
    }

    fn rate(&mut self, id: u32, parent_rate: u64) -> Result<u64> {
        let d = *desc(id)?;
        match d.kind {
            Kind::Pll(n) => Ok(self.pll_rate(n)),
            Kind::Div { div, .. } => Ok(parent_rate / div as u64),
            Kind::Gate { .. } | Kind::Hi(_) | Kind::Core(_) => Ok(parent_rate),
        }
    }

    fn round_rate(&mut self, id: u32, rate: u64, _parent_rate: u64) -> Result<u64> {
        match desc(id)?.kind {
            Kind::Core(c) => self.best(c, rate).map(|(_, hz)| hz),
            _ => Err(Error::Unsupported),
        }
    }

    fn set_rate(&mut self, id: u32, rate: u64, _parent_rate: u64) -> Result<u64> {
        let Kind::Core(c) = desc(id)?.kind else { return Err(Error::Unsupported) };
        let (sel, hz) = self.best(c, rate)?;
        let ctrl = Self::ctrl(c);
        if (self.apmu.read32(ctrl) & CORE_SEL_MASK) as usize == sel {
            return Ok(hz);
        }
        // `ccu_mux_set_parent`: write the select, set the FC bit, then wait for the hardware to clear it.
        Self::rmw(&self.apmu, ctrl, CORE_SEL_MASK, sel as u32);
        Self::rmw(&self.apmu, ctrl, CORE_FC, CORE_FC);
        for _ in 0..POLL_BUDGET {
            if self.apmu.read32(ctrl) & CORE_FC == 0 {
                return Ok(hz);
            }
        }
        Err(Error::Timeout)
    }
}
