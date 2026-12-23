// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! JH7110 system clock generator (SYSCRG).
//!
//! One 32-bit register per clock at `base + 4 * id` (TRM 2.8.1, Tables 2-50
//! to 2-239: the register offset of every clock is `4 * id`):
//!
//! ```text
//!  31      clk_icg: gate open (1) or closed (0); only on gated clocks
//!  30      reserved (clk_polarity only on the inverter clocks, not in the table)
//!  29:24   clk_mux_sel: index into the clock's parents; only on muxes
//!  23:0    clk_divcfg: rate = parent / div; only on dividers
//! ```
//!
//! Each clock is a gate, a divider, a gate with a divider, or a mux. The TRM
//! says which, and where the input comes from. `SYS_CLOCKS` is the set the
//! VisionFive 2 kernel drivers use: CPU and bus roots, the AXI/AHB/APB chain,
//! the UARTs, SD/eMMC, PWM, the watchdog, the temperature sensor, and the I2C
//! controllers.
//!
//! Up through the bus chain, the register tables fix `Kind` and `max`: which
//! fields exist, how wide they are, the mux inputs, and the largest divider
//! the TRM allows. The comment on each of those rows names its table. Parents
//! follow TRM 2.5.5 (Figure 2-4: root muxes, then bus_root -> axi_cfg0 (/3) ->
//! stg_axiahb (/2) -> AHB 0/1 and the APB divider (/4, 51.2 MHz)). The PLLs
//! live in another block. `pll0_out`..`pll2_out` are inputs from the PLL node
//! named in `clocks` (`starfive,jh7110-pll`, [`super::pll`]).
//!
//! Past the bus chain, parents, kinds, and divider widths are what U-Boot
//! registers (`drivers/clk/starfive/clk-jh7110.c`, v2026.10). `apb_bus`
//! divides `stg_axiahb`. `i2c2_apb`, `i2c5_apb`, `wdt_apb`, and the UART APB
//! clocks gate `apb0`. `wdt_core` and the UART cores gate the oscillator.
//! `sdio*_ahb` gates `ahb0`. `sdio*_sdcard` gates and divides `axi_cfg0`
//! (4-bit divider). U-Boot has no rows for the other five I2C APB clocks, nor
//! for `pwm_apb`, `temp_apb`, or `temp_core`. Those come from the mainline
//! Linux table (`clk-starfive-jh7110-sys.c`: gates of `apb0`, `temp_core` a
//! divider of the oscillator, max 24), from memory, and not checked against
//! a copy of that file.

use crate::clk::{ClockOps, Parent};
use crate::{Error, Open, Result};
use azos_drvkit::Mmio;

pub const SYSCRG_COMPATIBLE: &str = "starfive,jh7110-syscrg";

const ENABLE: u32 = 1 << 31;
const MUX_SHIFT: u32 = 24;
/// `clk_mux_sel` is `[29:24]` on every mux (Table 2-50 and the muxes after it).
const MUX_MASK: u32 = 0x3f << MUX_SHIFT;
const DIV_MASK: u32 = 0x00ff_ffff;

/// `clock-names` of the inputs, in [`Parent::Input`] order.
/// [verify] These names come from the binding. The TRM has no property
/// names. The oscillator and PLL0..2 are the inputs drawn in Figure 2-4.
pub const INPUTS: &[&str] = &["osc", "pll0_out", "pll1_out", "pll2_out"];
const OSC: Parent = Parent::Input(0);
const PLL0: Parent = Parent::Input(1);
const PLL2: Parent = Parent::Input(3);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Gate,
    /// Largest divider this clock is programmed with.
    Div { max: u32 },
    GateDiv { max: u32 },
    /// `clk_mux_sel` picks the parent.
    Mux,
}

#[derive(Clone, Copy, Debug)]
pub struct Desc {
    pub id: u32,
    pub name: &'static str,
    pub kind: Kind,
    /// One parent, or one parent per mux select value.
    pub parents: &'static [Parent],
}

macro_rules! clk {
    ($id:expr, $name:expr, $kind:expr, [$($p:expr),+]) => {
        Desc { id: $id, name: $name, kind: $kind, parents: &[$($p),+] }
    };
}

/// Sorted by id. Each row's comment is the TRM table for `Kind`, `max`, and
/// the mux inputs. Parents are in the module doc.
pub const SYS_CLOCKS: &[Desc] = &[
    // T2-50.
    clk!(0, "cpu_root", Kind::Mux, [OSC, PLL0]),
    // T2-51.
    clk!(1, "cpu_core", Kind::Div { max: 7 }, [Parent::Local(0)]),
    // T2-52.
    clk!(2, "cpu_bus", Kind::Div { max: 2 }, [Parent::Local(1)]),
    // T2-55.
    clk!(5, "bus_root", Kind::Mux, [OSC, PLL2]),
    // T2-57.
    clk!(7, "axi_cfg0", Kind::Div { max: 3 }, [Parent::Local(5)]),
    // T2-58.
    clk!(8, "stg_axiahb", Kind::Div { max: 2 }, [Parent::Local(7)]),
    // T2-59.
    clk!(9, "ahb0", Kind::Gate, [Parent::Local(8)]),
    // T2-60.
    clk!(10, "ahb1", Kind::Gate, [Parent::Local(8)]),
    // T2-61. Parent is stg_axiahb, not the ahb1 gate. Figure 2-4 is silent
    // on that. U-Boot's driver takes stg_axiahb.
    clk!(11, "apb_bus_func", Kind::Div { max: 8 }, [Parent::Local(8)]),
    // T2-62.
    clk!(12, "apb0", Kind::Gate, [Parent::Local(11)]),
    // microSD and eMMC. `biu` is the AHB gate, `ciu` the card clock (4-bit
    // divider). [verify] T2-141..T2-144 by numbering.
    clk!(91, "sdio0_ahb", Kind::Gate, [Parent::Local(9)]),
    clk!(92, "sdio1_ahb", Kind::Gate, [Parent::Local(9)]),
    clk!(93, "sdio0_sdcard", Kind::GateDiv { max: 15 }, [Parent::Local(7)]),
    clk!(94, "sdio1_sdcard", Kind::GateDiv { max: 15 }, [Parent::Local(7)]),
    // [verify] T2-171 by numbering. U-Boot's table has no row for it.
    clk!(121, "pwm_apb", Kind::Gate, [Parent::Local(12)]),
    // [verify] T2-172, T2-173 by numbering.
    clk!(122, "wdt_apb", Kind::Gate, [Parent::Local(12)]),
    clk!(123, "wdt_core", Kind::Gate, [OSC]),
    // `temp_core` clocks the sensor. [verify] T2-179, T2-180 by numbering.
    // U-Boot's table has neither row.
    clk!(129, "temp_apb", Kind::Gate, [Parent::Local(12)]),
    clk!(130, "temp_core", Kind::Div { max: 24 }, [OSC]),
    // The controllers call this `ref`. [verify] T2-188..T2-194 by numbering
    // (table = id + 50, same scheme as the rows above). Not read in the TRM.
    clk!(138, "i2c0_apb", Kind::Gate, [Parent::Local(12)]),
    clk!(139, "i2c1_apb", Kind::Gate, [Parent::Local(12)]),
    clk!(140, "i2c2_apb", Kind::Gate, [Parent::Local(12)]),
    clk!(141, "i2c3_apb", Kind::Gate, [Parent::Local(12)]),
    clk!(142, "i2c4_apb", Kind::Gate, [Parent::Local(12)]),
    clk!(143, "i2c5_apb", Kind::Gate, [Parent::Local(12)]),
    clk!(144, "i2c6_apb", Kind::Gate, [Parent::Local(12)]),
    // T2-195..T2-200. UART 3..5 cores (T2-202, T2-204, T2-206) are gated
    // dividers. Nothing on the boot path uses them, so they are left out.
    clk!(145, "uart0_apb", Kind::Gate, [Parent::Local(12)]),
    clk!(146, "uart0_core", Kind::Gate, [OSC]),
    clk!(147, "uart1_apb", Kind::Gate, [Parent::Local(12)]),
    clk!(148, "uart1_core", Kind::Gate, [OSC]),
    clk!(149, "uart2_apb", Kind::Gate, [Parent::Local(12)]),
    clk!(150, "uart2_core", Kind::Gate, [OSC]),
];

/// SYSCRG registers in the window `win`.
pub struct Jh7110Clk<M> {
    win: M,
}

impl<M: Mmio> Jh7110Clk<M> {
    /// Registers start at the base of `win`. On the VisionFive 2 that is
    /// `0x1302_0000` (TRM Table 2-4, "System CRG"). The node's `reg` wins.
    pub const fn new(win: M) -> Self {
        Jh7110Clk { win }
    }

    /// Open `reg` when the node is a `starfive,jh7110-syscrg`.
    pub fn from_dt(fdt: &crate::Fdt<'_>, node: crate::NodeId, open: &mut impl Open<M>) -> Option<Self> {
        if !fdt.is_available(node) || !fdt.is_compatible(node, SYSCRG_COMPATIBLE) {
            return None;
        }
        let (base, size) = fdt.reg(node)?;
        open.open(base, size).map(Jh7110Clk::new)
    }

    fn desc(id: u32) -> Result<&'static Desc> {
        SYS_CLOCKS.iter().find(|d| d.id == id).ok_or(Error::BadSpec)
    }

    fn reg(&self, id: u32) -> usize {
        let past = if cfg!(feature = "window-escape-canary") { 0x1_0000 } else { 0 };
        past + 4 * id as usize
    }

    fn rmw(&self, id: u32, mask: u32, val: u32) {
        let a = self.reg(id);
        let v = self.win.read32(a);
        self.win.write32(a, (v & !mask) | (val & mask));
    }
}

impl<M: Mmio> ClockOps for Jh7110Clk<M> {
    fn count(&self) -> u32 {
        SYS_CLOCKS.iter().map(|d| d.id).max().map_or(0, |m| m + 1)
    }

    fn input_names(&self) -> &'static [&'static str] {
        INPUTS
    }

    fn parent(&mut self, id: u32) -> Result<Parent> {
        let d = Self::desc(id)?;
        if d.kind == Kind::Mux {
            let sel = ((self.win.read32(self.reg(id)) & MUX_MASK) >> MUX_SHIFT) as usize;
            return d.parents.get(sel).copied().ok_or(Error::Hardware);
        }
        Ok(d.parents[0])
    }

    fn gated(&self, id: u32) -> bool {
        Self::desc(id).is_ok_and(|d| matches!(d.kind, Kind::Gate | Kind::GateDiv { .. }))
    }

    fn enable(&mut self, id: u32) -> Result<()> {
        Self::desc(id)?;
        self.rmw(id, ENABLE, ENABLE);
        Ok(())
    }

    fn disable(&mut self, id: u32) -> Result<()> {
        Self::desc(id)?;
        self.rmw(id, ENABLE, 0);
        Ok(())
    }

    fn is_enabled(&mut self, id: u32) -> Result<bool> {
        Self::desc(id)?;
        Ok(self.win.read32(self.reg(id)) & ENABLE != 0)
    }

    fn rate(&mut self, id: u32, parent_rate: u64) -> Result<u64> {
        match Self::desc(id)?.kind {
            Kind::Gate | Kind::Mux => Ok(parent_rate),
            Kind::Div { .. } | Kind::GateDiv { .. } => {
                let div = (self.win.read32(self.reg(id)) & DIV_MASK) as u64;
                Ok(if div == 0 { 0 } else { parent_rate / div })
            }
        }
    }

    fn set_rate(&mut self, id: u32, rate: u64, parent_rate: u64) -> Result<u64> {
        match Self::desc(id)?.kind {
            Kind::Div { max } | Kind::GateDiv { max } => {
                if rate == 0 || parent_rate == 0 {
                    return Err(Error::BadSpec);
                }
                // Nearest divider inside 1..=max.
                let div = ((parent_rate + rate / 2) / rate).clamp(1, max as u64) as u32;
                self.rmw(id, DIV_MASK, div);
                Ok(parent_rate / div as u64)
            }
            Kind::Gate | Kind::Mux => {
                if rate == parent_rate { Ok(rate) } else { Err(Error::Unsupported) }
            }
        }
    }
}
