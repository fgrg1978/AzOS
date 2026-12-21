// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Buck converters of the SpacemiT P1 (`spacemit,p1`) as regulator providers over [`crate::I2cMasters`].
//! LDOs are not modelled. Nothing in the kernel asks for one.

use crate::fdt::{Fdt, NodeId};
use crate::regulator::{Io, RegulatorOps};
use crate::{Error, I2cMasters, Result};
use azos_devif::i2c::{read_regs, write_bytes};
use azos_devif::I2cCall;

pub const P1_COMPATIBLE: &str = "spacemit,p1";

pub const BUCKS: u8 = 6;
/// `P1_ENABLE_REG(0x47, n)` for `n = 1`.
const BUCK_ENABLE_BASE: u8 = 0x47;
/// Registers per buck (`P1_ENABLE_REG`: `_off + 3 * (_n - 1)`).
const BUCK_STRIDE: u8 = 3;
const ENABLE_BIT: u8 = 1 << 0;

const LOW_BASE_UV: u32 = 500_000;
const LOW_STEP_UV: u32 = 5_000;
const LOW_LAST_SEL: u32 = 170;
const HIGH_BASE_UV: u32 = 1_375_000;
const HIGH_STEP_UV: u32 = 25_000;
const HIGH_FIRST_SEL: u32 = 171;
const HIGH_LAST_SEL: u32 = 254;

/// Voltage of selector `sel` in microvolts. `None` for 255, which can disable the buck on sleep.
pub const fn sel_to_uv(sel: u8) -> Option<u32> {
    let s = sel as u32;
    if s <= LOW_LAST_SEL {
        Some(LOW_BASE_UV + s * LOW_STEP_UV)
    } else if s <= HIGH_LAST_SEL {
        Some(HIGH_BASE_UV + (s - HIGH_FIRST_SEL) * HIGH_STEP_UV)
    } else {
        None
    }
}

/// Selector for exactly `uv`. `None` when `uv` is not on the grid.
pub const fn uv_to_sel(uv: u32) -> Option<u8> {
    if uv >= LOW_BASE_UV && uv <= LOW_BASE_UV + LOW_LAST_SEL * LOW_STEP_UV {
        let d = uv - LOW_BASE_UV;
        if d % LOW_STEP_UV == 0 {
            return Some((d / LOW_STEP_UV) as u8);
        }
    } else if uv >= HIGH_BASE_UV && uv <= HIGH_BASE_UV + (HIGH_LAST_SEL - HIGH_FIRST_SEL) * HIGH_STEP_UV {
        let d = uv - HIGH_BASE_UV;
        if d % HIGH_STEP_UV == 0 {
            return Some((HIGH_FIRST_SEL + d / HIGH_STEP_UV) as u8);
        }
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct P1Buck {
    /// The I2C master's window base (its device-tree `reg`).
    ctrl: u64,
    /// The PMIC's 7-bit address.
    addr: u8,
    /// 1..=6.
    n: u8,
}

impl P1Buck {
    /// Buck `n` (1..=6) of the PMIC at `addr` behind the master at `ctrl`.
    pub const fn new(ctrl: u64, addr: u8, n: u8) -> Option<Self> {
        if n >= 1 && n <= BUCKS { Some(P1Buck { ctrl, addr, n }) } else { None }
    }

    /// A `buckN` node under `regulators`, under a `spacemit,p1` node, under an I2C controller with a `reg`.
    pub fn from_dt(fdt: &Fdt<'_>, node: NodeId) -> Option<Self> {
        if !fdt.is_available(node) {
            return None;
        }
        let n = fdt.name(node)?.strip_prefix("buck")?.parse::<u8>().ok()?;
        let anc = fdt.ancestors(node)?;
        let a = anc.as_slice();
        let [.., master, pmic, regulators] = a else { return None };
        if fdt.name(*regulators)? != "regulators" || !fdt.is_compatible(*pmic, P1_COMPATIBLE) {
            return None;
        }
        let addr = u8::try_from(fdt.reg(*pmic)?.0).ok()?;
        P1Buck::new(fdt.reg(*master)?.0, addr, n)
    }

    pub const fn ctrl(&self) -> u64 {
        self.ctrl
    }

    fn enable_reg(&self) -> u8 {
        BUCK_ENABLE_BASE + BUCK_STRIDE * (self.n - 1)
    }

    fn vsel_reg(&self) -> u8 {
        self.enable_reg() + 1
    }

    /// Voltage the selector holds, in microvolts. [`Error::Hardware`] for selector 255 or a PMIC that did not answer.
    /// Public, with [`P1Buck::write_uv`], because a voltage step is several I2C transfers (hundreds of microseconds, too long for a spin lock). Record via [`crate::effect::issue`] first, and let no one else write this selector.
    pub fn read_uv(&self, i2c: &mut dyn I2cMasters) -> Result<u32> {
        let sel = read_reg(self.device(i2c)?, self.vsel_reg())?;
        sel_to_uv(sel).ok_or(Error::Hardware)
    }

    /// Write the selector for exactly `uv` and read it back. [`Error::Constraint`] if `uv` is off the grid. [`Error::Hardware`] if the selector did not hold.
    /// The read-back proves the register keeps the write, not that the output has moved.
    pub fn write_uv(&self, i2c: &mut dyn I2cMasters, uv: u32) -> Result<()> {
        let sel = uv_to_sel(uv).ok_or(Error::Constraint)?;
        let reg = self.vsel_reg();
        let dev = self.device(i2c)?;
        write_reg(dev, reg, sel)?;
        if read_reg(dev, reg)? != sel {
            return Err(Error::Hardware);
        }
        Ok(())
    }

    /// The call bound to this PMIC. [`Error::Unsupported`] when its master is not there.
    fn device<'m>(&self, i2c: &'m mut dyn I2cMasters) -> Result<&'m mut dyn I2cCall> {
        i2c.device(self.ctrl, self.addr).ok_or(Error::Unsupported)
    }
}

/// One register. A refused transfer is [`Error::Hardware`].
fn read_reg(dev: &mut dyn I2cCall, reg: u8) -> Result<u8> {
    let mut v = [0u8; 1];
    read_regs(dev, reg, &mut v).map_err(|_| Error::Hardware)?;
    Ok(v[0])
}

fn write_reg(dev: &mut dyn I2cCall, reg: u8, val: u8) -> Result<()> {
    write_bytes(dev, &[reg, val]).map_err(|_| Error::Hardware)
}

fn i2c<'a, 'b>(io: &'b mut Io<'a>) -> Result<&'b mut (dyn I2cMasters + 'a)> {
    io.i2c.as_deref_mut().ok_or(Error::Unsupported)
}

impl RegulatorOps for P1Buck {
    fn needs_i2c(&self) -> bool {
        true
    }

    fn reachable(&self, io: &Io<'_>) -> bool {
        io.i2c.as_ref().is_some_and(|b| b.present(self.ctrl))
    }

    fn enable(&mut self, io: &mut Io<'_>) -> Result<()> {
        let reg = self.enable_reg();
        let dev = self.device(i2c(io)?)?;
        let v = read_reg(dev, reg)?;
        // Already on (the firmware left it so): no write.
        if v & ENABLE_BIT == 0 {
            write_reg(dev, reg, v | ENABLE_BIT)?;
        }
        Ok(())
    }

    fn disable(&mut self, io: &mut Io<'_>) -> Result<()> {
        let reg = self.enable_reg();
        let dev = self.device(i2c(io)?)?;
        let v = read_reg(dev, reg)?;
        if v & ENABLE_BIT != 0 {
            write_reg(dev, reg, v & !ENABLE_BIT)?;
        }
        Ok(())
    }

    fn is_enabled(&mut self, io: &mut Io<'_>) -> Result<bool> {
        let reg = self.enable_reg();
        Ok(read_reg(self.device(i2c(io)?)?, reg)? & ENABLE_BIT != 0)
    }

    fn voltage(&mut self, io: &mut Io<'_>) -> Result<u32> {
        self.read_uv(i2c(io)?)
    }

    fn set_voltage(&mut self, io: &mut Io<'_>, uv: u32) -> Result<()> {
        self.write_uv(i2c(io)?, uv)
    }
}
