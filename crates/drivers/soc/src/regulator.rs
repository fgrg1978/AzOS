// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One provider per rail. Enable is reference-counted, voltage stays inside the node's constraints, and a consumer names the rail with `<name>-supply`.
//! No min and no max means the rail is not adjustable. `regulator-always-on` stays pinned. A request of `[min, max]` picks the lowest voltage the constraints allow.

use crate::effect::{self, issue, Class, Effect, EffectSink, Op};
use crate::fdt::{Fdt, NodeId};
use crate::{consumer, Error, I2cMasters, Result};

pub const MAX_REGULATORS: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Reg(pub u8);

/// Limits taken from the rail's device-tree node.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Constraints {
    /// Microvolts. Both stay 0 when the node sets no voltage range.
    pub min_uv: u32,
    pub max_uv: u32,
    /// `regulator-ramp-delay`, microvolts per microsecond. 0 if the node omits it. A lower bound on the slew, not a promise.
    pub ramp_uv_per_us: u32,
    pub always_on: bool,
}

/// How a rail's registers are reached. PMIC rails need the I2C master, when the image has one.
pub struct Io<'a> {
    /// Master for PMIC rails. `None` when the image has none.
    pub i2c: Option<&'a mut dyn I2cMasters>,
}

pub trait RegulatorOps {
    /// `true` when the rail is reached over I2C. Such a rail is registered only if the image has a master.
    fn needs_i2c(&self) -> bool {
        false
    }
    /// `false` when the registers cannot be reached yet. The rail is skipped. A write that cannot happen is not recorded.
    fn reachable(&self, io: &Io<'_>) -> bool {
        let _ = io;
        true
    }
    fn enable(&mut self, io: &mut Io<'_>) -> Result<()>;
    fn disable(&mut self, io: &mut Io<'_>) -> Result<()>;
    fn is_enabled(&mut self, io: &mut Io<'_>) -> Result<bool>;
    /// The voltage now, microvolts.
    fn voltage(&mut self, io: &mut Io<'_>) -> Result<u32>;
    /// Set exactly `uv` microvolts. The constraints were already checked. A fixed rail returns `Unsupported` for any other voltage.
    fn set_voltage(&mut self, io: &mut Io<'_>, uv: u32) -> Result<()>;
}

struct Slot<'p> {
    node: NodeId,
    ops: &'p mut dyn RegulatorOps,
    constraints: Constraints,
    refs: u16,
    /// The rail's permanent `always-on` reference has been taken.
    pinned: bool,
}

pub struct Regulators<'p> {
    slots: [Option<Slot<'p>>; MAX_REGULATORS],
}

impl<'p> Default for Regulators<'p> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'p> Regulators<'p> {
    pub const fn new() -> Self {
        Regulators { slots: [const { None }; MAX_REGULATORS] }
    }

    pub fn add(&mut self, fdt: &Fdt<'_>, node: NodeId, ops: &'p mut dyn RegulatorOps) -> Result<Reg> {
        let constraints = Constraints {
            min_uv: fdt.u32_prop(node, "regulator-min-microvolt").unwrap_or(0),
            max_uv: fdt.u32_prop(node, "regulator-max-microvolt").unwrap_or(0),
            ramp_uv_per_us: fdt.u32_prop(node, "regulator-ramp-delay").unwrap_or(0),
            always_on: fdt.has_prop(node, "regulator-always-on"),
        };
        if constraints.min_uv > constraints.max_uv {
            return Err(Error::Constraint);
        }
        let i = self.slots.iter().position(|s| s.is_none()).ok_or(Error::Full)?;
        self.slots[i] = Some(Slot { node, ops, constraints, refs: 0, pinned: false });
        Ok(Reg(i as u8))
    }

    /// The rail named by `consumer`'s `<name>-supply`.
    pub fn get_supply(&self, fdt: &Fdt<'_>, consumer: NodeId, name: &str) -> Result<Reg> {
        let mut buf = [0u8; 48];
        let suffix = b"-supply";
        if name.len() + suffix.len() > buf.len() {
            return Err(Error::BadSpec);
        }
        buf[..name.len()].copy_from_slice(name.as_bytes());
        buf[name.len()..name.len() + suffix.len()].copy_from_slice(suffix);
        let prop = core::str::from_utf8(&buf[..name.len() + suffix.len()]).map_err(|_| Error::BadSpec)?;
        let node = consumer::phandle(fdt, consumer, prop)?;
        self.slots
            .iter()
            .position(|s| s.as_ref().is_some_and(|s| s.node == node))
            .map(|i| Reg(i as u8))
            .ok_or(Error::NoProvider)
    }

    fn slot(&mut self, r: Reg) -> Result<&mut Slot<'p>> {
        self.slots.get_mut(r.0 as usize).and_then(|s| s.as_mut()).ok_or(Error::NoProvider)
    }

    pub fn constraints(&self, r: Reg) -> Option<Constraints> {
        self.slots.get(r.0 as usize)?.as_ref().map(|s| s.constraints)
    }

    pub fn refs(&self, r: Reg) -> u16 {
        self.slots.get(r.0 as usize).and_then(|s| s.as_ref()).map_or(0, |s| s.refs)
    }

    /// Switch on each reachable `regulator-always-on` rail and pin a reference. Returns how many came on.
    /// Every rail is tried. The first error comes back after the last try. An unreachable rail is skipped, stays pending, and is not an error.
    pub fn enable_always_on(&mut self, io: &mut Io<'_>, fx: &mut dyn EffectSink) -> Result<usize> {
        let mut n = 0;
        let mut first_err = None;
        for i in 0..MAX_REGULATORS {
            let want = self.slots[i].as_ref().is_some_and(|s| s.constraints.always_on && !s.pinned && s.ops.reachable(io));
            if want {
                match self.enable(io, fx, Reg(i as u8)) {
                    Ok(()) => {
                        self.slot(Reg(i as u8))?.pinned = true;
                        n += 1;
                    }
                    Err(e) => {
                        first_err.get_or_insert(e);
                    }
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(n),
        }
    }

    /// `regulator-always-on` rails still holding no reference: unreachable last time, or refused.
    pub fn always_on_pending(&self) -> u8 {
        self.slots.iter().flatten().filter(|s| s.constraints.always_on && !s.pinned).count() as u8
    }

    /// Take a reference. The first one switches the rail on.
    pub fn enable(&mut self, io: &mut Io<'_>, fx: &mut dyn EffectSink, r: Reg) -> Result<()> {
        let refs = self.slot(r)?.refs;
        if refs == 0 {
            let s = self.slot(r)?;
            issue(fx, fx_of(r, Op::Enable, Class::Reversible, 0), || s.ops.enable(io))?;
        }
        self.slot(r)?.refs = refs + 1;
        Ok(())
    }

    /// Drop a reference. The last one switches the rail off. A pinned always-on reference is never released.
    pub fn disable(&mut self, io: &mut Io<'_>, fx: &mut dyn EffectSink, r: Reg) -> Result<()> {
        let s = self.slot(r)?;
        let floor = u16::from(s.pinned);
        if s.refs <= floor {
            return Err(Error::Unbalanced);
        }
        if s.refs == 1 {
            let s = self.slot(r)?;
            issue(fx, fx_of(r, Op::Disable, Class::Safe, 0), || s.ops.disable(io))?;
        }
        self.slot(r)?.refs -= 1;
        Ok(())
    }

    pub fn is_enabled(&mut self, io: &mut Io<'_>, r: Reg) -> Result<bool> {
        self.slot(r)?.ops.is_enabled(io)
    }

    pub fn voltage(&mut self, io: &mut Io<'_>, r: Reg) -> Result<u32> {
        self.slot(r)?.ops.voltage(io)
    }

    /// Lowest voltage inside both `min_uv..=max_uv` and the rail's constraints. No overlap, or a rail with no voltage limits, is `Constraint`.
    pub fn set_voltage(&mut self, io: &mut Io<'_>, fx: &mut dyn EffectSink, r: Reg, min_uv: u32, max_uv: u32) -> Result<u32> {
        let c = self.slot(r)?.constraints;
        if c.max_uv == 0 || min_uv > max_uv {
            return Err(Error::Constraint);
        }
        let lo = min_uv.max(c.min_uv);
        let hi = max_uv.min(c.max_uv);
        if lo > hi {
            return Err(Error::Constraint);
        }
        let s = self.slot(r)?;
        issue(fx, fx_of(r, Op::SetVoltage, Class::Reversible, lo as u64), || s.ops.set_voltage(io, lo))?;
        Ok(lo)
    }
}

fn fx_of(r: Reg, op: Op, class: Class, value: u64) -> Effect {
    Effect { kind: effect::KIND_REGULATOR, op, class, provider: r.0, id: 0, value }
}
