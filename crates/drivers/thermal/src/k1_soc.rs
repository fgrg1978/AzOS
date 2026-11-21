// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SpacemiT K1 clusters on the SoC frameworks: [`K1Hw`] for
//! [`crate::k1::K1Opp`], and the plan that reads the clusters out of the
//! device tree.
//!
//! A clock change is a register write in `azos_soc::clk`, taken under the
//! frameworks' lock like any other change, and recorded as a write-ahead
//! effect first. [`K1Clocks`] is one operation at a time. The caller decides
//! how the lock is held for that operation. The kernel locks for the one
//! call (`LockedClocks` in `kernel/src/boot/thermal.rs`).
//!
//! The rail is a P1 PMIC buck on I2C. A voltage step is several transfers
//! (the selector write and its read-back, plus the voltage read before
//! them), hundreds of microseconds on the wire. That is longer than a spin
//! lock may be held (`LOCK_MAX_HOLD_US`), and a sleeping lock may not be
//! held across a device wait. The rail therefore skips the regulator
//! manager. The plan keeps a copy of the buck ([`azos_soc::k1::P1Buck`],
//! plain data) and its constraints, and [`SocK1Hw`] records the effect and
//! drives the buck with no lock held. The write-ahead rule, the DT limits
//! and the order stay. What is given up is the manager's bookkeeping, which
//! a DVFS step does not change: it neither enables nor disables the rail.
//! Nothing else writes this rail's selector. A cluster's `cpu-supply` has
//! no other consumer.
//!
//! The kernel builds one [`SocK1Hw`] per thermal tick
//! (`kernel/src/boot/thermal.rs`).

use azos_dtb::DtEnergy;
use azos_energy::model::EnergyModel;
use azos_energy::opp::ActuateError;
use azos_soc::clk::{Clk, ClockTree};
use azos_soc::consumer::{self, Sel};
use azos_soc::effect::{self, issue, Class, Effect, Op};
use azos_soc::k1::P1Buck;
use azos_soc::regulator::{Reg, Regulators};
use azos_soc::{EffectSink, Error, Fdt, I2cMasters, NodeId};

use crate::k1::{K1Hw, K1Table, MAX_K1_DOMAINS};

/// A rejected request is `Refused`. Timeout (`-110`) and a hardware fault
/// (`-5`) stay transport failures, carrying the cause's errno-style code.
fn actuate(e: Error) -> ActuateError {
    match e {
        Error::Timeout => ActuateError::Fault(-110),
        Error::Hardware => ActuateError::Fault(-5),
        _ => ActuateError::Refused,
    }
}

/// Clock framework the way [`SocK1Hw`] uses it: one operation at a time, each a short register access.
pub trait K1Clocks {
    /// Rate of `clk` as it reads back, Hz.
    fn rate(&mut self, clk: Clk) -> Result<u64, Error>;
    /// Rate [`K1Clocks::set_rate`] would land on for `hz`. Writes nothing.
    fn round_rate(&mut self, clk: Clk, hz: u64) -> Result<u64, Error>;
    /// Move `clk` to the closest rate it can make, after the write-ahead effect, and return that rate.
    fn set_rate(&mut self, clk: Clk, hz: u64) -> Result<u64, Error>;
}

/// One K1 cluster, as the frameworks name its clock and its buck.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct K1Wires {
    /// Cluster rate clock. An APMU `CPU_Cn` clock of the K1 clock controller.
    pub clk: Clk,
    /// Supply, as the regulator framework numbers it. Only the identity matters: two clusters with the same one share a buck.
    pub rail: Reg,
    /// The buck [`SocK1Hw`] drives itself, outside the regulator manager.
    pub buck: P1Buck,
    /// Rail's `regulator-min-microvolt`. [`SocK1Hw`] holds a request inside
    /// this and [`K1Wires::max_uv`], which is what the manager would have done.
    pub min_uv: u32,
    /// Rail's `regulator-max-microvolt`.
    pub max_uv: u32,
}

/// K1 clusters for one tick. Rebuilt the same way the other boards rebuild their CPU clock.
///
/// The clock moves through `clocks`, with a write-ahead `KIND_CLOCK` effect
/// on each call. The rail moves through the buck, after a `KIND_REGULATOR`
/// set-voltage effect in `fx`, and the voltage is held to the rail's
/// constraints. A request over the DT ceiling is refused here as well as in
/// the actuator.
pub struct SocK1Hw<'a, C: K1Clocks> {
    /// Clock framework, one operation at a time.
    pub clocks: C,
    /// I2C master the PMIC sits on.
    pub i2c: &'a mut dyn I2cMasters,
    /// Where the rail's effects are recorded, before the transfer.
    pub fx: &'a mut dyn EffectSink,
    /// Clock and rail of each cluster. `None` means that cluster is not wired.
    pub wires: [Option<K1Wires>; MAX_K1_DOMAINS],
    /// Busy-wait this many microseconds. The kernel passes its timebase.
    pub delay: fn(u32),
}

impl<C: K1Clocks> SocK1Hw<'_, C> {
    fn wires(&self, domain: usize) -> Result<K1Wires, ActuateError> {
        self.wires.get(domain).copied().flatten().ok_or(ActuateError::Unsupported)
    }
}

impl<C: K1Clocks> K1Hw for SocK1Hw<'_, C> {
    fn cpu_khz(&mut self, domain: usize) -> Result<u32, ActuateError> {
        let w = self.wires(domain)?;
        let hz = self.clocks.rate(w.clk).map_err(actuate)?;
        u32::try_from(hz / 1000).map_err(|_| ActuateError::Fault(-5))
    }

    fn set_cpu_khz(&mut self, domain: usize, khz: u32) -> Result<(), ActuateError> {
        let w = self.wires(domain)?;
        let hz = u64::from(khz) * 1000;
        self.clocks.set_rate(w.clk, hz).map(|_| ()).map_err(actuate)
    }

    fn round_khz(&mut self, domain: usize, khz: u32) -> Result<u32, ActuateError> {
        let w = self.wires(domain)?;
        let hz = self.clocks.round_rate(w.clk, u64::from(khz) * 1000).map_err(actuate)?;
        u32::try_from(hz / 1000).map_err(|_| ActuateError::Fault(-5))
    }

    fn rail_of(&self, domain: usize) -> Option<u8> {
        self.wires(domain).ok().map(|w| w.rail.0)
    }

    fn voltage_uv(&mut self, domain: usize) -> Result<u32, ActuateError> {
        let w = self.wires(domain)?;
        w.buck.read_uv(&mut *self.i2c).map_err(actuate)
    }

    fn set_voltage_uv(&mut self, domain: usize, uv: u32) -> Result<(), ActuateError> {
        let w = self.wires(domain)?;
        if w.max_uv == 0 || uv < w.min_uv || uv > w.max_uv {
            return Err(ActuateError::Refused);
        }
        let e = Effect { kind: effect::KIND_REGULATOR, op: Op::SetVoltage, class: Class::Reversible, provider: w.rail.0, id: 0, value: u64::from(uv) };
        let i2c = &mut *self.i2c;
        issue(&mut *self.fx, e, || w.buck.write_uv(i2c, uv)).map_err(actuate)
    }

    fn delay_us(&mut self, us: u32) {
        (self.delay)(us);
    }
}

/// Clusters as the device tree and the frameworks describe them: which clock and rail each one has, and its OPP table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct K1Plan {
    /// Clock and rail of each energy-model domain.
    pub wires: [Option<K1Wires>; MAX_K1_DOMAINS],
    /// Table for that domain, already checked against the rail's constraints.
    pub tables: [Option<K1Table>; MAX_K1_DOMAINS],
    /// Clusters left out: no table, no clock, no rail, a table the rail cannot run, or a domain past [`MAX_K1_DOMAINS`].
    ///
    /// A cluster left out is not touched. Its requests are `Unsupported`.
    pub left_out: u8,
    /// OPPs of the energy model with no row in the cluster's table, per domain.
    ///
    /// That is a frequency the model has and the device tree does not carry
    /// at that exact kHz, or a row dropped for sitting over the rail. A
    /// request for one is refused, so the governor and the heat cannot use
    /// it. A model from somewhere other than this same tree (the signed
    /// topology) whose frequencies are a kilohertz off lands every OPP here.
    pub unmatched: [u8; MAX_K1_DOMAINS],
}

/// Node of energy-model CPU `n`: the `n`-th `device_type = "cpu"` child of `/cpus`, in document order. The model numbers CPUs that way.
fn nth_cpu(fdt: &Fdt<'_>, n: usize) -> Option<NodeId> {
    let cpus = fdt.children(NodeId(0)).find(|&c| fdt.name(c) == Some("cpus"))?;
    fdt.children(cpus)
        .filter(|&c| fdt.prop(c, "device_type").is_some_and(|v| v.starts_with(b"cpu\0")))
        .nth(n)
}

/// Clusters from the device tree, one per performance domain of `model`.
///
/// The governor and the thermal caps name domains by that model. Each domain
/// contributes its first CPU's `clocks` entry 0 (the rate clock), its
/// `cpu-supply`, the `operating-points-v2` table from `dt`, and the rail's
/// `regulator-max-microvolt` and `regulator-ramp-delay`.
///
/// The Jupiter tree has two shared tables, one per cluster, and one
/// `cpu-supply` for all eight CPUs, so both domains come out with the same
/// `Reg`. That is what [`crate::k1::K1Hw::rail_of`] reports, and what the
/// actuator uses to hold the shared rail.
pub fn k1_plan(fdt: &Fdt<'_>, dt: &DtEnergy, model: &EnergyModel, clocks: &ClockTree<'_>, regs: &Regulators<'_>) -> K1Plan {
    let mut plan = K1Plan::default();
    for (domain, d) in model.domains().iter().enumerate() {
        if domain >= MAX_K1_DOMAINS {
            plan.left_out = plan.left_out.saturating_add(1);
            continue;
        }
        let wired = (|| {
            let cpu = nth_cpu(fdt, d.cpus.trailing_zeros() as usize)?;
            let clk = clocks.get(fdt, cpu, Sel::Index(0)).ok()?;
            let rail = regs.get_supply(fdt, cpu, "cpu").ok()?;
            let c = regs.constraints(rail)?;
            // The buck behind `cpu-supply` has to be a P1 buck. Anything else is a cluster this plan cannot drive.
            let buck = P1Buck::from_dt(fdt, consumer::phandle(fdt, cpu, "cpu-supply").ok()?)?;
            let ph = fdt.u32_prop(cpu, "operating-points-v2")?;
            let t = dt.tables().iter().find(|t| t.phandle == ph)?;
            Some((
                K1Wires { clk, rail, buck, min_uv: c.min_uv, max_uv: c.max_uv },
                K1Table::from_dt(t, c.max_uv, c.ramp_uv_per_us).ok()?,
            ))
        })();
        match wired {
            Some((w, t)) => {
                plan.unmatched[domain] = d.opps().iter().filter(|o| t.row(o.freq_khz).is_none()).count() as u8;
                plan.wires[domain] = Some(w);
                plan.tables[domain] = Some(t);
            }
            None => plan.left_out = plan.left_out.saturating_add(1),
        }
    }
    plan
}
