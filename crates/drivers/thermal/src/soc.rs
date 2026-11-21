// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`jh7110::CpuClock`] on a clock from the [`azos_soc`] tree.
//!
//! One thermal step is one `set_cpu_khz`. The register write goes through
//! the framework, so it is a write-ahead `KIND_CLOCK` set-rate, same as any
//! other clock change. The cap that cools the machine is on the flight
//! recorder before the clock moves.
//!
//! The cluster rail stays where firmware left it. The only regulator
//! provider is the fixed one, and it has no register. The clock may drop
//! below the boot rate and come back up to it, and no further.
//! `ceiling_khz` is that boot rate, the only rate the unmoved rail is known
//! to carry. A faster request is [`ActuateError::Refused`], which the
//! runtime counts the same way as a clock that will not move. A board that
//! can move the rail adds the voltage step (rail first on the way up, clock
//! first on the way down) together with its regulator provider.
//!
//! On the VisionFive 2 the kernel thermal task
//! (`kernel/src/boot/thermal.rs`) builds one of these per tick. [`cpu_clock`]
//! is the clock the first CPU node names, and the rate read at boot is the
//! ceiling.

use azos_energy::opp::ActuateError;
use azos_soc::clk::{Clk, ClockTree};
use azos_soc::consumer::Sel;
use azos_soc::fdt::{Fdt, NodeId};
use azos_soc::{EffectSink, Error};

use crate::jh7110::CpuClock;

/// One tick's view of the cluster clock. The kernel rebuilds it from the
/// clock tree and the effect sink on every wake.
pub struct SocCpuClock<'a, 'p> {
    /// Clock tree for this tick.
    pub tree: &'a mut ClockTree<'p>,
    /// Flight recorder. The set-rate effect lands here before the register write.
    pub fx: &'a mut dyn EffectSink,
    /// Cluster clock (a divider off the CPU root).
    pub clk: Clk,
    /// Fastest rate the unmoved rail is known to carry, kHz. The boot rate.
    pub ceiling_khz: u32,
}

/// Timeout (`-110`) and a hardware fault (`-5`) stay transport failures.
/// Anything the framework or the sink simply rejected is `Refused`.
fn actuate(e: Error) -> ActuateError {
    match e {
        Error::Timeout => ActuateError::Fault(-110),
        Error::Hardware => ActuateError::Fault(-5),
        _ => ActuateError::Refused,
    }
}

/// Cluster clock: `clocks` entry 0 of the first `device_type = "cpu"` node
/// under `/cpus`.
///
/// The JH7110 runs every core from that one clock, so the first CPU's clock
/// is the cluster's. `None` when the tree has no such node, or the manager
/// has no provider for the clock it names.
pub fn cpu_clock(fdt: &Fdt<'_>, tree: &ClockTree<'_>) -> Option<Clk> {
    let root = NodeId(0);
    let cpus = fdt.children(root).find(|&n| fdt.name(n) == Some("cpus"))?;
    let cpu = fdt.children(cpus).find(|&n| fdt.prop(n, "device_type").is_some_and(|v| v.starts_with(b"cpu\0")))?;
    tree.get(fdt, cpu, Sel::Index(0)).ok()
}

impl SocCpuClock<'_, '_> {
    fn set_clock(&mut self, khz: u32) -> Result<(), ActuateError> {
        let hz = u64::from(khz) * 1000;
        self.tree.set_rate(self.fx, self.clk, hz).map(|_| ()).map_err(actuate)
    }
}

impl CpuClock for SocCpuClock<'_, '_> {
    fn set_cpu_khz(&mut self, khz: u32) -> Result<(), ActuateError> {
        if khz > self.ceiling_khz {
            return Err(ActuateError::Refused);
        }
        self.set_clock(khz)
    }
}
