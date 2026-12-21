// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Turn `azos_dtb::dtb_energy` into an [`EnergyModel`]. [`crate::model::resolve`] checks the result.
//!
//! CPUs that share an `opp-shared` table are one domain. Every other CPU that names a table is its own domain. Masks are logical CPUs: the caller maps `reg`, not document order. Top capacity is `capacity-dmips-mhz` times the top frequency, scaled so the largest is 1024. If that property is missing, every CPU is treated as equal. Power is `opp-microwatt` converted to mW. It is never invented.
//!
//! Depth 0 is an implicit `wfi`. The binding does not list it. Exit latency is entry plus exit, because I3 wants the time back to running, including an entry the wake-up cut short. A `min-residency-us` below that is raised ([`residencies_raised`]). The binding carries no idle power.

use azos_dtb::{DtCpuEnergy, DtEnergy, DtIdleState, DtOpp, DtOppTable, DT_ENERGY_NAME, DT_ENERGY_OPPS};

use crate::model::{
    EnergyModel, IdleState, ModelFault, ModelSource, Opp, PerfDomain, CAPACITY_SCALE,
};

/// Logical CPU of a `cpu` node's `reg`, `None` if this boot has no such CPU.
pub type LogicalOf<'a> = &'a dyn Fn(u64) -> Option<usize>;

/// Logical-CPU bit of node `c`, or 0 (not a CPU of this boot, or past bit 63).
fn bit_of(c: &DtCpuEnergy, logical: LogicalOf) -> u64 {
    logical(c.reg).filter(|&l| l < 64).map_or(0, |l| 1u64 << l)
}

/// `None` when no CPU names an OPP table. `Some(Err)` when the tables cannot become a model. `logical` maps a node's `reg` onto a logical CPU.
pub fn from_dt(dt: &DtEnergy, logical: LogicalOf) -> Option<Result<EnergyModel, ModelFault>> {
    let cpus = dt.cpus();
    let with = cpus.iter().filter(|c| c.opp_table != 0).count();
    if with == 0 {
        return None;
    }
    Some(build(dt, with == cpus.len(), logical))
}

/// First CPU node, in document order, of the domain `mask` names.
pub fn domain_first_cpu<'a>(dt: &'a DtEnergy, mask: u64, logical: LogicalOf) -> Option<&'a DtCpuEnergy> {
    dt.cpus().iter().find(|c| bit_of(c, logical) & mask != 0)
}

fn build(dt: &DtEnergy, all: bool, logical: LogicalOf) -> Result<EnergyModel, ModelFault> {
    if !all {
        return Err(ModelFault::DtPartialTables);
    }
    if dt.truncated || dt.tables().iter().any(|t| t.truncated) {
        return Err(ModelFault::DtTruncated);
    }
    let cpus = dt.cpus();
    let table_of = |phandle: u32| dt.tables().iter().find(|t| t.phandle == phandle);

    // Per CPU: OPPs in order, and capacity before the 1024 scale.
    let mut sorted = [[DtOpp::EMPTY; DT_ENERGY_OPPS]; azos_dtb::DT_ENERGY_CPUS];
    let mut n_opps = [0usize; azos_dtb::DT_ENERGY_CPUS];
    let mut raw = [0u64; azos_dtb::DT_ENERGY_CPUS];
    let dmips_all = cpus.iter().all(|c| c.capacity_dmips_mhz != 0);
    for (i, c) in cpus.iter().enumerate() {
        let t = table_of(c.opp_table).ok_or(ModelFault::DtUnknownPhandle)?;
        n_opps[i] = sort_opps(t, &mut sorted[i]);
        let fmax_hz = if n_opps[i] == 0 { 0 } else { sorted[i][n_opps[i] - 1].hz };
        let dmips = if dmips_all { c.capacity_dmips_mhz as u64 } else { 1 };
        raw[i] = dmips.saturating_mul(fmax_hz / 1_000_000);
    }
    let raw_max = raw[..cpus.len()].iter().copied().max().unwrap_or(0).max(1);

    let mut m = EnergyModel::from_source(ModelSource::Dtb);
    // Document index of nodes already placed. The domain mask is logical CPUs.
    let mut placed = [false; azos_dtb::DT_ENERGY_CPUS];
    for (i, c) in cpus.iter().enumerate() {
        // Not a CPU on this boot: give it no domain, and do not take idle states from it.
        let lead = bit_of(c, logical);
        if placed[i] || lead == 0 {
            continue;
        }
        let t = table_of(c.opp_table).ok_or(ModelFault::DtUnknownPhandle)?;
        let mut mask = lead;
        placed[i] = true;
        if t.shared {
            for (j, o) in cpus.iter().enumerate().skip(i + 1) {
                if o.opp_table == c.opp_table {
                    mask |= bit_of(o, logical);
                    placed[j] = true;
                }
            }
        }
        let mut d = PerfDomain::new(mask);
        let cap_top = (raw[i] * CAPACITY_SCALE as u64 / raw_max) as u16;
        let ops = &sorted[i][..n_opps[i]];
        let fmax = ops.last().map_or(1, |o| o.hz).max(1);
        for o in ops {
            let khz = o.hz / 1_000;
            if khz == 0 || khz > u32::MAX as u64 {
                return Err(ModelFault::DtBadFrequency);
            }
            let cap = ((cap_top as u128 * o.hz as u128) / fmax as u128).max(1) as u16;
            let mw = ((o.microwatt + 500) / 1_000).min(u32::MAX as u64) as u32;
            d.push_opp(Opp { freq_khz: khz as u32, capacity: cap, power_mw: mw })
                .map_err(|_| ModelFault::TooManyOpps { domain: m.domains().len() as u8 })?;
        }
        // Depth 0 is the architectural wait. The DTB never lists it.
        d.push_idle(IdleState::new(b"wfi", 1, 1, 0)).map_err(|_| ModelFault::TooManyIdleStates { domain: m.domains().len() as u8 })?;
        for &ph in &c.idle_states[..c.n_idle as usize] {
            let s = dt.idle_states().iter().find(|s| s.phandle == ph).ok_or(ModelFault::DtUnknownPhandle)?;
            let mut buf = [0u8; 8];
            let name: &[u8] = if s.name_len > 0 {
                &s.name[..s.name_len as usize]
            } else {
                buf[..5].copy_from_slice(b"state");
                buf[5] = b'0' + (d.idle_states().len() as u8 % 10);
                &buf[..6]
            };
            let exit = exit_latency_us(s);
            d.push_idle(IdleState::new(name, exit, s.min_residency_us.max(exit), 0))
                .map_err(|_| ModelFault::TooManyIdleStates { domain: m.domains().len() as u8 })?;
        }
        m.push_domain(d).map_err(|_| ModelFault::TooManyDomains)?;
    }
    Ok(m)
}

/// `entry-latency-us` plus `exit-latency-us`, and at least 1. I3 counts the whole trip back to running.
fn exit_latency_us(s: &DtIdleState) -> u32 {
    s.entry_latency_us.saturating_add(s.exit_latency_us).max(1)
}

/// A listed state whose `min-residency-us` sat below its exit latency. A sleep that short never pays for the wake, so the model raises the residency instead of rejecting the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResidencyRaised {
    /// The state's phandle.
    pub phandle: u32,
    /// `idle-state-name`, truncated; empty if absent.
    pub name: [u8; DT_ENERGY_NAME],
    /// Bytes used in `name`.
    pub name_len: u8,
    /// What the DTB said (0: absent).
    pub min_residency_us: u32,
    /// What the model uses instead (the state's exit latency).
    pub exit_latency_us: u32,
}

impl ResidencyRaised {
    /// The state's name (empty if the DTB gave none).
    pub fn name(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }
}

/// States whose residency [`from_dt`] raises, in document order. Boot logs them: the DTB asked for a stay that cannot pay for the exit.
pub fn residencies_raised(dt: &DtEnergy) -> impl Iterator<Item = ResidencyRaised> + '_ {
    dt.idle_states()
        .iter()
        .filter(|s| dt.cpus().iter().any(|c| c.idle_states[..c.n_idle as usize].contains(&s.phandle)))
        .filter(|s| s.min_residency_us < exit_latency_us(s))
        .map(|s| ResidencyRaised {
            phandle: s.phandle,
            name: s.name,
            name_len: s.name_len,
            min_residency_us: s.min_residency_us,
            exit_latency_us: exit_latency_us(s),
        })
}

/// Copy `t`'s OPPs into `out`, slowest first. The binding does not promise an order.
fn sort_opps(t: &DtOppTable, out: &mut [DtOpp; DT_ENERGY_OPPS]) -> usize {
    let n = t.n_opps as usize;
    out[..n].copy_from_slice(&t.opps[..n]);
    for i in 1..n {
        let mut j = i;
        while j > 0 && out[j - 1].hz > out[j].hz {
            out.swap(j - 1, j);
            j -= 1;
        }
    }
    n
}
