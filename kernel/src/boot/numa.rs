// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which memory belongs to which node, as the firmware says it: the device tree's `numa-node-id` and `/distance-map`, or ACPI's SRAT and SLIT.
//! Read before the page allocator starts; a table that is missing, damaged or only partly naming its nodes leaves the machine as one node.

use azos_mm::numa::{CpuDomains, NodeMap};
use azos_records::kprintln;

pub(crate) struct Found {
    pub map: NodeMap,
    pub source: &'static str,
    /// Device tree only: lowest and highest byte of any memory node. The tree's RAM claim becomes this span, and the frames in it that no node covers are not RAM.
    pub span: Option<(u64, u64)>,
    /// Ranges the map had no room for: their frames are on node 0.
    pub dropped: usize,
    /// The CPUs the firmware places, by APIC id (SRAT) or `reg` (device tree).
    pub cpus: CpuDomains,
}

impl Found {
    pub(crate) fn claim(&self, info: &mut azos_dtb::DtbInfo) {
        if let Some((lo, hi)) = self.span {
            info.mem_base = lo as usize;
            info.mem_size = (hi - lo) as usize;
        }
    }
}

/// `None` when the tree has no memory node naming a node, or some do not (`NumaScan::complete`), or the tree is damaged.
pub(crate) fn from_device_tree(tree: azos_dtb::Dtb<'_>) -> Option<Found> {
    let mut map = NodeMap::new();
    let (mut lo, mut hi, mut dropped) = (u64::MAX, 0u64, 0usize);
    let mut cpus = CpuDomains::new();
    let scan = azos_dtb::numa_scan(tree, &mut |item| match item {
        azos_dtb::NumaItem::Memory { base, len, domain } => {
            if !map.add_region(domain, base, len) {
                dropped += 1;
            }
            lo = lo.min(base);
            hi = hi.max(base.saturating_add(len));
        }
        azos_dtb::NumaItem::Cpu { reg, domain } => cpus.add(reg, domain),
        azos_dtb::NumaItem::Distance { .. } => {}
    })?;
    if !scan.complete() || lo >= hi {
        return None;
    }
    azos_dtb::numa_scan(tree, &mut |item| {
        if let azos_dtb::NumaItem::Distance { from, to, distance } = item {
            map.set_domain_distance(from, to, distance.min(255) as u8);
        }
    })?;
    map.finish();
    Some(Found { map, source: "device tree", span: Some((lo, hi)), dropped, cpus })
}

/// `None` when the firmware published no SRAT, or one that could not be read whole.
#[cfg(not(feature = "fw-device-tree"))]
pub(crate) fn from_acpi() -> Option<Found> {
    let acpi = &azos_arch::firmware::platform::platform().acpi;
    let srat = acpi.srat.as_ref()?;
    let mut map = NodeMap::new();
    let mut dropped = srat.mem_skipped;
    for m in srat.memory() {
        if !map.add_region(m.domain, m.base, m.len) {
            dropped += 1;
        }
    }
    if let Some(slit) = &acpi.slit {
        for from in 0..slit.n {
            for to in 0..slit.n {
                if let Some(d) = slit.distance(from, to) {
                    map.set_domain_distance(from as u32, to as u32, d);
                }
            }
        }
    }
    map.finish();
    let mut cpus = CpuDomains::new();
    for c in srat.cpus() {
        cpus.add(c.apic_id as u64, c.domain);
    }
    cpus.dropped += srat.cpu_skipped;
    Some(Found { map, source: "ACPI SRAT", span: None, dropped, cpus })
}

#[cfg(feature = "fw-device-tree")]
pub(crate) fn from_acpi() -> Option<Found> {
    None
}

/// Give each CPU the node the firmware's table puts it on, for the allocator's home node and the scheduler's `node` field (`put(cpu, node)`).
/// A CPU the firmware does not place, or whose domain holds no memory, stays on node 0; they are counted in one line. Silent on a one-node machine.
pub(crate) fn place_cpus(n: usize, put: impl FnMut(usize, usize)) {
    if azos_mm::pmm::node_count() < 2 {
        return;
    }
    #[cfg(not(feature = "fw-device-tree"))]
    let placed = {
        let platform = azos_arch::firmware::platform::platform();
        azos_mm::pmm::place_cpus((0..n).filter_map(|cpu| Some((cpu, platform.apic_id(cpu)? as u64))), put)
    };
    #[cfg(feature = "fw-device-tree")]
    let placed = azos_mm::pmm::place_cpus(
        azos_mm::pmm::placed_ids().entries().filter_map(|(reg, _)| Some((super::smp::cpu_of_dt_reg(reg).filter(|&c| c < n)?, reg))),
        put,
    );
    if placed < n {
        let past = azos_mm::pmm::placed_ids().dropped;
        kprintln!("[MM] NUMA: {} CPU(s) the firmware does not place stay on node 0{}", n - placed,
                  if past != 0 { " (its table named more CPUs than this build keeps)" } else { "" });
    }
}
