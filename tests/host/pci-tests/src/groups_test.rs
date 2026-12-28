// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Isolation groups from config space: register layouts from PCIe Base 6.x (PCI Express Capability 7.5.3, ACS Extended
//! Capability 7.7.8), not from the code under test.

use azos_pci::*;
use std::collections::HashMap;

const ROOT_PORT: u32 = 0x4;
const UPSTREAM: u32 = 0x5;
const DOWNSTREAM: u32 = 0x6;
const PCIE_TO_PCI: u32 = 0x7;
/// Source Validation, P2P Request and Completion Redirect, Upstream Forwarding: ACS Capability bits 0, 2, 3, 4.
const ACS_SV_RR_CR_UF: u32 = 0x1d;

#[derive(Default)]
struct Fake {
    f: HashMap<(u8, u8, u8), Vec<u32>>,
}

impl Fake {
    /// A PCIe function of `kind` (Device/Port Type); `acs` is its ACS Capability register, if it has the capability.
    fn add(&mut self, at: (u8, u8, u8), kind: Option<u32>, header: u32, acs: Option<u32>) {
        let mut d = vec![0u32; 1024];
        d[0] = 0x1234_1af4;
        d[1] = if kind.is_some() { 1 << 20 } else { 0 };
        d[3] = header << 16;
        if let Some(k) = kind {
            d[0x34 / 4] = 0x40;
            d[0x40 / 4] = 0x10 | (2 | k << 4) << 16;
        }
        if let Some(cap) = acs {
            d[0x100 / 4] = 0x000d | 1 << 16;
            d[0x104 / 4] = cap;
        }
        self.f.insert(at, d);
    }
    fn endpoint(&mut self, at: (u8, u8, u8), multifunction: bool, acs: Option<u32>) {
        self.add(at, Some(0), if multifunction { 0x80 } else { 0 }, acs);
    }
    fn bridge(&mut self, at: (u8, u8, u8), kind: u32, sec: u8, sub: u8, acs: Option<u32>) {
        self.add(at, Some(kind), 1, acs);
        self.f.get_mut(&at).unwrap()[0x18 / 4] = (sub as u32) << 16 | (sec as u32) << 8 | at.0 as u32;
    }
    fn acs_ctrl(&self, at: (u8, u8, u8)) -> u32 {
        self.f[&at][0x104 / 4] >> 16
    }
    fn funcs(&self) -> Vec<Option<FunctionInfo>> {
        let mut at: Vec<_> = self.f.keys().copied().collect();
        at.sort();
        at.into_iter()
            .map(|(b, d, f)| {
                Some(FunctionInfo {
                    bdf: Bdf::new(b, d, f),
                    vendor: 0x1af4,
                    device: 0x1234,
                    class: 0,
                    bars: [None; BAR_COUNT],
                    bar_count: 0,
                    msi: None,
                    msix: None,
                    msix_unplaced: false,
                    vendor_cap: None,
                })
            })
            .collect()
    }
}

impl ConfigSpace for Fake {
    fn read32(&self, bdf: Bdf, offset: u16) -> u32 {
        self.f.get(&(bdf.bus, bdf.device, bdf.function)).map_or(u32::MAX, |d| d[offset as usize / 4])
    }
    fn write32(&mut self, bdf: Bdf, offset: u16, val: u32) {
        if let Some(d) = self.f.get_mut(&(bdf.bus, bdf.device, bdf.function)) {
            d[offset as usize / 4] = val;
        }
    }
}

/// Group of each function, by its address.
fn groups(t: &mut Fake, trust_ports: bool) -> HashMap<(u8, u8, u8), (u8, u8, u8)> {
    let funcs = t.funcs();
    let mut out = vec![0u16; funcs.len()];
    isolation_groups(t, &funcs, trust_ports, &mut out);
    let at = |i: usize| funcs[i].map(|f| (f.bdf.bus, f.bdf.device, f.bdf.function)).unwrap();
    (0..funcs.len()).map(|i| (at(i), at(out[i] as usize))).collect()
}

/// Root port 00:01.0 (ACS) over a switch: upstream 01:00.0, downstream 02:00.0 and 02:01.0, an endpoint below each.
fn switch(ports_acs: Option<u32>) -> Fake {
    let mut t = Fake::default();
    t.bridge((0, 1, 0), ROOT_PORT, 1, 4, Some(ACS_SV_RR_CR_UF));
    t.bridge((1, 0, 0), UPSTREAM, 2, 4, None);
    t.bridge((2, 0, 0), DOWNSTREAM, 3, 3, ports_acs);
    t.bridge((2, 1, 0), DOWNSTREAM, 4, 4, ports_acs);
    t.endpoint((3, 0, 0), false, None);
    t.endpoint((4, 0, 0), false, None);
    t.endpoint((0, 2, 0), false, None);
    t
}

/// **Mutation.** Dropping the join below a port that does not isolate leaves the two endpoints apart.
#[test]
fn acsless_switch_shares_group() {
    let g = groups(&mut switch(None), false);
    assert_eq!(g[&(3, 0, 0)], g[&(4, 0, 0)], "peer-to-peer through the switch bypasses the IOMMU");
    assert_ne!(g[&(0, 2, 0)], g[&(3, 0, 0)]);
}

/// **Mutation.** Not writing the ACS controls (firmware left them off) keeps the endpoints in one group.
#[test]
fn switch_with_acs_splits_groups() {
    let mut t = switch(Some(ACS_SV_RR_CR_UF));
    let g = groups(&mut t, false);
    assert_eq!(t.acs_ctrl((2, 0, 0)), ACS_SV_RR_CR_UF, "the boot turns the isolating controls on");
    assert_ne!(g[&(3, 0, 0)], g[&(4, 0, 0)]);
}

#[test]
fn multifunction_without_acs_shares() {
    let mut t = Fake::default();
    t.endpoint((0, 3, 0), true, None);
    t.endpoint((0, 3, 1), true, None);
    t.endpoint((0, 4, 0), true, Some(ACS_SV_RR_CR_UF));
    t.endpoint((0, 4, 1), true, Some(ACS_SV_RR_CR_UF));
    let g = groups(&mut t, false);
    assert_eq!(g[&(0, 3, 0)], g[&(0, 3, 1)]);
    assert_ne!(g[&(0, 4, 0)], g[&(0, 4, 1)]);
}

/// A PCIe-to-PCI bridge forwards its devices' requests under its own requester id: the IOMMU cannot tell them apart.
#[test]
fn pci_bridge_aliases_its_devices() {
    let mut t = Fake::default();
    t.bridge((0, 1, 0), ROOT_PORT, 1, 2, Some(ACS_SV_RR_CR_UF));
    t.bridge((1, 0, 0), PCIE_TO_PCI, 2, 2, None);
    t.add((2, 1, 0), None, 0, None);
    t.add((2, 2, 0), None, 0, None);
    for trust_ports in [false, true] {
        let g = groups(&mut t, trust_ports);
        assert_eq!(g[&(2, 1, 0)], g[&(2, 2, 0)], "trust_ports={trust_ports}");
    }
}

/// **Mutation.** Ignoring `trust_ports` keeps the switch one group under the override.
#[test]
fn override_trusts_ports_only() {
    let g = groups(&mut switch(None), true);
    assert_ne!(g[&(3, 0, 0)], g[&(4, 0, 0)]);
}

const AER: u32 = 0x0001;

fn ext_ids(t: &Fake, at: (u8, u8, u8)) -> Vec<(u16, u16)> {
    azos_pci::groups::walk_ext_capabilities(t, Bdf::new(at.0, at.1, at.2)).map(|c| (c.id, c.offset)).collect()
}

/// **Mutation.** Following `next` with the wrong shift or mask, or stopping at the first capability, loses ACS behind AER.
#[test]
fn ext_walk_reaches_chained_acs() {
    let mut t = switch(None);
    for port in [(2, 0, 0), (2, 1, 0)] {
        let d = t.f.get_mut(&port).unwrap();
        // The two reserved low bits of the next-capability pointer must be masked off.
        d[0x100 / 4] = AER | 1 << 16 | 0x143 << 20;
        d[0x140 / 4] = 0x000d | 1 << 16;
        d[0x144 / 4] = ACS_SV_RR_CR_UF;
    }
    assert_eq!(ext_ids(&t, (2, 0, 0)), [(1, 0x100), (0xd, 0x140)]);
    let g = groups(&mut t, false);
    assert_eq!(t.f[&(2, 0, 0)][0x144 / 4] >> 16, ACS_SV_RR_CR_UF);
    assert_ne!(g[&(3, 0, 0)], g[&(4, 0, 0)]);
}

#[test]
fn acs_registers_fit_function_window() {
    let mut t = switch(Some(ACS_SV_RR_CR_UF));
    let port = t.f.get_mut(&(2, 0, 0)).unwrap();
    port[0x100 / 4] = AER | 1 << 16 | 0xffc << 20;
    port[0xffc / 4] = 0x000d | 1 << 16;
    let g = groups(&mut t, false);
    assert_eq!(g[&(3, 0, 0)], g[&(4, 0, 0)]);
}

/// **Mutation.** Dropping the hop bound yields an extra item on a self-loop.
#[test]
fn ext_walk_ends_on_loop() {
    let mut t = Fake::default();
    t.endpoint((0, 3, 0), false, None);
    t.f.get_mut(&(0, 3, 0)).unwrap()[0x100 / 4] = AER | 0x100 << 20;
    let caps = groups::walk_ext_capabilities(&t, Bdf::new(0, 3, 0));
    assert_eq!(caps.take(CAP_WALK_MAX_HOPS + 1).count(), CAP_WALK_MAX_HOPS);
}

/// **Mutation.** Not ending on an empty header or a `next` inside the fixed config space walks garbage.
#[test]
fn ext_walk_stops_bad_next() {
    let mut t = Fake::default();
    assert!(ext_ids(&t, (0, 3, 0)).is_empty());
    t.endpoint((0, 3, 0), false, None);
    assert!(ext_ids(&t, (0, 3, 0)).is_empty());
    t.f.get_mut(&(0, 3, 0)).unwrap()[0x100 / 4] = AER | 0x40 << 20;
    assert_eq!(ext_ids(&t, (0, 3, 0)), [(1, 0x100)]);
}

fn aliases(t: &Fake) -> Vec<u32> {
    let mut out = [0u32; 8];
    let n = dma_aliases(t, &t.funcs(), &mut out);
    out[..n].to_vec()
}

/// **Mutation.** Dropping the PCIe-to-PCI kind test also reports the id behind a root port.
#[test]
fn secondary_id_is_an_alias() {
    let mut t = Fake::default();
    t.bridge((0, 1, 0), ROOT_PORT, 1, 2, Some(ACS_SV_RR_CR_UF));
    t.bridge((1, 0, 0), PCIE_TO_PCI, 2, 2, None);
    t.add((2, 1, 0), None, 0, None);
    assert_eq!(aliases(&t), [Bdf::new(2, 0, 0).requester_id()]);
}

/// **Mutation.** Not skipping a function that owns the id would block a device the driver binds.
#[test]
fn owned_id_is_no_alias() {
    let mut t = Fake::default();
    t.bridge((1, 0, 0), PCIE_TO_PCI, 2, 2, None);
    t.add((2, 0, 0), None, 0, None);
    assert!(aliases(&t).is_empty());
}

/// **Mutation.** Dropping the "function below" test reports the id of an empty bus.
#[test]
fn empty_bridge_has_no_alias() {
    let mut t = Fake::default();
    t.bridge((1, 0, 0), PCIE_TO_PCI, 2, 2, None);
    assert!(aliases(&t).is_empty());
}

/// **Mutation.** Counting only what fits in `out` hides a group larger than the room given.
#[test]
fn table_gives_lead_and_members() {
    let mut t: GroupTable<3> = GroupTable::new();
    assert!(t.note(0x10, 0x10) && t.note(0x11, 0x10) && t.note(0x20, 0x20));
    assert!(!t.note(0x30, 0x30), "no room");
    assert!(t.note(0x11, 0x10), "a known id needs none");
    assert_eq!((t.lead_of(0x11), t.lead_of(0x30)), (Some(0x10), None));
    let mut out = [0u32; 1];
    assert_eq!(t.members(0x10, &mut out), 2);
    assert_eq!(out, [0x10]);
}

/// **Mutation.** Noting only functions whose group differs from their own leaves the lead outside its group.
#[test]
fn note_all_names_the_lead() {
    let mut t = Fake::default();
    t.endpoint((0, 5, 0), true, None);
    t.endpoint((0, 5, 1), true, None);
    t.endpoint((0, 6, 0), false, None);
    let funcs = t.funcs();
    let mut g = vec![0u16; funcs.len()];
    isolation_groups(&mut t, &funcs, false, &mut g);
    let mut table: GroupTable<8> = GroupTable::new();
    assert!(table.note_all(&funcs, &g));
    let lead = Bdf::new(0, 5, 0).requester_id();
    assert_eq!(table.lead_of(lead), Some(lead));
    assert_eq!(table.lead_of(Bdf::new(0, 5, 1).requester_id()), Some(lead));
    assert_eq!(table.lead_of(Bdf::new(0, 6, 0).requester_id()), None, "alone in its group");
}

use azos_pci::allow::{judge, route_of, Refusal, Verdict};

fn verdicts(t: &mut Fake, named: &dyn Fn(&FunctionInfo, &[(u8, u8)]) -> bool) -> HashMap<(u8, u8, u8), Verdict> {
    let funcs = t.funcs();
    let mut out = vec![Verdict::Unlisted; funcs.len()];
    judge(t, &funcs, false, named, &mut out);
    (0..funcs.len()).map(|i| ((funcs[i].unwrap().bdf.bus, funcs[i].unwrap().bdf.device, funcs[i].unwrap().bdf.function), out[i])).collect()
}

fn behind_root_port() -> Fake {
    let mut t = Fake::default();
    t.bridge((0, 1, 0), ROOT_PORT, 1, 1, Some(ACS_SV_RR_CR_UF));
    t.endpoint((1, 0, 0), false, None);
    t
}

#[test]
fn route_walks_the_bridges() {
    let mut t = behind_root_port();
    let funcs = t.funcs();
    let end = funcs[1].unwrap();
    assert_eq!(route_of(&mut t, &funcs, &end).unwrap().hops(), &[(1, 0), (0, 0)]);
    let root = funcs[0].unwrap();
    assert_eq!(route_of(&mut t, &funcs, &root).unwrap().hops(), &[(1, 0)]);

    let mut deep = Fake::default();
    for (i, bus) in (0u8..4).enumerate() {
        deep.bridge((bus, if i == 0 { 1 } else { 0 }, 0), DOWNSTREAM, bus + 1, bus + 1, None);
    }
    deep.endpoint((4, 0, 0), false, None);
    let funcs = deep.funcs();
    let end = funcs[4].unwrap();
    assert_eq!(route_of(&mut deep, &funcs, &end), None, "five hops are more than a route holds");
}

#[test]
fn allowance_covers_a_lone_endpoint() {
    let mut t = behind_root_port();
    let v = verdicts(&mut t, &|_, r| r == [(1, 0), (0, 0)]);
    assert_eq!(v[&(1, 0, 0)], Verdict::Allowed);
    assert_eq!(v[&(0, 1, 0)], Verdict::Unlisted);
    let v = verdicts(&mut t, &|_, r| r == [(2, 0), (0, 0)]);
    assert_eq!(v[&(1, 0, 0)], Verdict::Unlisted, "the route is part of the name");
}

#[test]
fn allowance_refuses_a_bridge() {
    let mut t = behind_root_port();
    let v = verdicts(&mut t, &|_, r| r == [(1, 0)]);
    assert_eq!(v[&(0, 1, 0)], Verdict::Refused(Refusal::Bridge));
}

#[test]
fn allowance_refuses_a_hotplug_port() {
    let mut t = behind_root_port();
    let port = t.f.get_mut(&(0, 1, 0)).unwrap();
    port[0x40 / 4] |= 1 << 24;
    port[0x54 / 4] = 1 << 6;
    let v = verdicts(&mut t, &|_, r| r == [(1, 0), (0, 0)]);
    assert_eq!(v[&(1, 0, 0)], Verdict::Refused(Refusal::Hotplug));
    let port = t.f.get_mut(&(0, 1, 0)).unwrap();
    port[0x40 / 4] &= !(1 << 24);
    let v = verdicts(&mut t, &|_, r| r == [(1, 0), (0, 0)]);
    assert_eq!(v[&(1, 0, 0)], Verdict::Allowed, "a port with no slot is not hot-plug");
}

#[test]
fn allowance_needs_the_whole_group() {
    let mut t = Fake::default();
    t.endpoint((0, 5, 0), true, None);
    t.endpoint((0, 5, 1), true, None);
    let v = verdicts(&mut t, &|f, _| f.bdf.function == 0);
    assert_eq!(v[&(0, 5, 0)], Verdict::Refused(Refusal::Group));
    assert_eq!(v[&(0, 5, 1)], Verdict::Unlisted);
    let v = verdicts(&mut t, &|_, _| true);
    assert_eq!((v[&(0, 5, 0)], v[&(0, 5, 1)]), (Verdict::Allowed, Verdict::Allowed));
}

/// What the bring-up left decides what a row that covers a function does: it opens one held for want of a unit or a domain, and
/// touches no other. **Mutants** `device-allow-in-use`, `device-allow-any-reason`, `device-allow-topology-disk`: red.
#[test]
fn late_allowance_opens_only_unconfinable() {
    use azos_pci::allow::{late, Late, Left};
    let left = |unconfinable, taken, topology_disk| Left { unconfinable, taken, topology_disk };
    assert_eq!(late(Verdict::Allowed, left(true, false, false)), Late::Open);
    for unconfinable in [false, true] {
        for disk in [false, true] {
            assert_eq!(late(Verdict::Allowed, left(unconfinable, true, disk)), Late::Taken, "in use");
        }
    }
    for disk in [false, true] {
        assert_eq!(late(Verdict::Allowed, left(false, false, disk)), Late::OtherReason, "held for another reason");
    }
    assert_eq!(late(Verdict::Allowed, left(true, false, true)), Late::TopologyDisk);
    assert_eq!(late(Verdict::Unlisted, left(true, false, false)), Late::Unlisted);
    assert_eq!(late(Verdict::Refused(Refusal::Group), left(true, false, false)), Late::Refused(Refusal::Group));
}

/// The kernel judges the rows once, when the topology is installed and before its routes; the bring-up reads no topology. A
/// function whose driver does not take it loses its bus master and goes back to Block. **Mutants** `device-allow-unjudged`,
/// `device-allow-left-open`: red.
#[test]
fn late_allowance_runs_after_topology() {
    let topology = include_str!("../../../../kernel/src/boot/topology.rs");
    let at = |s: &str, what: &str| s.find(what).unwrap_or_else(|| panic!("no {what}"));
    let judged = at(topology, "    super::pci_allow::judge_rows();\n");
    assert!(at(topology, "[TOPO] Topology installed:") < judged);
    assert!(judged < at(topology, "    super::net::install_static_routes();\n"));
    assert!(!include_str!("../../../../kernel/src/boot/dma.rs").contains("azos_topology::get()"));
    assert!(!include_str!("../../../../kernel/src/boot/pci.rs").contains("azos_topology::get()"));
    let kernel = include_str!("../../../../kernel/src/boot/pci_allow.rs");
    assert!(kernel.contains("BRING_UP.lock().take()"), "judged once");
    let open = kernel.split("\nfn open(").nth(1).unwrap();
    let failed = open.split("        None => {\n").nth(1).unwrap();
    assert!(at(failed, "azos_pci::stop_master(cfg, f);") < at(failed, "super::let_through(rid, false)"));
}
