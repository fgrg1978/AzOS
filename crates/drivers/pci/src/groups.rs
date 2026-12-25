// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Isolation groups. Two functions share one when the DMA of one can reach the other without the IOMMU seeing it: the
//! functions of one device without ACS, everything below a port that does not redirect peer-to-peer requests upstream
//! (PCIe Base 6.x, Access Control Services), and everything behind a bridge to conventional PCI, whose requests carry
//! the bridge's requester id.

use crate::{
    walk_capabilities, Bdf, ConfigSpace, FunctionInfo, CAP_ID_PCI_EXPRESS, CAP_WALK_MAX_HOPS, HEADER_TYPE_BRIDGE,
    HEADER_TYPE_MASK, HEADER_TYPE_MULTIFUNC, OFF_HEADER_TYPE, OFF_SECONDARY_BUS, OFF_SUBORDINATE_BUS,
};

const EXT_CAP_ACS: u16 = 0x000d;
/// Source Validation, P2P Request Redirect, P2P Completion Redirect, Upstream Forwarding.
const ACS_ISOLATE: u16 = 1 << 0 | 1 << 2 | 1 << 3 | 1 << 4;

/// Device/Port Type of the PCI Express Capabilities register.
const ROOT_PORT: u8 = 0x4;
const DOWNSTREAM_PORT: u8 = 0x6;
const PCIE_TO_PCI: u8 = 0x7;
const PCI_TO_PCIE: u8 = 0x8;
const RC_EVENT_COLLECTOR: u8 = 0xa;

const EXT_CAP_START: u16 = 0x100;
const EXT_CONFIG_SIZE: u16 = 1 << 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtCapability {
    pub id: u16,
    /// Byte offset of the header. Callers must also check that the registers they use fit in the function window.
    pub offset: u16,
}

pub struct ExtCapabilities<'a, C> {
    cfg: &'a C,
    bdf: Bdf,
    at: u16,
    hops: usize,
}

/// Walk `bdf`'s PCIe extended capability list from 0x100. Ends on an empty or absent header, a `next` below 0x100, or
/// [`CAP_WALK_MAX_HOPS`] hops (the list is device-controlled memory).
pub fn walk_ext_capabilities<C: ConfigSpace>(cfg: &C, bdf: Bdf) -> ExtCapabilities<'_, C> {
    ExtCapabilities { cfg, bdf, at: EXT_CAP_START, hops: 0 }
}

impl<C: ConfigSpace> Iterator for ExtCapabilities<'_, C> {
    type Item = ExtCapability;

    fn next(&mut self) -> Option<ExtCapability> {
        if self.at < EXT_CAP_START || self.hops == CAP_WALK_MAX_HOPS {
            return None;
        }
        let head = self.cfg.read32(self.bdf, self.at);
        if head == 0 || head == u32::MAX {
            self.at = 0;
            return None;
        }
        let cap = ExtCapability { id: head as u16, offset: self.at };
        self.at = (head >> 20) as u16 & 0xffc;
        self.hops += 1;
        Some(cap)
    }
}

fn acs_offset<C: ConfigSpace>(cfg: &C, bdf: Bdf) -> Option<u16> {
    // Both the header and the capability/control dword must fit in this function's config space.
    walk_ext_capabilities(cfg, bdf).find(|c| c.id == EXT_CAP_ACS && c.offset <= EXT_CONFIG_SIZE - 8).map(|c| c.offset)
}

/// Turn on the isolating controls the function implements, then read back whether they all hold.
fn enable_acs<C: ConfigSpace>(cfg: &mut C, bdf: Bdf) -> bool {
    let Some(at) = acs_offset(cfg, bdf) else { return false };
    let want = cfg.read16(bdf, at + 4) & ACS_ISOLATE;
    let ctrl = cfg.read16(bdf, at + 6);
    if ctrl & want != want {
        cfg.write32(bdf, at + 4, ((ctrl | want) as u32) << 16 | cfg.read16(bdf, at + 4) as u32);
    }
    cfg.read16(bdf, at + 6) & want == want
}

/// Whether the function keeps peer-to-peer requests from below it, or between its sibling functions, away from the IOMMU's
/// back. `trust_ports` (Kconfig PCI_ACS_OVERRIDE) takes every PCIe port and multi-function device at its word.
fn isolates<C: ConfigSpace>(cfg: &mut C, f: &FunctionInfo, trust_ports: bool) -> bool {
    let Some(pcie) = walk_capabilities(cfg, f.bdf).find(CAP_ID_PCI_EXPRESS) else { return false };
    let kind = port_kind(cfg, f.bdf, pcie.offset);
    let acs = enable_acs(cfg, f.bdf);
    match kind {
        PCIE_TO_PCI | PCI_TO_PCIE | RC_EVENT_COLLECTOR => false,
        ROOT_PORT | DOWNSTREAM_PORT => acs || trust_ports,
        _ => cfg.read8(f.bdf, OFF_HEADER_TYPE) & HEADER_TYPE_MULTIFUNC == 0 || acs || trust_ports,
    }
}

fn port_kind<C: ConfigSpace>(cfg: &C, bdf: Bdf, pcie_at: u16) -> u8 {
    (cfg.read16(bdf, pcie_at + 2) >> 4 & 0xf) as u8
}

/// A port of the root complex, with a PCI Express link below it.
pub(crate) fn is_root_port<C: ConfigSpace>(cfg: &C, bdf: Bdf) -> bool {
    walk_capabilities(cfg, bdf).find(CAP_ID_PCI_EXPRESS).is_some_and(|c| port_kind(cfg, bdf, c.offset) == ROOT_PORT)
}

pub(crate) fn is_conventional_bridge<C: ConfigSpace>(cfg: &C, bdf: Bdf) -> bool {
    walk_capabilities(cfg, bdf).find(CAP_ID_PCI_EXPRESS).is_some_and(|c| port_kind(cfg, bdf, c.offset) == PCIE_TO_PCI)
}

/// The root bus above `bus`: where the bridge above it starts. `bridges` are those of the machine, each with its own bus and the buses behind it.
pub fn root_bus(bus: u8, bridges: impl Iterator<Item = (u8, (u8, u8))> + Clone) -> u8 {
    let mut at = bus;
    // Always to a lower bus, so a bridge numbered wrong does not lead back.
    while let Some((own, _)) = bridges.clone().find(|&(own, (first, last))| own < first && (first..=last).contains(&at)) {
        at = own;
    }
    at
}

pub(crate) fn is_bridge<C: ConfigSpace>(cfg: &C, f: &FunctionInfo) -> bool {
    cfg.read8(f.bdf, OFF_HEADER_TYPE) & HEADER_TYPE_MASK == HEADER_TYPE_BRIDGE
}

fn find(g: &mut [u16], mut i: usize) -> usize {
    while g[i] as usize != i {
        g[i] = g[g[i] as usize];
        i = g[i] as usize;
    }
    i
}

fn join(g: &mut [u16], a: usize, b: usize) {
    let (a, b) = (find(g, a), find(g, b));
    g[a.max(b)] = a.min(b) as u16;
}

/// Most functions [`isolation_groups`] reads: Kconfig `PCI_MAX_FUNCTIONS` allows up to this many.
pub const MAX_GROUPED: usize = 256;

/// Fill `out[i]` with the group of `funcs[i]`: the index of its first member. Turns ACS on where a function has it.
pub fn isolation_groups<C: ConfigSpace>(cfg: &mut C, funcs: &[Option<FunctionInfo>], trust_ports: bool, out: &mut [u16]) {
    let n = funcs.len().min(out.len()).min(MAX_GROUPED);
    let mut alone = [false; MAX_GROUPED];
    let mut range: [Option<(u8, u8)>; MAX_GROUPED] = [None; MAX_GROUPED];
    for i in 0..n {
        out[i] = i as u16;
        let Some(f) = funcs[i] else { continue };
        alone[i] = isolates(cfg, &f, trust_ports);
        if is_bridge(cfg, &f) {
            range[i] = Some((cfg.read8(f.bdf, OFF_SECONDARY_BUS), cfg.read8(f.bdf, OFF_SUBORDINATE_BUS)));
        }
    }
    let parent = |bus: u8| (0..n).find(|&j| range[j].is_some_and(|(sec, _)| sec == bus && sec != 0));
    let below = |j: usize, bus: u8| range[j].is_some_and(|(sec, sub)| sec <= bus && bus <= sub);
    for i in 0..n {
        let Some(f) = funcs[i] else { continue };
        for j in 0..n {
            let sibling = funcs[j].is_some_and(|h| h.bdf.bus == f.bdf.bus && h.bdf.device == f.bdf.device);
            if sibling && !(alone[i] && alone[j]) {
                join(out, i, j);
            }
        }
        // The highest bridge above `f` that lets requests from below reach a peer: everything under its parent shares.
        let mut top = None;
        let mut at = parent(f.bdf.bus);
        while let Some(b) = at {
            if !alone[b] {
                top = Some(b);
            }
            at = funcs[b].and_then(|x| parent(x.bdf.bus));
        }
        let Some(top) = top else { continue };
        let scope = funcs[top].and_then(|t| parent(t.bdf.bus)).unwrap_or(top);
        join(out, i, top);
        for k in 0..n {
            if funcs[k].is_some_and(|h| below(scope, h.bdf.bus)) {
                join(out, i, k);
            }
        }
    }
    for i in 0..n {
        out[i] = find(out, i) as u16;
    }
}

/// The buses behind `f`, secondary to subordinate. `None`: no bridge, or one that leads nowhere.
pub fn bridge_buses<C: ConfigSpace>(cfg: &C, f: &FunctionInfo) -> Option<(u8, u8)> {
    let buses = (cfg.read8(f.bdf, OFF_SECONDARY_BUS), cfg.read8(f.bdf, OFF_SUBORDINATE_BUS));
    (is_bridge(cfg, f) && buses.0 != 0 && buses.0 <= buses.1).then_some(buses)
}

/// Requester ids that DMA from behind a PCIe-to-PCI bridge may carry and no enumerated function owns: the bridge may tag a
/// conventional device's request with (secondary bus, device 0, function 0). Fills `out`, returns how many, only for a bridge with a
/// function below it. A unit that passes an unknown id through (AMD-Vi, `V=0`) needs each blocked.
pub fn dma_aliases<C: ConfigSpace>(cfg: &C, funcs: &[Option<FunctionInfo>], out: &mut [u32]) -> usize {
    let mut n = 0;
    for b in funcs.iter().flatten().filter(|b| is_bridge(cfg, b)) {
        let Some(pcie) = walk_capabilities(cfg, b.bdf).find(CAP_ID_PCI_EXPRESS) else { continue };
        if port_kind(cfg, b.bdf, pcie.offset) != PCIE_TO_PCI {
            continue;
        }
        let (sec, sub) = (cfg.read8(b.bdf, OFF_SECONDARY_BUS), cfg.read8(b.bdf, OFF_SUBORDINATE_BUS));
        let alias = Bdf::new(sec, 0, 0).requester_id();
        let behind = funcs.iter().flatten().any(|f| sec != 0 && sec <= f.bdf.bus && f.bdf.bus <= sub);
        let owned = funcs.iter().flatten().any(|f| f.bdf.requester_id() == alias);
        if behind && !owned && !out[..n].contains(&alias) && n < out.len() {
            out[n] = alias;
            n += 1;
        }
    }
    n
}

/// Grouped functions and the lead of each one's group, by requester id.
pub struct GroupTable<const N: usize> {
    slots: [Option<(u32, u32)>; N],
}

impl<const N: usize> Default for GroupTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> GroupTable<N> {
    pub const fn new() -> Self {
        GroupTable { slots: [None; N] }
    }

    /// Put `rid` in the group led by `lead`; `false` when the table has no room for it.
    pub fn note(&mut self, rid: u32, lead: u32) -> bool {
        let at = self
            .slots
            .iter()
            .position(|s| matches!(s, Some((r, _)) if *r == rid))
            .or_else(|| self.slots.iter().position(Option::is_none));
        match at {
            Some(i) => {
                self.slots[i] = Some((rid, lead));
                true
            }
            None => false,
        }
    }

    /// Note every function of `funcs` that shares its group (`group[i]`, from [`isolation_groups`]) with another one.
    /// `false` when the table filled up.
    pub fn note_all(&mut self, funcs: &[Option<FunctionInfo>], group: &[u16]) -> bool {
        let mut room = true;
        for (i, f) in funcs.iter().enumerate() {
            let (Some(f), Some(&g)) = (f, group.get(i)) else { continue };
            let Some(Some(lead)) = funcs.get(g as usize) else { continue };
            if (0..funcs.len()).any(|j| j != i && group.get(j) == Some(&g)) {
                room &= self.note(f.bdf.requester_id(), lead.bdf.requester_id());
            }
        }
        room
    }

    pub fn lead_of(&self, rid: u32) -> Option<u32> {
        self.slots.iter().flatten().find(|(r, _)| *r == rid).map(|&(_, lead)| lead)
    }

    /// Fill `out` with the members of the group led by `lead`; returns how many there are in all, which may exceed `out.len()`.
    pub fn members(&self, lead: u32, out: &mut [u32]) -> usize {
        let mut n = 0;
        for &(rid, _) in self.slots.iter().flatten().filter(|(_, l)| *l == lead) {
            if n < out.len() {
                out[n] = rid;
            }
            n += 1;
        }
        n
    }
}
