// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which PCI functions a signed allowance may leave unconfined. The topology says which ids and routes it names; this says
//! whether the function it found is one an allowance can cover at all.

use crate::groups::{is_bridge, isolation_groups, MAX_GROUPED};
use crate::left_out::CLASS_STORAGE;
use crate::{walk_capabilities, ConfigSpace, FunctionInfo, CAP_ID_PCI_EXPRESS, OFF_SECONDARY_BUS};

/// Most hops of a route: the bridges between the root complex and the function, then the function.
pub const ROUTE_MAX: usize = 4;

const CLASS_BRIDGE: u32 = 0x06;
const PCIE_FLAGS: u16 = 2;
const PCIE_SLOT_IMPLEMENTED: u16 = 1 << 8;
const PCIE_SLOT_CAPS: u16 = 0x14;
const SLOT_HOTPLUG_SURPRISE: u32 = 1 << 5;
const SLOT_HOTPLUG_CAPABLE: u32 = 1 << 6;

/// The `(device, function)` of each bridge from the root complex down, then of the function itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    hops: [(u8, u8); ROUTE_MAX],
    len: usize,
    /// A port on the way has a hot-plug slot: whatever is behind it can be swapped.
    pub hotplug: bool,
}

impl Route {
    pub fn hops(&self) -> &[(u8, u8)] {
        &self.hops[..self.len]
    }
}

/// Why an allowance does not cover a function it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A bridge, a root port or a host bridge: it forwards other functions' DMA.
    Bridge,
    /// A port on its route has a hot-plug slot, so what the ids name is not what stays there.
    Hotplug,
    /// Its IOMMU group holds a function the allowances do not name.
    Group,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// No allowance names it.
    Unlisted,
    Refused(Refusal),
    Allowed,
}

/// How the bring-up left a function, for [`late`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Left {
    /// Its driver was asked and does not have it, for want of a unit or of a domain of its own and for nothing else.
    pub unconfinable: bool,
    /// A driver has it.
    pub taken: bool,
    /// The volume the topology is read from may be behind it: a disk controller, in a start that found no disk.
    pub topology_disk: bool,
}

/// What an allowance does for a function the bring-up is over with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Late {
    Unlisted,
    Refused(Refusal),
    /// In use: nothing of it changes.
    Taken,
    /// It is held for a reason no allowance answers.
    OtherReason,
    /// The topology that names it comes from the volume, so no row can bring that volume up.
    TopologyDisk,
    /// Let through, and its driver asked again.
    Open,
}

/// The topology is known only after the bring-up, so its allowances are judged against what the bring-up left.
pub const fn late(verdict: Verdict, left: Left) -> Late {
    match verdict {
        Verdict::Unlisted => Late::Unlisted,
        Verdict::Refused(why) => Late::Refused(why),
        Verdict::Allowed if left.taken => Late::Taken,
        Verdict::Allowed if !left.unconfinable => Late::OtherReason,
        Verdict::Allowed if left.topology_disk => Late::TopologyDisk,
        Verdict::Allowed => Late::Open,
    }
}

/// `f` is a disk controller.
pub const fn is_disk(f: &FunctionInfo) -> bool {
    f.class >> 16 == CLASS_STORAGE
}

fn slot_hotplug<C: ConfigSpace>(cfg: &C, port: &FunctionInfo) -> bool {
    let Some(pcie) = walk_capabilities(cfg, port.bdf).find(CAP_ID_PCI_EXPRESS) else { return false };
    cfg.read16(port.bdf, pcie.offset + PCIE_FLAGS) & PCIE_SLOT_IMPLEMENTED != 0
        && cfg.read32(port.bdf, pcie.offset + PCIE_SLOT_CAPS) & (SLOT_HOTPLUG_SURPRISE | SLOT_HOTPLUG_CAPABLE) != 0
}

/// The route of `f`; `None` if it is more than [`ROUTE_MAX`] hops deep.
pub fn route_of<C: ConfigSpace>(cfg: &C, funcs: &[Option<FunctionInfo>], f: &FunctionInfo) -> Option<Route> {
    let mut up = [(0u8, 0u8); ROUTE_MAX];
    up[0] = (f.bdf.device, f.bdf.function);
    let (mut len, mut bus, mut hotplug) = (1, f.bdf.bus, false);
    while bus != 0 {
        let Some(port) =
            funcs.iter().flatten().find(|b| is_bridge(cfg, b) && cfg.read8(b.bdf, OFF_SECONDARY_BUS) == bus)
        else {
            break;
        };
        if len == ROUTE_MAX {
            return None;
        }
        up[len] = (port.bdf.device, port.bdf.function);
        len += 1;
        hotplug |= slot_hotplug(cfg, port);
        bus = port.bdf.bus;
    }
    let mut hops = [(0u8, 0u8); ROUTE_MAX];
    for (i, hop) in up[..len].iter().rev().enumerate() {
        hops[i] = *hop;
    }
    Some(Route { hops, len, hotplug })
}

/// The verdict on every function of `funcs`, in `out` (as many as `funcs` and [`MAX_GROUPED`] allow; the rest stay
/// `Unlisted`). `named` says whether an allowance names a function by its ids and route.
pub fn judge<C: ConfigSpace>(
    cfg: &mut C,
    funcs: &[Option<FunctionInfo>],
    trust_ports: bool,
    named: &dyn Fn(&FunctionInfo, &[(u8, u8)]) -> bool,
    out: &mut [Verdict],
) {
    let n = funcs.len().min(out.len()).min(MAX_GROUPED);
    out.fill(Verdict::Unlisted);
    let mut listed = [false; MAX_GROUPED];
    let mut routes = [None; MAX_GROUPED];
    for i in 0..n {
        let Some(f) = funcs[i] else { continue };
        routes[i] = route_of(cfg, funcs, &f);
        listed[i] = routes[i].is_some_and(|r| named(&f, r.hops()));
    }
    let mut group = [0u16; MAX_GROUPED];
    isolation_groups(cfg, funcs, trust_ports, &mut group[..n]);
    for i in 0..n {
        let (Some(f), Some(route)) = (funcs[i], routes[i]) else { continue };
        if !listed[i] {
            continue;
        }
        out[i] = if is_bridge(cfg, &f) || f.class >> 16 == CLASS_BRIDGE {
            Verdict::Refused(Refusal::Bridge)
        } else if route.hotplug {
            Verdict::Refused(Refusal::Hotplug)
        } else if (0..n).any(|j| j != i && group[j] == group[i] && funcs[j].is_some() && !listed[j]) {
            Verdict::Refused(Refusal::Group)
        } else {
            Verdict::Allowed
        };
    }
}
