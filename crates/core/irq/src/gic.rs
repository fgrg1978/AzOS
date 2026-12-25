// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which interrupt controller an aarch64 boot drives, taken from the device tree.

const PAGE: u64 = 0x1000;

const GICV2_COMPATIBLE: [&[u8]; 2] = [b"arm,gic-400", b"arm,cortex-a15-gic"];

const GICV3_COMPATIBLE: &[u8] = b"arm,gic-v3";
/// A child node of the GICv3.
const GICV3_ITS_COMPATIBLE: &[u8] = b"arm,gic-v3-its";

/// A tree with more is refused: a CPU of a dropped region would have no redistributor.
pub const MAX_RDIST_REGIONS: usize = 16;
/// The ITS nodes past these are left out: a function behind one gets no message route.
pub const MAX_ITS: usize = 8;

/// The usable ITS nodes in tree order, each `(base, bytes)` in whole pages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ItsNodes {
    windows: [(usize, usize); MAX_ITS],
    count: usize,
    /// How many more the tree has.
    pub left_out: usize,
}

impl ItsNodes {
    pub fn windows(&self) -> &[(usize, usize)] {
        &self.windows[..self.count]
    }

    pub fn push(&mut self, window: (usize, usize)) {
        match self.windows.get_mut(self.count) {
            Some(slot) => {
                *slot = window;
                self.count += 1;
            }
            None => self.left_out += 1,
        }
    }
}

/// The windows of a GICv3, each `(base, bytes)` in whole pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GicV3 {
    pub gicd: (usize, usize),
    rdist: [(usize, usize); MAX_RDIST_REGIONS],
    regions: usize,
    /// `redistributor-stride`; 0: each frame says its own size.
    pub stride: usize,
    pub its: ItsNodes,
}

impl GicV3 {
    pub fn rdist(&self) -> &[(usize, usize)] {
        &self.rdist[..self.regions]
    }

    /// Whether a window touches `[base, base + bytes)`. RAM there would be driven as registers.
    pub fn overlaps(&self, base: usize, bytes: usize) -> bool {
        self.rdist().iter().chain([&self.gicd]).chain(self.its.windows())
            .any(|&(b, n)| b < base.saturating_add(bytes) && base < b.saturating_add(n))
    }
}

/// One node of the tree. The last two are 1 and 0 when the node does not have the property.
#[derive(Clone, Copy)]
pub struct Node<'a> {
    pub compatible: &'a [u8],
    /// The `n`th `reg` entry.
    pub reg: &'a dyn Fn(usize) -> Option<(u64, u64)>,
    /// `#redistributor-regions`.
    pub rdist_regions: u32,
    /// `redistributor-stride`.
    pub rdist_stride: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gic {
    V3(GicV3),
    /// A GICv3 node this kernel cannot drive whole, and why.
    Refused(&'static str),
    /// Distributor and CPU interface, each `(base, bytes)` rounded out to whole pages.
    V2 { gicd: (usize, usize), gicc: (usize, usize) },
    /// Both BCM2836 controllers, `(base, bytes)` as `reg` gives them. Armctrl starts inside its page.
    Bcm2836 { local: (usize, usize), armctrl: (usize, usize) },
}

const BCM2836_LOCAL_COMPATIBLE: &[u8] = b"brcm,bcm2836-l1-intc";
/// Cascaded off the local controller's GPU line.
const BCM2836_ARMCTRL_COMPATIBLE: &[u8] = b"brcm,bcm2836-armctrl-ic";

/// First GIC node wins. With none, both BCM2836 halves are [`Gic::Bcm2836`].
/// One half, or nothing, is `None`. A GICv3 takes every usable ITS node, wherever it is in the tree.
#[derive(Clone, Copy, Debug, Default)]
pub struct Finder {
    gic: Option<Gic>,
    its: ItsNodes,
    local: Option<(usize, usize)>,
    armctrl: Option<(usize, usize)>,
}

impl Finder {
    pub const fn new() -> Self {
        Finder { gic: None, its: ItsNodes { windows: [(0, 0); MAX_ITS], count: 0, left_out: 0 }, local: None, armctrl: None }
    }

    pub fn node(&mut self, n: &Node<'_>) {
        if self.gic.is_none() {
            self.gic = from_node(n);
        }
        let first = |name| if lists(n.compatible, name) { (n.reg)(0) } else { None };
        if let Some(w) = first(GICV3_ITS_COMPATIBLE).and_then(pages) {
            self.its.push(w);
        }
        self.local = self.local.or_else(|| window(first(BCM2836_LOCAL_COMPATIBLE)?));
        self.armctrl = self.armctrl.or_else(|| window(first(BCM2836_ARMCTRL_COMPATIBLE)?));
    }

    pub fn done(&self) -> Option<Gic> {
        match (self.gic, self.local, self.armctrl) {
            (Some(Gic::V3(v3)), _, _) => Some(Gic::V3(GicV3 { its: self.its, ..v3 })),
            (Some(g), _, _) => Some(g),
            (None, Some(local), Some(armctrl)) => Some(Gic::Bcm2836 { local, armctrl }),
            _ => None,
        }
    }
}

fn lists(compatible: &[u8], name: &[u8]) -> bool {
    compatible.split(|&b| b == 0).any(|s| s == name)
}

fn pages(window: (u64, u64)) -> Option<(usize, usize)> {
    let (base, size) = window;
    if size == 0 {
        return None;
    }
    let start = base & !(PAGE - 1);
    let end = base.checked_add(size)?.checked_add(PAGE - 1)? & !(PAGE - 1);
    Some((usize::try_from(start).ok()?, usize::try_from(end - start).ok()?))
}

/// The registers' own address. Armctrl starts 0x200 into its page, so boot rounds the mapping, not this.
fn window(window: (u64, u64)) -> Option<(usize, usize)> {
    let (base, size) = window;
    if size == 0 {
        return None;
    }
    Some((usize::try_from(base).ok()?, usize::try_from(size).ok()?))
}

/// A GICv2 node needs two windows, distributor then CPU interface, or it is `None`. A GICv3 node needs the distributor and every redistributor region it counts.
pub fn from_node(n: &Node<'_>) -> Option<Gic> {
    if lists(n.compatible, GICV3_COMPATIBLE) {
        return Some(v3(n).map_or_else(Gic::Refused, Gic::V3));
    }
    if GICV2_COMPATIBLE.iter().any(|name| lists(n.compatible, name)) {
        return Some(Gic::V2 { gicd: pages((n.reg)(0)?)?, gicc: pages((n.reg)(1)?)? });
    }
    None
}

/// The redistributor's smallest unit, and the unit of `redistributor-stride`.
const FRAME: u64 = 0x1_0000;

fn v3(n: &Node<'_>) -> Result<GicV3, &'static str> {
    let at = |i| (n.reg)(i).and_then(pages);
    let regions = n.rdist_regions as usize;
    if regions == 0 || regions > MAX_RDIST_REGIONS {
        return Err("a count of redistributor regions this kernel does not hold");
    }
    if n.rdist_stride % FRAME != 0 {
        return Err("a redistributor stride that is not a multiple of 64 KiB");
    }
    let mut rdist = [(0, 0); MAX_RDIST_REGIONS];
    for (i, slot) in rdist[..regions].iter_mut().enumerate() {
        *slot = at(1 + i).ok_or("a redistributor region it counts and does not give")?;
    }
    Ok(GicV3 {
        gicd: at(0).ok_or("no distributor window")?,
        rdist,
        regions,
        stride: usize::try_from(n.rdist_stride).map_err(|_| "a redistributor stride past the address space")?,
        its: ItsNodes::default(),
    })
}
