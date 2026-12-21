// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which interrupt controller an aarch64 boot drives, taken from the device tree.

const PAGE: u64 = 0x1000;

const GICV2_COMPATIBLE: [&[u8]; 2] = [b"arm,gic-400", b"arm,cortex-a15-gic"];

const GICV3_COMPATIBLE: &[u8] = b"arm,gic-v3";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gic {
    /// GICv3. `reg` is not read. Boot keeps QEMU `virt`'s fixed addresses.
    V3,
    /// Distributor and CPU interface, each `(base, bytes)` rounded out to whole pages.
    V2 { gicd: (usize, usize), gicc: (usize, usize) },
    /// Both BCM2836 controllers, `(base, bytes)` as `reg` gives them. Armctrl starts inside its page.
    Bcm2836 { local: (usize, usize), armctrl: (usize, usize) },
}

const BCM2836_LOCAL_COMPATIBLE: &[u8] = b"brcm,bcm2836-l1-intc";
/// Cascaded off the local controller's GPU line.
const BCM2836_ARMCTRL_COMPATIBLE: &[u8] = b"brcm,bcm2836-armctrl-ic";

/// First GIC node wins. With none, both BCM2836 halves are [`Gic::Bcm2836`].
/// One half, or nothing, is `None`, and boot keeps the GICv3 at QEMU `virt`'s fixed addresses.
#[derive(Clone, Copy, Debug, Default)]
pub struct Finder {
    gic: Option<Gic>,
    local: Option<(usize, usize)>,
    armctrl: Option<(usize, usize)>,
}

impl Finder {
    pub const fn new() -> Self {
        Finder { gic: None, local: None, armctrl: None }
    }

    pub fn node(&mut self, compatible: &[u8], reg: (u64, u64), reg2: Option<(u64, u64)>) {
        if self.gic.is_none() {
            self.gic = from_node(compatible, reg, reg2);
        }
        if self.local.is_none() && lists(compatible, BCM2836_LOCAL_COMPATIBLE) {
            self.local = window(reg);
        }
        if self.armctrl.is_none() && lists(compatible, BCM2836_ARMCTRL_COMPATIBLE) {
            self.armctrl = window(reg);
        }
    }

    pub fn done(&self) -> Option<Gic> {
        match (self.gic, self.local, self.armctrl) {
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

/// GICv3 ignores `reg`. A GICv2 node needs both entries, distributor then CPU interface, or it is `None`.
pub fn from_node(compatible: &[u8], reg: (u64, u64), reg2: Option<(u64, u64)>) -> Option<Gic> {
    if lists(compatible, GICV3_COMPATIBLE) {
        return Some(Gic::V3);
    }
    if GICV2_COMPATIBLE.iter().any(|n| lists(compatible, n)) {
        return Some(Gic::V2 { gicd: pages(reg)?, gicc: pages(reg2?)? });
    }
    None
}
