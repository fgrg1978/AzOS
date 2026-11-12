// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

// ---------------------------------------------------------------
// DMA masters outside any IOMMU
// ---------------------------------------------------------------

/// Kinds of bus master the tree can name. A PCI host bridge stands for the
/// functions behind it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaMaster {
    VirtioMmio,
    PciHost,
    Ethernet,
    Usb,
    Sd,
    Sata,
    DmaEngine,
}

pub const DMA_MASTER_KINDS: usize = 7;

impl DmaMaster {
    pub const ALL: [DmaMaster; DMA_MASTER_KINDS] = [
        DmaMaster::VirtioMmio,
        DmaMaster::PciHost,
        DmaMaster::Ethernet,
        DmaMaster::Usb,
        DmaMaster::Sd,
        DmaMaster::Sata,
        DmaMaster::DmaEngine,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            DmaMaster::VirtioMmio => "virtio-mmio",
            DmaMaster::PciHost => "pci-host",
            DmaMaster::Ethernet => "ethernet",
            DmaMaster::Usb => "usb",
            DmaMaster::Sd => "sd",
            DmaMaster::Sata => "sata",
            DmaMaster::DmaEngine => "dma-engine",
        }
    }
}

/// `compatible` strings of controllers that master memory, by kind. A trailing
/// `*` matches any continuation. The list is the controllers a board this kernel
/// runs on is known to carry; a master it does not name is a hole this walk
/// cannot see.
const DMA_MASTERS: &[(DmaMaster, &[&str])] = &[
    (DmaMaster::VirtioMmio, &["virtio,mmio"]),
    (
        DmaMaster::Ethernet,
        &["brcm,bcm2711-genet-v5", "brcm,genet-v5", "cdns,macb", "cdns,gem", "cdns,zynqmp-gem", "snps,dwmac*", "st,stm32-dwmac", "fsl,imx*-fec", "xlnx,axi-ethernet*"],
    ),
    (
        DmaMaster::Usb,
        &["generic-ohci", "generic-ehci", "generic-xhci", "xhci-platform", "snps,dwc3", "snps,dwc2", "brcm,bcm2835-usb", "brcm,xhci-brcm-v2", "renesas,*xhci*", "fsl,imx*-usb"],
    ),
    (
        DmaMaster::Sd,
        &["arasan,sdhci*", "brcm,bcm2835-sdhci", "brcm,bcm2835-mmc", "brcm,bcm2711-emmc2", "snps,dw-mshc*", "fsl,imx*-usdhc", "sdhci*", "generic-sdhci"],
    ),
    (DmaMaster::Sata, &["generic-ahci", "snps,dwc-ahci", "snps,spear-ahci", "ahci-*"]),
    (DmaMaster::DmaEngine, &["arm,pl330", "arm,pl080", "brcm,bcm2835-dma", "ti,edma3*", "snps,dma-spear1340", "xlnx,zynqmp-dma*"]),
];

fn compat_matches(pattern: &str, s: &[u8]) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => s.starts_with(prefix.as_bytes()),
        None => s == pattern.as_bytes(),
    }
}

/// The kind of master a node is, from its `compatible` (NUL-separated strings)
/// and whether it is a PCI host bridge; `None` for a node that is none of the
/// listed.
pub fn dma_master_class(compatible: &[u8], pci_host: bool) -> Option<DmaMaster> {
    if pci_host {
        return Some(DmaMaster::PciHost);
    }
    for s in compatible.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        for (kind, patterns) in DMA_MASTERS {
            if patterns.iter().any(|p| compat_matches(p, s)) {
                return Some(*kind);
            }
        }
    }
    None
}

/// Masters the tree lists that name no IOMMU, by kind ([`DmaMaster::ALL`]'s
/// order).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DmaHole {
    pub counts: [u16; DMA_MASTER_KINDS],
}

impl DmaHole {
    pub fn total(&self) -> u32 {
        self.counts.iter().map(|&c| c as u32).sum()
    }
}

/// Walk the device nodes and count the DMA masters without `iommus` /
/// `iommu-map`. `None` for a blob [`dtb_devices`] refuses.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_dma_hole(ptr: *const u8) -> Option<DmaHole> {
    let mut hole = DmaHole::default();
    unsafe {
        dtb_devices(ptr, &mut |d| {
            if d.has_iommu {
                return;
            }
            if let Some(kind) = dma_master_class(d.compatible, d.pci_host) {
                let i = DmaMaster::ALL.iter().position(|&k| k == kind).unwrap_or(0);
                hole.counts[i] = hole.counts[i].saturating_add(1);
            }
        })?;
    }
    Some(hole)
}
