// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

/// Bus masters the tree can name. A PCI host bridge stands for the functions behind it.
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

/// `compatible` patterns of known bus masters. A trailing `*` is a prefix. An unnamed master is a hole this walk cannot see.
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

/// Master kind from NUL-separated `compatible`, or a PCI host bridge. `None` if neither matches.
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

/// Counts of listed masters with no IOMMU, in [`DmaMaster::ALL`] order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DmaHole {
    pub counts: [u16; DMA_MASTER_KINDS],
}

impl DmaHole {
    pub fn total(&self) -> u32 {
        self.counts.iter().map(|&c| c as u32).sum()
    }

    fn add(&mut self, kind: DmaMaster) {
        let i = DmaMaster::ALL.iter().position(|&k| k == kind).unwrap_or(0);
        self.counts[i] = self.counts[i].saturating_add(1);
    }

    /// Count a non-PCI bus device: a master with no IOMMU before it joins the hole. PCI functions stand behind their host's unit.
    pub fn note<'a>(&mut self, has_iommu: bool, virtio_mmio: bool, mut compatible: impl Iterator<Item = &'a str>) {
        if has_iommu {
            return;
        }
        let kind = if virtio_mmio { Some(DmaMaster::VirtioMmio) } else { compatible.find_map(|c| dma_master_class(c.as_bytes(), false)) };
        if let Some(kind) = kind {
            self.add(kind);
        }
    }

    /// The kinds present, with their counts.
    pub fn present(&self) -> impl Iterator<Item = (DmaMaster, u16)> + '_ {
        DmaMaster::ALL.into_iter().zip(self.counts).filter(|&(_, n)| n != 0)
    }
}

/// Masters with neither `iommus` nor `iommu-map`. `None` when [`dtb_devices`] refuses the blob.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_dma_hole(ptr: *const u8) -> Option<DmaHole> {
    let mut hole = DmaHole::default();
    let mut each = |d: &DtDevice<'_>| {
        if let Some(kind) = dma_master_class(d.compatible, d.pci_host).filter(|_| !d.has_iommu) {
            hole.add(kind);
        }
    };
    // SAFETY: the caller's precondition.
    unsafe { dtb_devices(ptr, &mut each) }?;
    Some(hole)
}
