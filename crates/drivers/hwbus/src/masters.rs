// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `compatible` names a master, a peripheral, or neither. Neither is a master: programming one can point it at any memory, and many nodes carry no DMA property.
//! A master token matches inside any string and wins. A peripheral matches the whole first string only, so `ns16550a` behind `acme,uart-engine` does not mean the block has no DMA.
//! A bare `uart`, `i2c` or `serial` is not a peripheral. The register block can still own a DMA engine.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DtRole {
    Master,
    Peripheral,
    /// Neither list names it, so it is treated as a master.
    Unknown,
}

/// Substring match. GENI and QUP are here because their DMA is real even when `iommus` sits on the wrapper above them.
const MASTERS: &[&str] = &[
    "dwc2", "dwc3", "xhci", "ehci", "ohci", "uhci", "usb", "cdns3", "cdnsp", "musb",
    "ethernet", "gmac", "dwmac", "stmmac", "emac", "eqos", "macb", "genet", "fec",
    "sdhci", "mmc", "mshc", "sdio", "sdhc",
    "dma", "pl330", "pl080",
    "ahci", "sata", "nvme", "ufs", "scsi",
    "gpu", "mali", "vivante", "etnaviv", "drm", "display", "dsi", "hdmi", "vop", "lcdc", "dpu",
    "vpu", "video", "isp", "csi", "jpeg", "venc", "vdec",
    "pcie", "pci-host",
    "geni", "qup", "uartdm",
];

const PERIPHERALS: &[&str] = &[
    "arm,pl011", "ns16550a", "ns16550", "ns8250", "brcm,bcm2835-aux-uart",
    "arm,pl031", "google,goldfish-rtc",
    "arm,pl061", "spacemit,k1-gpio",
    "snps,designware-i2c", "spacemit,k1-i2c",
    "spacemit,k1-pwm", "starfive,jh7110-pwm", "opencores,pwm-v1",
    "starfive,jh7110-wdt", "starfive,jh7110-sys-pinctrl",
    "sifive,test0", "sifive,test1", "syscon",
    "spacemit,k1-syscon-apbc", "spacemit,k1-syscon-mpmu", "spacemit,k1-syscon-apmu",
    "azos,thermal-fixture",
    // A camera sensor on I2C: the CSI-2 receiver it streams to does the DMA.
    "sony,imx219",
];

#[cfg(feature = "foreign")]
const FOREIGN_FIXTURES: &[&str] = &["azos,lx-test", "azos,lx-xz"];
#[cfg(not(feature = "foreign"))]
const FOREIGN_FIXTURES: &[&str] = &[];

/// Names the old substring rule took for peripherals; kept only for the canary.
const BARE_TOKENS: &[&str] = &["uart", "serial", "rtc", "gpio", "i2c", "pwm", "wdt", "pinctrl", "thermal"];

/// Role of `list`, most specific first. A controller token anywhere is a master. Only the first string can make a peripheral.
pub fn dt_role<'a>(list: impl Iterator<Item = &'a str>) -> DtRole {
    let (mut master, mut peripheral) = (false, false);
    for (i, c) in list.enumerate() {
        master |= MASTERS.iter().any(|t| c.contains(t));
        let listed = PERIPHERALS.contains(&c)
            || FOREIGN_FIXTURES.contains(&c)
            || (cfg!(feature = "dt-bare-token-canary") && BARE_TOKENS.iter().any(|t| c.contains(t)));
        peripheral |= listed && (i == 0 || cfg!(feature = "dt-fallback-canary"));
    }
    if master {
        DtRole::Master
    } else if peripheral || cfg!(feature = "dt-unknown-peripheral-canary") {
        DtRole::Peripheral
    } else {
        DtRole::Unknown
    }
}
