// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Block devices: backend selection, the NVMe, AHCI, SDHCI and DesignWare
//! drivers, and the partition table parser.

#![no_std]

// Submit/wait queue for a one-command controller (owner rule F1).
pub mod dev_queue;

// Per-hart request queues in front of a device `HwQueue`.
pub mod queue;

// CSD register; both SD hosts read the card size from it.
#[cfg(any(feature = "starfive", feature = "spacemit", feature = "mmc-pci"))]
pub mod sd_csd;

// SDHCI (`spacemit,k1-sdhci`); QEMU `sdhci-pci` under `mmc-pci`.
#[cfg(any(feature = "spacemit", feature = "mmc-pci"))]
pub mod mmc;

// DesignWare MSHC (`starfive,jh7110-mmc`).
#[cfg(feature = "starfive")]
pub mod dwmshc;

// NVMe over PCIe (Kconfig `DRV_NVME`).
#[cfg(feature = "nvme")]
pub mod nvme;
#[cfg(feature = "nvme")]
pub mod nvme_route;

// AHCI SATA (Kconfig `DRV_AHCI`), PCI class 01:06:01.
#[cfg(feature = "ahci")]
pub mod ahci;

// MBR/GPT parser and the table a disk capability is scoped by.
pub mod partition;

// Routes a sector op to the board's backend.
pub mod blkdev;

pub mod write_observer;
