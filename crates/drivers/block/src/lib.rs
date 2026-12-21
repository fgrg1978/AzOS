// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#![no_std]

#[cfg(feature = "nvme")]
extern crate alloc;

pub mod dev_queue;

// Per-hart queues in front of the device `HwQueue`.
pub mod queue;

#[cfg(any(feature = "starfive", feature = "spacemit", feature = "mmc-pci"))]
pub mod sd_csd;

#[cfg(any(feature = "spacemit", feature = "mmc-pci"))]
pub mod mmc;

#[cfg(feature = "starfive")]
pub mod dwmshc;

#[cfg(feature = "nvme")]
pub mod nvme;
#[cfg(feature = "nvme")]
pub mod nvme_route;
#[cfg(feature = "nvme")]
pub mod nvme_boot;

// PCI class 01:06:01.
#[cfg(feature = "ahci")]
pub mod ahci;
#[cfg(all(feature = "ahci", target_os = "none"))]
pub mod ahci_boot;

#[cfg(any(feature = "nvme", feature = "ahci"))]
mod dma_pages;

// A disk capability is scoped by this table.
pub mod partition;

pub mod blkdev;

pub mod write_observer;
