// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#![no_std]

extern crate alloc;

pub mod dev_queue;

// Per-hart queues in front of the device `HwQueue`.
pub mod queue;
mod sub_block;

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
#[cfg(feature = "nvme")]
pub mod list_read;

// PCI class 01:06:01.
#[cfg(feature = "ahci")]
pub mod ahci;
#[cfg(all(feature = "ahci", target_os = "none"))]
pub mod ahci_boot;

#[cfg(any(feature = "nvme", feature = "ahci"))]
mod dma_pages;

// A disk capability is scoped by this table.
pub mod partition;
// Partitions of every disk, by GUID.
pub mod registry;
pub mod data_disks;
mod own_erase;
// The blank disk an installer may write.
pub mod install;

pub mod blkdev;
// The disk the loader booted from.
pub mod boot_part;

pub mod write_observer;
