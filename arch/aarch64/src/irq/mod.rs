// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! GICv3, or a GICv2 / BCM2836 pair when the device tree names one.

pub mod gic;
/// GIC-400: distributor plus a memory-mapped CPU interface.
pub mod gicv2;
/// BCM2836 local controller and the BCM2835 armctrl. No GIC.
pub mod bcm2836;
/// GICv3 ITS. PCI MSI/MSI-X onto LPIs.
pub mod its;
