// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Interrupt controllers: GICv3 and its ITS, or a GICv2 (GIC-400) or the
//! BCM2836 pair when the device tree names one.

pub mod gic;
/// GICv2 (GIC-400): distributor plus a memory-mapped CPU interface.
/// `gic` hands over when the device tree selects it.
pub mod gicv2;
/// BCM2836 local controller and the BCM2835 armctrl behind it (no GIC).
/// `gic` hands over when the device tree selects it.
pub mod bcm2836;
/// GICv3 ITS: PCI MSI/MSI-X to LPI. One collection, direct device table.
pub mod its;
