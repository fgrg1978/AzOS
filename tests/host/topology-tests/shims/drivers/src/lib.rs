// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Stand-in for the RV64-only `azos_drv_*` crates. The real minters still compile here so `CapSpec.target` → resource id → minted cap is the bridge's path.

/// The board constants — the REAL module, not a stub (constants and `const
/// fn`s, nothing in it needs a device).
#[path = "../../../../../../crates/drivers/base/src/platform.rs"]
pub mod platform;

/// The hardware bus's static instance and its two lookups — the REAL module.
/// `mmio_cap` mints and resolves against it; `mmio_cap_tests` fills it.
#[path = "../../../../../../crates/drivers/bus/src/hwbus.rs"]
pub mod hwbus;

/// PLIC line bound for the host `irq_bind` stand-in (QEMU virt has 96 real
/// sources; the kernel constant is the same order of magnitude).
pub mod plic {
    pub const MAX_IRQS: u32 = 1024;
}

/// The partition table parser and the published table `Cap<Disk>` is scoped
/// by partition (see `partition.rs`) — the REAL module, over the class crate's
/// decoder.
#[path = "../../../../../../crates/drivers/block/src/partition.rs"]
pub mod partition;
