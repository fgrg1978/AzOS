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

/// The names of every disk's partitions — the REAL module.
#[path = "../../../../../../crates/drivers/block/src/registry.rs"]
pub mod registry;

/// The installer's disk, the real file, over the disks below.
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
#[path = "../../../../../../crates/drivers/block/src/install.rs"]
pub mod install;

/// No data disk is driven here: a grant is only a right to ask.
#[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
pub mod data_disks {
    use crate::install::{Blank, Erase, Shown, Why};
    pub use crate::registry::Life;

    pub(crate) fn offered() -> impl Iterator<Item = (Life, Blank)> {
        core::iter::empty()
    }
    pub(crate) fn of(_: Life) -> Option<()> {
        None
    }
    pub(crate) fn is(_: Life, _: &Shown) -> bool {
        false
    }
    pub(crate) fn arrivals(_: Life) -> u32 {
        0
    }
    pub(crate) fn meet(_: Life) {}
    pub(crate) fn name_again(_: Life) -> Result<usize, Why> {
        Err(Why::Closed)
    }
    pub(crate) fn held(_: Life) -> bool {
        false
    }
    pub(crate) fn still_blank(_: Life) -> bool {
        false
    }
    pub(crate) enum Step {
        #[allow(dead_code, reason = "The host harness exercises a subset of the imported driver or platform module")]
        Running(u16),
        Over(Erase),
    }
    pub(crate) fn erase(_: Life, _: &Shown, _first: bool) -> Step {
        Step::Over(Erase::Failed)
    }
    pub(crate) fn leave(_: Life) {}
}
