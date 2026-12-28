// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! aarch64's answers to the questions shared kernel code asks of a port (`crate::entry::this`).

use core::sync::atomic::Ordering;

pub(crate) use super::trap::ipc_resume_stub;

/// The bytes the firmware's tree may span from its header: what is left of the 1 GiB identity window above the DRAM base.
pub(crate) fn firmware_tree_window(fw_table: usize) -> usize {
    super::tree_window(fw_table as u64, super::BOOT_DRAM_BASE.load(Ordering::Relaxed))
}

/// Extensions a CPU may offer that this kernel never turns on: none, every aarch64 protection row is used.
pub(crate) const UNUSED_PROTECTIONS: &[(Option<&str>, &str)] = &[];

/// Nothing to check here: `detect_hwcap` reads each enable (PAuth, MTE, SVE) itself before it publishes the bit.
#[cfg(feature = "ktest")]
pub(crate) fn hwcap_hides_unusable() -> Result<(), &'static str> {
    Ok(())
}

/// One-vector MSI route for the boot hart. Its vectors come from the interrupt domain of the machine, not from a table of drivers.
#[cfg(feature = "pci")]
pub(crate) fn boot_route(f: &azos_pci::FunctionInfo) -> super::ext::its_route::ItsRoute {
    super::ext::its_route::ItsRoute::new(f.bdf)
}

/// Run the cross-hart TLB probe; `canary=ttbr0-holders-self`: the holders of a root are only the CPU that asks.
#[cfg(all(feature = "ktest", feature = "qemu"))]
pub(crate) fn under_shootdown_canary<R>(probe: impl FnOnce() -> R) -> R {
    if canary!("ttbr0-holders-self") {
        azos_arch::tlb::canary_holders_self();
    }
    probe()
}
