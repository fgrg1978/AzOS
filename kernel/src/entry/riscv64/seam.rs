// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! riscv64's answers to the questions shared kernel code asks of a port (`crate::entry::this`).

pub(crate) use super::ipc_resume_stub;

/// The bytes the firmware's tree may span from its header: the loader maps it whole.
pub(crate) fn firmware_tree_window(_fw_table: usize) -> usize {
    usize::MAX
}

/// Extensions a CPU may offer that this kernel never turns on: `(its PROTECTIONS row, what the boot line says)`.
pub(crate) const UNUSED_PROTECTIONS: &[(Option<&str>, &str)] =
    &[(Some("zicfiss"), "zicfiss (shadow stack)"), (Some("zicfilp"), "zicfilp (landing pads)")];

/// The published hwcap word holds V only when ring 3 can use it: the first-use trap and its save are in place.
#[cfg(feature = "ktest")]
pub(crate) fn hwcap_hides_unusable() -> Result<(), &'static str> {
    let published = azos_mm::vdso::vdso_hwcap() & azos_abi::vdso::HWCAP_RV_V != 0;
    let dt_v = crate::boot::DTB_HWCAP.load(core::sync::atomic::Ordering::Acquire) & azos_abi::vdso::HWCAP_RV_V != 0;
    if published && !azos_arch::fp::user_v_ready() {
        return Err("the published hwcap carries V without the first-use trap and its save");
    }
    if !published && dt_v && azos_arch::fp::user_v_ready() {
        return Err("V is usable by ring 3 but the hwcap word was built without it");
    }
    Ok(())
}

/// One-vector MSI route for the boot hart. Its vectors come from the interrupt domain of the machine, not from a table of drivers.
#[cfg(feature = "pci")]
pub(crate) fn boot_route(f: &azos_pci::FunctionInfo) -> azos_drv_virtio::virtio::pci::msix_selftest::AiaRoute {
    azos_drv_virtio::virtio::pci::msix_selftest::AiaRoute::new(
        azos_arch::Cpu::hart_id(&azos_arch::ARCH) as u32, f.bdf.requester_id(), crate::boot_hooks::identity_unrouted)
}

/// Run the cross-hart TLB probe with the shootdown's scan armed to cover nobody, which `tlb-bound-canary` obeys.
#[cfg(all(feature = "ktest", feature = "qemu"))]
pub(crate) fn under_shootdown_canary<R>(probe: impl FnOnce() -> R) -> R {
    azos_arch::tlb::canary_scan_nobody(true);
    let ran = probe();
    azos_arch::tlb::canary_scan_nobody(false);
    ran
}
