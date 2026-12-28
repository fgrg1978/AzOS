// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! x86_64's answers to the questions shared kernel code asks of a port (`crate::entry::this`).

pub(crate) use super::trap::ipc_resume_stub;

/// No firmware device tree reaches this port; were one named, the loader maps it whole.
pub(crate) fn firmware_tree_window(_fw_table: usize) -> usize {
    usize::MAX
}

/// Extensions a CPU may offer that this kernel never turns on: `(its PROTECTIONS row, what the boot line says)`.
pub(crate) const UNUSED_PROTECTIONS: &[(Option<&str>, &str)] = &[(None, "shadow stack in ring 0 (cet-shstk guards programs only)")];

/// The published hwcap word holds a shadow stack only when programs get one.
#[cfg(feature = "ktest")]
pub(crate) fn hwcap_hides_unusable() -> Result<(), &'static str> {
    if azos_mm::vdso::vdso_hwcap() & azos_abi::vdso::HWCAP_X86_CET_SHSTK != 0 && !azos_arch::cpu::cfi::user_shadow_stack() {
        return Err("the published hwcap carries a shadow stack no program gets");
    }
    Ok(())
}

/// One-vector MSI route for the boot hart. Its vectors come from the interrupt domain of the machine, not from a table of drivers.
#[cfg(feature = "pci")]
pub(crate) fn boot_route(f: &azos_pci::FunctionInfo) -> super::ext::apic_route::ApicMsiRoute {
    super::ext::apic_route::ApicMsiRoute::new(crate::boot::BOOT_CPU as u32, f.bdf.requester_id())
}

/// Run the cross-hart TLB probe. No canary of its own here: `tlb-local-only` is the one it shares with the other ISAs.
#[cfg(all(feature = "ktest", feature = "qemu"))]
pub(crate) fn under_shootdown_canary<R>(probe: impl FnOnce() -> R) -> R {
    probe()
}
