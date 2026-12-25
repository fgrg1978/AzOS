// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host twins: `syscall-tests`' `mmap_guards::a_device_window_*` (canary `mmio-any-leaf-canary`).

use azos_arch::{ArchImpl, ArchPlatform, ARCH};
use azos_arch_api::{MemType, Mmu, PagePerms, PAGE_SIZE};
use azos_mm::{pmm, vmm};

/// Where a device window over `ram` meets the kernel's own leaf of it with another type:
/// not on x86_64, whose low half has no RAM, nor on riscv64 without Svpbmt.
fn ram_leaf_is_in_the_way(ram: usize) -> bool {
    let typed = ARCH.pte_make_leaf(ram, PagePerms::MMIO, 0).is_ok_and(|w| ARCH.pte_perms(w).mem == MemType::Device);
    typed && vmm::translate(vmm::kernel_pagetable(), ram) == Some(ram)
}

azos_ktest::ktest! {
    fn a_device_window_never_lands_on_other_memory() {
        let reach = <ArchImpl as ArchPlatform>::DEVICE_REACH;
        if vmm::map_mmio_region(reach, PAGE_SIZE).is_ok() || vmm::map_mmio_region(reach - PAGE_SIZE, 2 * PAGE_SIZE).is_ok() {
            return Err("a device window past the reach was accepted");
        }
        let frame = pmm::alloc_page().map_err(|_| "no frame for the probe")?;
        let ram = frame.as_usize();
        let accepted = ram_leaf_is_in_the_way(ram) && vmm::map_mmio_region(ram, PAGE_SIZE).is_ok();
        if accepted {
            // The frame stays out: it now has a device alias.
            return Err("a device window over RAM was accepted");
        }
        pmm::free_page(frame);
        Ok(())
    }
}
