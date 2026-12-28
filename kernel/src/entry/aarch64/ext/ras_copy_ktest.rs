// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A user copy that meets a bus error. QEMU answers a read of no memory with a synchronous external abort on aarch64 only: it raises
//! neither riscv64's cause 19 nor x86_64's #MC.

// The copy reads past the end of RAM, where the bus answers with an error (Kconfig `RAS_USER_COPY`, gate row `ktest user copy given up (arm)`).
azos_ktest::ktest_late! {
    fn ras_user_copy_is_given_up() {
        use azos_arch::{ArchPlatform as _, Mmu as _, PagePerms, ARCH};
        if !azos_limits::RAS_USER_COPY {
            return Ok(());
        }
        let va = crate::ktest::ktest_scratch_va().ok_or("no unmapped kernel VA past RAM")?;
        let kpt = azos_mm::vmm::kernel_pagetable();
        azos_mm::vmm::map(kpt, va, azos_mm::addr::virt_to_phys(va), PagePerms::KERNEL_RW).map_err(|_| "the page past RAM did not map")?;
        let mut to = [0u8; 32];
        // SAFETY: mapped above; no memory answers there and the copy is given up at its first load.
        let whole = unsafe { ARCH.user_copy(to.as_mut_ptr(), va as *const u8, to.len()) };
        azos_mm::vmm::unmap_kernel(kpt, va);
        ARCH.flush_tlb_page(va);
        if whole { Err("a copy from no memory said it was whole") } else { Ok(()) }
    }
}
