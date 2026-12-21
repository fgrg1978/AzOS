// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host twin: `syscall-tests`' `uaccess_mmio` (canary `uaccess-mmio-canary`).

use azos_arch_api::{PagePerms, PAGE_SIZE};
use azos_mm::{uaccess, vmm};

const PROBE_VA: usize = 0x1_0000;

azos_ktest::ktest! {
    fn uaccess_refuses_a_user_device_window() {
        let root = vmm::create_pagetable().map_err(|_| "no frame for the probe root")?;
        let pa = (vmm::ram_end() + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        if vmm::map(root, PROBE_VA, pa, PagePerms::USER_MMIO_RW).is_err() {
            vmm::destroy_user_pagetable(root);
            return Err("the probe window did not map");
        }
        let mut b = [0u8; 64];
        let small_in = uaccess::copy_in(root, b.as_mut_ptr(), PROBE_VA, 8);
        let run_in = uaccess::copy_in(root, b.as_mut_ptr(), PROBE_VA, 64);
        let out = uaccess::copy_out(root, PROBE_VA, b.as_ptr(), 64);
        let s = uaccess::cstr_in(root, &mut b, PROBE_VA);
        // A device frame the PMM never owned: unmapped, not freed.
        vmm::unmap(root, PROBE_VA);
        vmm::destroy_user_pagetable(root);
        if small_in || run_in || out || s.is_some() {
            return Err("a user device window was copied through the kernel's map");
        }
        Ok(())
    }
}
