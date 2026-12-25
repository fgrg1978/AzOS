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
        let small_in = uaccess::copy_in(root, &mut b[..8], PROBE_VA);
        let run_in = uaccess::copy_in(root, &mut b, PROBE_VA);
        let out = uaccess::copy_out(root, PROBE_VA, &b);
        let s = uaccess::cstr_in(root, &mut b, PROBE_VA);
        // The walk refuses these too, before the frame check the host suite reaches with a freed frame.
        let loaded = [uaccess::copy_to_unpublished(root, PROBE_VA, &b), uaccess::fill_segment(root, PROBE_VA, &b)];
        let image_in = uaccess::image_read(root, PROBE_VA, &mut b);
        // A device frame the PMM never owned: unmapped, not freed.
        vmm::unmap(root, PROBE_VA);
        vmm::destroy_user_pagetable(root);
        let refused = Err(uaccess::UserError::Fault);
        if [small_in, run_in, out, image_in] != [refused; 4] || loaded != [None; 2] || s != Err(uaccess::UserError::Fault) {
            return Err("a user device window was copied through the kernel's map");
        }
        Ok(())
    }
}
