// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The boot tells the check what the frames alone do not: the kernel's own reserved ranges, and the machine's memory.

azos_ktest::ktest! {
    fn device_window_off_kernel_memory() {
        use azos_mm::vmm::{check_device_window, DeviceWindowRefusal, WindowKind};
        let page = azos_arch::PAGE_SIZE;
        let asked = |kind, pa| check_device_window(kind, pa, page, page).map(|_| ());
        let kernels = Err(DeviceWindowRefusal::KernelImage);
        let text = azos_mm::addr::virt_to_phys(super::map_mmio_region as *const () as usize) & !(page - 1);
        let (first, end) = azos_mm::pmm::descriptor_span();
        if asked(WindowKind::Registers, text) != kernels {
            return Err("a device window may lie over the kernel image");
        }
        if asked(WindowKind::Registers, first) != kernels || asked(WindowKind::Registers, end - page) != kernels {
            return Err("a device window may lie over the frame descriptors");
        }
        let pstore = crate::pstore::region_pa();
        if pstore != 0 && asked(WindowKind::Registers, pstore) != kernels {
            return Err("a device window may lie over the panic record");
        }
        if asked(WindowKind::Task(None), azos_mm::pmm::next_free_addr()) != Err(DeviceWindowRefusal::Memory) {
            return Err("ring 3's windows are not checked against the machine's memory");
        }
        Ok(())
    }
}
