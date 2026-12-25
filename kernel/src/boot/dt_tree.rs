// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

/// `f` on the tree at physical address `dtb_ptr`. `None` if there is no tree (0) or it cannot be read.
pub(crate) fn with_tree<T>(dtb_ptr: usize, f: impl FnOnce(&azos_soc::Fdt<'_>) -> T) -> Option<T> {
    if dtb_ptr == 0 {
        return None;
    }
    // SAFETY: the firmware handed the kernel this pointer and `early_main` parsed the header.
    let fdt = unsafe { azos_soc::Fdt::at(azos_mm::addr::phys_to_virt(dtb_ptr) as *const u8) }?;
    Some(f(&fdt))
}
