// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

/// The largest device tree the kernel reads (`azos_dtb`'s own bound).
const MAX_DTB: usize = 4 * 1024 * 1024;

/// `f` on the tree at physical address `dtb_ptr`. `None` if there is no tree (0) or it cannot be read.
pub(crate) fn with_tree<T>(dtb_ptr: usize, f: impl FnOnce(&azos_soc::Fdt<'_>) -> T) -> Option<T> {
    if dtb_ptr == 0 {
        return None;
    }
    let base = azos_mm::addr::phys_to_virt(dtb_ptr) as *const u8;
    // SAFETY: the firmware handed the kernel this pointer and `early_main` parsed the header; the size field bounds the slice below.
    let total = unsafe { core::slice::from_raw_parts(base.add(4), 4) };
    let total = u32::from_be_bytes([total[0], total[1], total[2], total[3]]) as usize;
    if !(40..=MAX_DTB).contains(&total) {
        return None;
    }
    // SAFETY: `total` bytes from the header's own size field.
    let blob = unsafe { core::slice::from_raw_parts(base, total) };
    Some(f(&azos_soc::Fdt::parse(blob)?))
}
