// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The device tree the firmware handed the kernel, read through `azos_soc`'s
//! parser by the probes that look a node up after the boot's own walks (the
//! USB host controllers' `dr_mode`, the MCP2515's node).

/// The largest device tree the kernel reads (`azos_dtb`'s own bound).
const MAX_DTB: usize = 4 * 1024 * 1024;

/// What `f` makes of the tree at physical address `dtb_ptr`; `None` for no
/// tree (0) or one that cannot be read.
pub(crate) fn with_tree<T>(dtb_ptr: usize, f: impl FnOnce(&azos_soc::Fdt<'_>) -> T) -> Option<T> {
    if dtb_ptr == 0 {
        return None;
    }
    let base = azos_mm::addr::phys_to_virt(dtb_ptr) as *const u8;
    // SAFETY: the firmware handed the kernel this pointer and `early_main`
    // parsed the header; the size field bounds the slice below.
    let total = unsafe { core::slice::from_raw_parts(base.add(4), 4) };
    let total = u32::from_be_bytes([total[0], total[1], total[2], total[3]]) as usize;
    if !(40..=MAX_DTB).contains(&total) {
        return None;
    }
    // SAFETY: `total` bytes from the header's own size field.
    let blob = unsafe { core::slice::from_raw_parts(base, total) };
    Some(f(&azos_soc::Fdt::parse(blob)?))
}
