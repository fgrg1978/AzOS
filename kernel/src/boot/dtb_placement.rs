// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

/// Keep the firmware blob if the final RAM map covers it in full. Otherwise
/// allocate a writable, kernel-owned buffer of exactly its declared size.
/// Return the physical address to use from the final page tables onward.
pub(super) fn retain_dtb<'a>(
    source_pa: usize,
    source: &[u8],
    ram: (usize, usize),
    allocate: impl FnOnce(usize) -> Option<(usize, &'a mut [u8])>,
) -> Option<usize> {
    let end = source_pa.checked_add(source.len())?;
    if source_pa >= ram.0 && end <= ram.1 {
        return Some(source_pa);
    }
    let (pa, destination) = allocate(source.len())?;
    destination.copy_from_slice(source);
    Some(pa)
}
