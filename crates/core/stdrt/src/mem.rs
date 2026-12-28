// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `SYS_MO_MAP` with `MapFlags::GUARDS`: the first and the last page of the range hold nothing, so a touch kills the task.

use core::ptr::NonNull;

use azos_abi::mem::Prot;
use azos_rt_core::page;

/// `n` rounded up to pages, `None` past the address space.
pub fn page_up(n: usize) -> Option<usize> {
    n.checked_next_multiple_of(page::size())
}

/// `len` bytes, a multiple of the page size, zeroed and read-write, with one page that holds nothing on each side.
pub fn map(len: usize) -> Option<usize> {
    crate::native::mem::map_guarded(len, Prot::READ_WRITE).ok().map(|at| at.as_ptr() as usize)
}

/// Return what [`map`] gave back, guards included.
///
/// # Safety
/// No thread may still use the body, directly or through references.
pub unsafe fn unmap(base: usize, len: usize) {
    if let Some(at) = NonNull::new(base as *mut u8) {
        // SAFETY: the caller's contract.
        let _ = unsafe { crate::native::mem::unmap_guarded(at, len) };
    }
}
