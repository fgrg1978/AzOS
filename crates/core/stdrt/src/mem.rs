// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `SYS_MO_MAP` with `MapFlags::GUARDS`: the first and the last page of the range hold nothing, so a touch kills the task.

use crate::sys::syscall6;
use azos_abi::syscall_nr::{SYS_MO_MAP, SYS_MO_UNMAP};

use azos_abi::mem::{MapFlags, Prot};
use azos_rt_core::page;

fn raw_map(len: usize, prot: Prot, flags: MapFlags) -> Option<usize> {
    // SAFETY: a plain call; the kernel validates every argument.
    let r = unsafe { syscall6(SYS_MO_MAP, 0, 0, len as u64, prot.bits(), flags.bits(), 0) };
    (r > 0).then_some(r as usize)
}

fn raw_unmap(base: usize, len: usize) {
    // SAFETY: as above.
    unsafe { syscall6(SYS_MO_UNMAP, 0, base as u64, len as u64, 0, 0, 0) };
}

/// `n` rounded up to pages, `None` past the address space.
pub fn page_up(n: usize) -> Option<usize> {
    n.checked_next_multiple_of(page::size())
}

/// `len` bytes, a multiple of the page size, zeroed and read-write, with one page that holds nothing on each side.
pub fn map(len: usize) -> Option<usize> {
    let page = page::size();
    raw_map(len.checked_add(2 * page)?, Prot::READ_WRITE, MapFlags::GUARDS).map(|at| at + page)
}

/// Return what [`map`] gave back, guards included.
///
/// # Safety
/// No thread may still use the body, directly or through references.
pub unsafe fn unmap(base: usize, len: usize) {
    let page = page::size();
    raw_unmap(base - page, len + 2 * page);
}
