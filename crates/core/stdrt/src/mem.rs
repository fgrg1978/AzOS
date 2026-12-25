// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `SYS_MO_MAP` at the break. A guard (`prot = 0`) maps nothing, so a touch kills the task. Body and guards have to come back adjacent, or the set is dropped and mapped again.

use crate::sys::syscall6;
use azos_abi::syscall_nr::{SYS_MO_MAP, SYS_MO_UNMAP};

use azos_abi::mem::Prot;
use azos_rt_core::page;

const ATTEMPTS: usize = 4;

fn raw_map(len: usize, prot: Prot) -> Option<usize> {
    // SAFETY: a plain call; the kernel validates every argument.
    let r = unsafe { syscall6(SYS_MO_MAP, 0, 0, len as u64, prot.bits(), 0, 0) };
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

/// `len` bytes, a multiple of the page size, zeroed and read-write, with one reserved page on each side. `None` if that layout cannot be placed.
pub fn map(len: usize) -> Option<usize> {
    let page = page::size();
    for _ in 0..ATTEMPTS {
        let before = raw_map(page, Prot::NONE);
        let body = raw_map(len, Prot::READ_WRITE);
        let after = raw_map(page, Prot::NONE);
        match (before, body, after) {
            (Some(g0), Some(b), Some(g1)) if b == g0 + page && g1 == b + len => return Some(b),
            (_, Some(b), _) => raw_unmap(b, len),
            _ => return None,
        }
    }
    None
}

/// Return what [`map`] gave back. Guards hold no page, so only the body is unmapped.
///
/// # Safety
/// No thread may still use the body, directly or through references.
pub unsafe fn unmap(base: usize, len: usize) {
    raw_unmap(base, len);
}
