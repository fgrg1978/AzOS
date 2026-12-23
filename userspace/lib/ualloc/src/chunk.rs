// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The words and the poison of the heap's own chunks. Every address given here is 8-aligned and inside a mapping the heap made: the caller checked it
//! against the mapping table, just took it from there, or holds a chunk of a small block, which stays mapped.

use crate::engine::POISON;

#[inline]
pub(crate) fn rd(a: usize) -> u64 {
    // SAFETY: the module's contract.
    unsafe { (a as *const u64).read() }
}

#[inline]
pub(crate) fn wr(a: usize, v: u64) {
    // SAFETY: the module's contract. A chunk is written by whoever took it out of the heap's lists, or under the heap's lock.
    unsafe { (a as *mut u64).write(v) }
}

pub(crate) fn poison(from: usize, n: usize) {
    // SAFETY: as `wr`, for the `n` bytes of one chunk's body.
    unsafe { core::ptr::write_bytes(from as *mut u8, POISON, n) }
}

/// The first word of `from .. from + n` that is not poison.
pub(crate) fn poison_gap(from: usize, n: usize) -> Option<usize> {
    const W: u64 = u64::from_ne_bytes([POISON; core::mem::size_of::<u64>()]);
    (from..from + n).step_by(8).find(|&a| rd(a) != W)
}
