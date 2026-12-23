// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The memory of the task that asked for a transfer, as code that holds a lock may touch it: a copy that never resolves a
//! fault, and the fault resolved apart, with no lock held.

/// Moves bytes between `part` and the other end of a transfer, `at` bytes into it: how many, short of `part.len()` when the
/// other end stops there. A read's `part` is not written. It runs under the locks of whoever owns `part`: it takes none and
/// never waits.
pub type Move<'a> = dyn FnMut(usize, &mut [u8]) -> usize + 'a;

/// The caller's end of a transfer whose direction is already fixed.
pub trait CallerMem {
    /// As [`Move`]. It stops before the first page that is not there now.
    fn copy(&mut self, at: usize, part: &mut [u8]) -> usize;

    /// Make the page `at` bytes into the transfer present. May wait, so no lock is held. `false`: it is not the caller's to
    /// use this way.
    fn resolve(&mut self, at: usize) -> bool;

    /// `moved` bytes of the transfer are done: a copy through the kernel's own buffer goes on from there.
    fn settle(&mut self, moved: usize);
}

/// A [`Move`] that hands `src` out.
pub fn hand_out(src: &[u8]) -> impl FnMut(usize, &mut [u8]) -> usize + '_ {
    move |at, part| {
        part.copy_from_slice(&src[at..at + part.len()]);
        part.len()
    }
}

/// A [`Move`] that fills `dst`.
pub fn take_in(dst: &mut [u8]) -> impl FnMut(usize, &mut [u8]) -> usize + '_ {
    move |at, part| {
        dst[at..at + part.len()].copy_from_slice(part);
        part.len()
    }
}
