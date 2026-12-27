// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The slot lists of the kernel-stack window. Each of the `S - 1` usable slots is in at most one list, so none can overflow: a slot parked after a failed map has no cap of its own.

/// Where the slots start, in strides from the window's start: every step below `steps` is as likely.
pub(crate) const fn area_step(word: u64, steps: usize) -> usize {
    (word % steps as u64) as usize
}

/// The slot whose stack holds the byte `off` past slot 0's start; `None` in a guard or outside the slots.
pub(crate) const fn slot_in(off: usize, slots: usize, stride: usize, size: usize) -> Option<usize> {
    if off / stride < slots && off % stride < size { Some(off / stride) } else { None }
}

/// The slot whose stack ran out when the byte `off` past slot 0's start lies in a guard: each guard is the unmapped part of a
/// slot, below the stack of the slot above it. `None` inside a stack or outside the slots.
pub(crate) const fn guard_below(off: usize, slots: usize, stride: usize, size: usize) -> Option<usize> {
    let above = off / stride + 1;
    if off % stride >= size && above < slots { Some(above) } else { None }
}

pub(crate) struct Lists<const S: usize> {
    pub free: [u32; S],
    pub nfree: usize,
    pub pending: [u32; S],
    pub npending: usize,
    pub spare: [u32; S],
    pub nspare: usize,
}

impl<const S: usize> Lists<S> {
    pub const fn new() -> Self {
        Lists { free: [0; S], nfree: 0, pending: [0; S], npending: 0, spare: [0; S], nspare: 0 }
    }

    pub fn park(&mut self, slot: u32) {
        self.pending[self.npending] = slot;
        self.npending += 1;
    }

    /// Moves up to `out.len()` pending slots into `out`. They are in no list until [`Self::release`], so a second flusher never takes the same slot.
    pub fn take_pending(&mut self, out: &mut [u32]) -> usize {
        let n = self.npending.min(out.len());
        self.npending -= n;
        out[..n].copy_from_slice(&self.pending[self.npending..self.npending + n]);
        n
    }

    pub fn release(&mut self, batch: &[u32]) {
        self.free[self.nfree..self.nfree + batch.len()].copy_from_slice(batch);
        self.nfree += batch.len();
    }
}
