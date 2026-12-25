// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What each Domain has booked in the band and in reservations, all its threads and CPUs together, in ppm of one CPU: its `rt_time` row
//! holds the sum, or a Domain would take its share once per thread. A request adds itself before the row is asked, so of two at once the
//! second sees the first. No kernel state: the host suite includes this file.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::{AcqRel, Relaxed}};

/// For `D` Domain slots and `T` task slots.
pub struct Shares<const D: usize, const T: usize> {
    domain: [AtomicU32; D],
    /// What each task booked: the Domain slot plus one in the high half, ppm in the low one. 0: nothing.
    task: [AtomicU64; T],
}

/// A request that is not booked yet. Dropped, it leaves the sum.
pub struct Claim<'a, const D: usize, const T: usize> {
    of: &'a Shares<D, T>,
    dom: usize,
    ppm: u32,
    beside: u32,
}

impl<const D: usize, const T: usize> Shares<D, T> {
    pub const fn new() -> Self {
        Self { domain: [const { AtomicU32::new(0) }; D], task: [const { AtomicU64::new(0) }; T] }
    }

    /// Adds `ppm` to Domain slot `dom`. A slot past the table is not counted.
    pub fn claim(&self, dom: usize, ppm: u32) -> Claim<'_, D, T> {
        let beside = self.domain.get(dom).map_or(0, |d| d.fetch_add(ppm, AcqRel));
        Claim { of: self, dom, ppm, beside }
    }

    fn give_back(&self, dom: usize, ppm: u32) {
        if let Some(d) = self.domain.get(dom) {
            d.fetch_sub(ppm, AcqRel);
        }
    }

    /// `task`'s booking is over. Once per booking: a second call finds nothing.
    pub fn end(&self, task: usize) {
        let was = self.task.get(task).map_or(0, |t| t.swap(0, AcqRel));
        if was != 0 {
            self.give_back((was >> 32) as usize - 1, was as u32);
        }
    }

    /// `task` moved to Domain slot `to`, with what it booked. The caller keeps [`Self::end`] and [`Claim::keep`] of that task out.
    #[cfg(any(test, feature = "driver-swap"))]
    pub fn follow(&self, task: usize, to: usize) {
        let ppm = self.task.get(task).map_or(0, |t| t.load(Relaxed)) as u32;
        if ppm != 0 {
            self.end(task);
            self.claim(to, ppm).keep(task);
        }
    }
}

impl<const D: usize, const T: usize> Claim<'_, D, T> {
    /// What the Domain had booked, or was asking for, before this request.
    pub fn beside(&self) -> u32 {
        self.beside
    }

    /// `task` is about to be booked with this request, which stands until [`Shares::end`].
    pub fn keep(self, task: usize) {
        self.of.end(task);
        if let (true, Some(t)) = (self.dom < D && self.ppm != 0, self.of.task.get(task)) {
            t.store((self.dom as u64 + 1) << 32 | u64::from(self.ppm), Relaxed);
            core::mem::forget(self);
        }
    }
}

impl<const D: usize, const T: usize> Drop for Claim<'_, D, T> {
    fn drop(&mut self) {
        self.of.give_back(self.dom, self.ppm);
    }
}
