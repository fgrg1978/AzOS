// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What each Domain has booked in the band and in reservations, all its threads and CPUs together, in ppm of one CPU: its `rt_time` row
//! holds the sum, or a Domain would take its share once per thread. A request adds itself before the row is asked, so of two at once the
//! second sees the first. No kernel state: the host suite includes this file.

use super::domain;
use core::cell::Cell;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::{AcqRel, Relaxed}};

/// For `D` Domain slots and `T` task slots. A Domain is named by its key; 0 is no Domain, and is not counted.
pub struct Shares<const D: usize, const T: usize> {
    domain: [AtomicU32; D],
    /// What each task booked: the Domain's key in the high half, ppm in the low one. 0: nothing.
    task: [AtomicU64; T],
}

/// A request that is not booked yet. Dropped, it leaves the sum.
pub struct Claim<'a, const D: usize, const T: usize> {
    of: &'a Shares<D, T>,
    key: u32,
    ppm: u32,
    beside: u32,
    /// It was booked: the sum counts it for the task.
    kept: Cell<bool>,
}

impl<const D: usize, const T: usize> Shares<D, T> {
    pub const fn new() -> Self {
        Self { domain: [const { AtomicU32::new(0) }; D], task: [const { AtomicU64::new(0) }; T] }
    }

    fn sum(&self, key: u32) -> Option<&AtomicU32> {
        if key == 0 { None } else { self.domain.get(domain::index(key)) }
    }

    /// Adds `ppm` to the Domain `key`.
    pub fn claim(&self, key: u32, ppm: u32) -> Claim<'_, D, T> {
        let beside = self.sum(key).map_or(0, |d| d.fetch_add(ppm, AcqRel));
        Claim { of: self, key, ppm, beside, kept: Cell::new(false) }
    }

    fn give_back(&self, key: u32, ppm: u32) {
        if let Some(d) = self.sum(key) {
            d.fetch_sub(ppm, AcqRel);
        }
    }

    /// `task`'s booking is over: the Domain it counted for, or 0. Once per booking: a second call finds nothing.
    pub fn end(&self, task: usize) -> u32 {
        let was = self.task.get(task).map_or(0, |t| t.swap(0, AcqRel));
        let key = (was >> 32) as u32;
        self.give_back(key, was as u32);
        key
    }

    /// `task` moved to the Domain `to`, with what it booked: it is added there before it leaves the old sum, so nobody sees a sum without it.
    /// The caller keeps [`Self::end`] and [`Claim::keep`] of that task out.
    #[cfg(any(test, feature = "driver-swap"))]
    pub fn follow(&self, task: usize, to: u32) {
        let ppm = self.task.get(task).map_or(0, |t| t.load(Relaxed)) as u32;
        if ppm != 0 {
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
    /// A second booking with it, the first being over, counts again.
    pub fn keep(&self, task: usize) {
        self.of.end(task);
        if let (Some(d), true, Some(t)) = (self.of.sum(self.key), self.ppm != 0, self.of.task.get(task)) {
            if self.kept.replace(true) {
                d.fetch_add(self.ppm, AcqRel);
            }
            t.store(u64::from(self.key) << 32 | u64::from(self.ppm), Relaxed);
        }
    }
}

impl<const D: usize, const T: usize> Drop for Claim<'_, D, T> {
    fn drop(&mut self) {
        if !self.kept.get() {
            self.of.give_back(self.key, self.ppm);
        }
    }
}
