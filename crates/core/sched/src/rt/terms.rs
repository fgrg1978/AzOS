// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What admission booked in a slot, and the budget its CPU runs it on. The terms are written once, by the admitting CPU, before the slot is
//! published, and any CPU copies them. The budget is made from them by the CPU that spends it, so no other CPU ever touches one. No kernel
//! state: the host suite includes this file.

use core::sync::atomic::{AtomicUsize, Ordering};

use crate::rt_core::Cbs;
use crate::whole::Whole;

/// A published slot with no task.
pub const FREE: usize = usize::MAX;

pub const WORDS: usize = 4;

/// The terms of the slots of one kind, and of one CPU.
pub type Booked<const N: usize> = [Whole<WORDS>; N];

/// A reservation, times in ticks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resv {
    pub q: u64,
    pub t: u64,
    pub d: u64,
    pub density_ppm: u32,
    pub level: u16,
    pub band: bool,
}

impl Resv {
    pub const fn words(&self) -> [u64; WORDS] {
        [self.q, self.t, self.d, (self.band as u64) << 48 | (self.level as u64) << 32 | self.density_ppm as u64]
    }

    pub const fn of(w: [u64; WORDS]) -> Self {
        Self { q: w[0], t: w[1], d: w[2], density_ppm: w[3] as u32, level: (w[3] >> 32) as u16, band: w[3] >> 48 & 1 != 0 }
    }
}

/// A declared fixed-priority task, times in ticks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decl {
    pub c: u64,
    pub t: u64,
    pub level: u32,
    /// The priority to go back to when the task is demoted.
    pub back: u32,
    pub density_ppm: u32,
}

impl Decl {
    pub const fn words(&self) -> [u64; WORDS] {
        [self.c, self.t, (self.back as u64) << 32 | self.level as u64, self.density_ppm as u64]
    }

    pub const fn of(w: [u64; WORDS]) -> Self {
        Self { c: w[0], t: w[1], level: w[2] as u32, back: (w[2] >> 32) as u32, density_ppm: w[3] as u32 }
    }
}

/// Slot numbers, one per bit set, lowest first.
#[derive(Clone, Copy)]
pub struct Slots(u32);

impl Slots {
    pub const fn has(self, k: usize) -> bool {
        k < u32::BITS as usize && self.0 >> k & 1 != 0
    }
}

impl Iterator for Slots {
    type Item = usize;

    #[inline]
    fn next(&mut self) -> Option<usize> {
        if self.0 == 0 {
            return None;
        }
        let k = self.0.trailing_zeros() as usize;
        self.0 &= self.0 - 1;
        Some(k)
    }
}

/// The slots of one CPU as that CPU last looked at them, each with its budget `B`.
pub struct Mine<B, const N: usize> {
    live: u32,
    task: [u32; N],
    stamp: [u32; N],
    budget: [B; N],
}

impl<B: Copy, const N: usize> Mine<B, N> {
    pub const fn new(none: B) -> Self {
        assert!(N <= u32::BITS as usize);
        Self { live: 0, task: [FREE as u32; N], stamp: [0; N], budget: [none; N] }
    }

    /// Look at the published slots again. A booking not seen before gets a budget from `make`, also when the same task has the slot again;
    /// one that is gone, or being replaced now, leaves. Answers the slots that changed.
    pub fn follow(&mut self, task: &[AtomicUsize; N], booked: &Booked<N>, make: impl Fn([u64; WORDS]) -> B) -> Slots {
        let mut changed = 0;
        for k in 0..N {
            let bit = 1u32 << k;
            match published(&task[k], &booked[k], |_| {}) {
                Some((idx, stamp, _)) if self.live & bit != 0 && self.task(k) == idx && self.stamp[k] == stamp => continue,
                Some((idx, stamp, terms)) => {
                    self.task[k] = idx as u32;
                    self.stamp[k] = stamp;
                    self.budget[k] = make(terms);
                    self.live |= bit;
                }
                None if self.live & bit == 0 => continue,
                None => {
                    self.task[k] = FREE as u32;
                    self.live &= !bit;
                }
            }
            changed |= bit;
        }
        Slots(changed)
    }

    /// The slots in use.
    #[inline(always)]
    pub fn live(&self) -> Slots {
        Slots(self.live)
    }

    /// The task of slot `k`; above any task index when it has none.
    #[inline(always)]
    pub fn task(&self, k: usize) -> usize {
        self.task[k] as usize
    }

    /// The slot of task `idx`.
    #[inline]
    pub fn slot_of(&self, idx: usize) -> Option<usize> {
        self.live().find(|&k| self.task(k) == idx)
    }

    /// The slot of the running task `idx` when its run is not charged there: `on` is the slot it is charged to now. It was booked after its
    /// switch, by another CPU.
    #[inline]
    pub fn uncharged(&self, idx: usize, on: Option<usize>) -> Option<usize> {
        self.slot_of(idx).filter(|&k| on != Some(k))
    }
}

/// The interrupt lines that stop and go with a reservation are its holder's, whoever ran on it: both edges name the same task.
impl<const N: usize> Mine<Cbs, N> {
    /// The task whose lines stop, if reservation `k` is used up.
    #[inline]
    pub fn stopped(&self, k: usize) -> Option<usize> {
        self.budget[k].throttled.then(|| self.task(k))
    }

    /// Fill reservation `k` again if it is due: the task whose lines go again.
    #[inline]
    pub fn refill(&mut self, k: usize, now: u64) -> Option<usize> {
        self.budget[k].replenish_if_due(now).then(|| self.task(k))
    }
}

impl<B, const N: usize> core::ops::Index<usize> for Mine<B, N> {
    type Output = B;
    #[inline(always)]
    fn index(&self, k: usize) -> &B {
        &self.budget[k]
    }
}

impl<B, const N: usize> core::ops::IndexMut<usize> for Mine<B, N> {
    #[inline(always)]
    fn index_mut(&mut self, k: usize) -> &mut B {
        &mut self.budget[k]
    }
}

/// The task of a published slot, with the terms it was booked with and the number of their write. `step` is called before each word is copied,
/// the task already read.
///
/// The task is read inside the copy, between its two looks at the stamp. A slot is emptied before its next terms are written and filled
/// after, so a task of an earlier booking is gone once this stamp is seen, and one of a later booking comes with a later stamp, which
/// refuses the copy: the task and the terms are of one booking, also when the same task has the slot again.
pub fn published(task: &AtomicUsize, booked: &Whole<WORDS>, mut step: impl FnMut(usize)) -> Option<(usize, u32, [u64; WORDS])> {
    let mut idx = FREE;
    let (stamp, terms) = booked.try_read_by(|word| {
        if word == 0 {
            idx = task.load(Ordering::Acquire);
        }
        step(word);
    })?;
    (idx != FREE).then_some((idx, stamp, terms))
}
