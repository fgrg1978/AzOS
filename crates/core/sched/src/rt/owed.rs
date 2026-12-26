// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a booking that ended still counts for. A thread may use its whole budget at the start of a period. Were its share free as it leaves,
//! the next thread could book and use it again, and a relay of threads would run above what any of them may book. So the share stays booked
//! until the thread would have run as much at its rate (its zero-lag time; Linux keeps the bandwidth of a `SCHED_DEADLINE` task that ended
//! as long). A debt is only made by CPU time that was used, so a thread that used little owes little, and nothing stays for ever.
//!
//! The room is fixed. When it is full two debts become one that owes the same time, so many small ones neither free a share early nor grow.
//! Nothing is taken off by a timer: a debt that is over no longer counts. No kernel state: the host suite includes this file.

use crate::rt_core::{HartLoad, Lead};

/// Debts one CPU keeps apart.
pub const DEBTS: usize = 8;
/// Domains whose debts are kept apart, one each.
pub const OWERS: usize = 32;

/// A share that stays booked for a while. Over at `until`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Debt {
    pub until: u64,
    /// Run time behind it, in ticks: what the tasks below the band's top level may have to bear besides the bookings in force.
    pub ran: u64,
    pub load: HartLoad,
}

impl Debt {
    pub const PAID: Self = Self { until: 0, ran: 0, load: HartLoad { total_ppm: 0, band_ppm: 0 } };

    pub const fn new(lead: Lead, ppm: u32, band: bool) -> Self {
        Self { until: lead.until, ran: lead.ran, load: HartLoad { total_ppm: ppm, band_ppm: if band { ppm } else { 0 } } }
    }

    const fn is_due(&self, now: u64) -> bool {
        self.until > now && self.load.total_ppm != 0
    }

    /// Time owed, in ticks of one CPU times a million.
    pub const fn owed(&self, now: u64) -> u128 {
        self.until.saturating_sub(now) as u128 * self.load.total_ppm as u128
    }

    /// One debt for two that are due: both shares, until the same time is paid as by the two apart.
    fn join(self, o: Self, now: u64) -> Self {
        let load = add(self.load, o.load);
        let left = (self.owed(now) + o.owed(now)).div_ceil(u128::from(load.total_ppm.max(1)));
        Self { until: now.saturating_add(left as u64), ran: self.ran.saturating_add(o.ran), load }
    }
}

const fn add(a: HartLoad, b: HartLoad) -> HartLoad {
    HartLoad { total_ppm: a.total_ppm.saturating_add(b.total_ppm), band_ppm: a.band_ppm.saturating_add(b.band_ppm) }
}

/// The debts on one CPU.
#[derive(Clone, Copy)]
pub struct Owed<const N: usize>([Debt; N]);

impl<const N: usize> Owed<N> {
    pub const fn new() -> Self {
        Self([Debt::PAID; N])
    }

    pub fn due(&self, now: u64) -> impl Iterator<Item = &Debt> {
        self.0.iter().filter(move |d| d.is_due(now))
    }

    /// With no room, the two that joining moves least become one: a large share is not kept for a small one's sake.
    pub fn add(&mut self, mut new: Debt, now: u64) {
        if !new.is_due(now) {
            return;
        }
        if let Some(free) = self.0.iter_mut().find(|d| !d.is_due(now)) {
            *free = new;
            return;
        }
        let moved = |a: &Debt, b: &Debt| u128::from(a.until.abs_diff(b.until)) * u128::from(a.load.total_ppm.min(b.load.total_ppm));
        let mut least = (u128::MAX, 0, None);
        for i in 0..N {
            let with_new = moved(&self.0[i], &new);
            if with_new < least.0 {
                least = (with_new, i, None);
            }
            for j in i + 1..N {
                let apart = moved(&self.0[i], &self.0[j]);
                if apart < least.0 {
                    least = (apart, i, Some(j));
                }
            }
        }
        let (_, i, j) = least;
        if let Some(j) = j {
            core::mem::swap(&mut self.0[j], &mut new);
        }
        self.0[i] = self.0[i].join(new, now);
    }
}

/// What is booked on each of `C` CPUs, and what bookings that ended still count for there and for their Domains. Indexed by CPU: the
/// bookings in force.
pub struct Ledger<const C: usize> {
    live: [HartLoad; C],
    owed: [Owed<DEBTS>; C],
    /// By Domain, on all CPUs together. A Domain with no key is not counted.
    domains: [(u32, Debt); OWERS],
    /// Nothing is due from here on.
    last: u64,
}

impl<const C: usize> Ledger<C> {
    pub const fn new() -> Self {
        Self {
            live: [HartLoad { total_ppm: 0, band_ppm: 0 }; C],
            owed: [const { Owed::new() }; C],
            domains: [(0, Debt::PAID); OWERS],
            last: 0,
        }
    }

    /// What a new booking finds on each CPU: the bookings in force and the debts.
    pub fn booked(&self, now: u64) -> [HartLoad; C] {
        let mut all = self.live;
        if self.is_draining(now) {
            for (l, o) in all.iter_mut().zip(&self.owed) {
                *l = o.due(now).fold(*l, |sum, d| add(sum, d.load));
            }
        }
        all
    }

    pub const fn is_draining(&self, now: u64) -> bool {
        now < self.last
    }

    /// The bookings in force on each CPU.
    pub fn live(&self) -> &[HartLoad; C] {
        &self.live
    }

    /// Run time behind the debts on `cpu`.
    pub fn ran(&self, cpu: usize, now: u64) -> u64 {
        self.owed[cpu].due(now).fold(0, |sum, d| sum.saturating_add(d.ran))
    }

    /// What Domain `key` still has booked for threads that are gone, in ppm.
    pub fn owes(&self, key: u32, now: u64) -> u32 {
        self.domains.iter().find(|(k, d)| *k == key && key != 0 && d.is_due(now)).map_or(0, |(_, d)| d.load.total_ppm)
    }

    /// A booking of Domain `key` on `cpu` ended and left `debt`. With every place taken by another Domain, the one that owes least gives
    /// way: its row forgets, its CPU does not.
    pub fn leave(&mut self, cpu: usize, key: u32, debt: Debt, now: u64) {
        if !debt.is_due(now) {
            return;
        }
        self.last = self.last.max(debt.until);
        self.owed[cpu].add(debt, now);
        if key == 0 {
            return;
        }
        if let Some((_, own)) = self.domains.iter_mut().find(|(k, d)| *k == key && d.is_due(now)) {
            *own = own.join(debt, now);
        } else if let Some(place) = self.domains.iter_mut().min_by_key(|(_, d)| d.owed(now)) {
            if place.1.owed(now) < debt.owed(now) {
                *place = (key, debt);
            }
        }
    }
}

/// Looks at `draining` after each `nap` until it says no, or the clock is at `end`. Whether it said no.
pub fn drained_by(end: u64, now: impl Fn() -> u64, draining: impl Fn() -> bool, nap: impl Fn()) -> bool {
    while draining() {
        if now() >= end {
            return false;
        }
        nap();
    }
    true
}

impl<const C: usize> core::ops::Index<usize> for Ledger<C> {
    type Output = HartLoad;
    fn index(&self, cpu: usize) -> &HartLoad {
        &self.live[cpu]
    }
}

impl<const C: usize> core::ops::IndexMut<usize> for Ledger<C> {
    fn index_mut(&mut self, cpu: usize) -> &mut HartLoad {
        &mut self.live[cpu]
    }
}
