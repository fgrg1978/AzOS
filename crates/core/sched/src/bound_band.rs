// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per-CPU count of the real-time-band tasks pinned to each CPU, asleep or not (their timer wake lands there). The idle governor reads one word where it used to walk the pool.
//! Each slot records the CPU it is counted on. `account` swaps that record and moves the count, so a slot is credited once and debited once. No lock: a count is never under the slots recorded on its CPU (`tally`).

use core::sync::atomic::{fence, AtomicU16, AtomicU32, Ordering};

pub const MAX_CPUS: usize = azos_limits::NR_CPUS;
const MAX_TASKS: usize = crate::task::MAX_TASKS;

/// The slot is counted on no CPU.
pub const NONE: u16 = u16::MAX;
const _: () = assert!(MAX_CPUS < NONE as usize);

/// Rounds `account` makes while a concurrent writer keeps changing the slot.
const ROUNDS: usize = 4;

/// The CPU a slot is counted on: alive, in the band, pinned.
#[inline]
pub const fn home_of(affinity: i8, rt: bool, alive: bool) -> u16 {
    if alive && rt && affinity >= 0 { affinity as u16 } else { NONE }
}

pub struct BoundBand {
    home: [AtomicU16; MAX_TASKS],
    count: [AtomicU32; MAX_CPUS],
}

impl BoundBand {
    pub const fn new() -> Self {
        Self {
            home: [const { AtomicU16::new(NONE) }; MAX_TASKS],
            count: [const { AtomicU32::new(0) }; MAX_CPUS],
        }
    }

    /// After a write to the slot's affinity, priority, state or validity. `live` reads those fields and gives [`home_of`].
    /// The first fence orders the caller's store before `live`'s loads, so of two writers racing on different fields one sees both. The swap is AcqRel: the writer that swaps second sees the first one's stores and re-reads until the record matches the fields.
    pub fn account(&self, idx: usize, live: impl Fn() -> u16) {
        let Some(rec) = self.home.get(idx) else { return };
        fence(Ordering::SeqCst);
        for _ in 0..ROUNDS {
            let new = live();
            crate::tally::recount(rec, new, &self.count);
            if live() == new {
                return;
            }
        }
    }

    /// Tasks counted on `cpu`.
    #[inline]
    pub fn on(&self, cpu: usize) -> u32 {
        match self.count.get(cpu) {
            Some(c) => c.load(Ordering::Relaxed),
            None => 0,
        }
    }

    /// The CPU `idx` is counted on now.
    #[inline]
    pub fn recorded(&self, idx: usize) -> u16 {
        self.home.get(idx).map_or(NONE, |h| h.load(Ordering::Relaxed))
    }
}
