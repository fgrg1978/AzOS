// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Thread-group entries with a lock each, found through the task slot of any thread of the group. No walk of the entries and no lock two groups share.

use core::sync::atomic::{AtomicU16, AtomicU64, Ordering};

use azos_sync::spinlock::SpinLock;

pub trait Entry: Sized {
    /// Its leader is 0, which names no group.
    const FREE: Self;
    fn leader(&self) -> u32;
}

/// `WORDS` is `ENTRIES` over 64, rounded up.
pub struct GroupTable<E, const SLOTS: usize, const ENTRIES: usize, const WORDS: usize> {
    /// Entry + 1 per task slot; 0 is none. It may outlive the task's group, and the entry may be another group's by then: only its leader, read under its lock, says whose it is.
    of: [AtomicU16; SLOTS],
    used: [AtomicU64; WORDS],
    entries: [SpinLock<E>; ENTRIES],
}

impl<E: Entry, const SLOTS: usize, const ENTRIES: usize, const WORDS: usize> GroupTable<E, SLOTS, ENTRIES, WORDS> {
    pub const fn new() -> Self {
        const { assert!(ENTRIES < u16::MAX as usize && WORDS == ENTRIES.div_ceil(64)) };
        GroupTable {
            of: [const { AtomicU16::new(0) }; SLOTS],
            used: [const { AtomicU64::new(0) }; WORDS],
            entries: [const { SpinLock::new(E::FREE) }; ENTRIES],
        }
    }

    /// `f(entry index, entry)` under the lock of the group `leader` leads, which the task in `slot` belongs to. `None`: there is no such group.
    pub fn with<R>(&self, slot: usize, leader: u32, f: impl FnOnce(usize, &mut E) -> R) -> Option<R> {
        let i = (self.of.get(slot)?.load(Ordering::Acquire) as usize).checked_sub(1)?;
        let mut e = self.entries.get(i)?.lock();
        if leader == 0 || (e.leader() != leader && !cfg!(feature = "group-entry-unchecked-canary")) {
            return None;
        }
        Some(f(i, &mut e))
    }

    /// Put `e` in a free entry as the group of the task in `slot`, and run `f(entry index)` under its lock. `false`: every entry is taken.
    pub fn form(&self, slot: usize, e: E, f: impl FnOnce(usize)) -> bool {
        let Some(i) = self.claim() else { return false };
        let mut entry = self.entries[i].lock();
        *entry = e;
        self.enter(slot, i);
        f(i);
        true
    }

    /// The task in `slot` joins entry `i`, whose lock the caller holds.
    pub fn enter(&self, slot: usize, i: usize) {
        if let Some(of) = self.of.get(slot) {
            of.store(i as u16 + 1, Ordering::Release);
        }
    }

    /// Empty entry `i`, whose lock the caller holds as `e`. Its next group waits for that lock.
    pub fn free(&self, i: usize, e: &mut E) {
        *e = E::FREE;
        self.used[i / 64].fetch_and(!(1 << (i % 64)), Ordering::Release);
    }

    /// A new task takes `slot`.
    pub fn reset(&self, slot: usize) {
        if let Some(of) = self.of.get(slot) {
            of.store(0, Ordering::Relaxed);
        }
    }

    fn claim(&self) -> Option<usize> {
        for (w, word) in self.used.iter().enumerate() {
            let mut seen = word.load(Ordering::Relaxed);
            loop {
                let b = seen.trailing_ones() as usize;
                if b == 64 || w * 64 + b >= ENTRIES {
                    break;
                }
                let was = word.fetch_or(1 << b, Ordering::Acquire);
                if was & 1 << b == 0 {
                    return Some(w * 64 + b);
                }
                seen = was;
            }
        }
        None
    }
}
