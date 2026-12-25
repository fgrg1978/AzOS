// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The counter without the time the machine was suspended. No hardware.

use core::sync::atomic::{AtomicU64, Ordering};

const ASLEEP: u64 = 1 << 63;

/// The counter may stop during a sleep or run on: neither moves this clock.
pub struct Awake {
    /// Ticks slept so far. With [`ASLEEP`]: the time this clock stands at.
    word: AtomicU64,
    woke_at: AtomicU64,
}

impl Awake {
    pub const fn new() -> Self {
        Self { word: AtomicU64::new(0), woke_at: AtomicU64::new(0) }
    }

    /// This clock now. `now` reads the counter.
    #[inline]
    pub fn read(&self, now: impl Fn() -> u64) -> u64 {
        loop {
            let word = self.word.load(Ordering::Acquire);
            let at = Self::since(word, now());
            // The reader may be switched out over a whole sleep between the word and the counter.
            if word & ASLEEP != 0 || self.word.load(Ordering::Acquire) == word {
                return at;
            }
        }
    }

    /// This clock at counter value `now`, read with interrupts masked: no sleep started or ended since.
    #[inline]
    pub fn at(&self, now: u64) -> u64 {
        Self::since(self.word.load(Ordering::Acquire), now)
    }

    #[inline]
    fn since(word: u64, now: u64) -> u64 {
        if word & ASLEEP != 0 { word & !ASLEEP } else { now.saturating_sub(word) }
    }

    /// The machine sleeps from counter value `now` on. Nothing if it does already.
    pub fn sleep(&self, now: u64) {
        let _ = self.word.fetch_update(Ordering::AcqRel, Ordering::Acquire, |w| {
            (w & ASLEEP == 0).then(|| ASLEEP | now.saturating_sub(w))
        });
    }

    /// The machine is awake from counter value `now` on. Nothing if it is already.
    pub fn wake(&self, now: u64) {
        let word = self.word.load(Ordering::Acquire);
        if word & ASLEEP != 0 {
            // Before the word: who sees the machine awake sees when it woke.
            self.woke_at.store(now.max(1), Ordering::Relaxed);
            let _ = self.word.compare_exchange(word, now.saturating_sub(word & !ASLEEP), Ordering::AcqRel, Ordering::Relaxed);
        }
    }

    /// Counter value up to which the last sleep reaches: `u64::MAX` during one, 0 before the first.
    #[inline]
    pub fn slept_until(&self) -> u64 {
        if self.word.load(Ordering::Acquire) & ASLEEP != 0 { u64::MAX } else { self.woke_at.load(Ordering::Relaxed) }
    }
}

impl Default for Awake {
    fn default() -> Self {
        Self::new()
    }
}
