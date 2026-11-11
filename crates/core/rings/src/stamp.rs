// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's stamp on a published sample (Kconfig `EFFECT_FRESHNESS`).
//!
//! A stream's consumer maps its ring read-write (it stores the tail), so
//! anything written into a slot is the consumer's to forge. The stamp the effect
//! gate trusts therefore lives in a [`StampBook`] only the kernel holds, one
//! entry per slot of the stream, written by the stream's one producer before
//! the slot is published. The slot header is unchanged: a consumer cites a
//! sample by its stream and `seq`, never by a stamp it copied.
//!
//! Time is the monotonic clock in nanoseconds; `0` is "the clock was not
//! running" and never ages a sample.

use core::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};

/// What the kernel knew when it published one sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    /// The device generation at the write (never 0): it moves whenever the
    /// device is re-initialised, so a sample of an older generation is from a
    /// sensor that has since been reset.
    pub gen: u32,
    /// The stream's sequence number of the sample.
    pub seq: u32,
    /// The monotonic clock at the write; `0` when it was not running.
    pub ts_ns: u64,
}

/// One device's generation: starts at 1 and moves, never to 0, each time the
/// kernel re-initialises the device (a rebind, a reset, a driver restart).
pub struct GenCounter(AtomicU32);

impl GenCounter {
    pub const fn new() -> Self {
        Self::at(1)
    }

    /// A counter whose current generation is `gen` (0 reads as 1).
    pub const fn at(gen: u32) -> Self {
        GenCounter(AtomicU32::new(if gen == 0 { 1 } else { gen }))
    }

    pub fn current(&self) -> u32 {
        self.0.load(Ordering::Acquire)
    }

    /// The device was re-initialised: the new generation.
    pub fn bump(&self) -> u32 {
        let mut next = self.0.load(Ordering::Relaxed).wrapping_add(1);
        if next == 0 {
            next = 1;
        }
        self.0.store(next, Ordering::Release);
        next
    }
}

impl Default for GenCounter {
    fn default() -> Self {
        Self::new()
    }
}

/// The stamps of the last `K` samples of one stream (`K` a power of two, the
/// stream's slot count). One writer: the stream's producer.
pub struct StampBook<const K: usize> {
    /// `gen << 32 | seq`; 0 for an entry never written (a generation is never 0).
    meta: [AtomicU64; K],
    ts: [AtomicU64; K],
}

impl<const K: usize> StampBook<K> {
    pub const fn new() -> Self {
        assert!(K.is_power_of_two(), "a stamp book has a power-of-two number of entries");
        StampBook { meta: [const { AtomicU64::new(0) }; K], ts: [const { AtomicU64::new(0) }; K] }
    }

    /// Stamp sample `s.seq`, overwriting the entry of the sample `K` before it.
    /// Called before the sample is published, by the stream's one producer.
    pub fn record(&self, s: Stamp) {
        debug_assert!(s.gen != 0, "generation 0 is no generation");
        let i = s.seq as usize & (K - 1);
        // The entry is taken out first, so a reader that raced the overwrite
        // sees it changed and never pairs the old time with the new sequence.
        self.meta[i].store(0, Ordering::Relaxed);
        fence(Ordering::Release);
        self.ts[i].store(s.ts_ns, Ordering::Relaxed);
        self.meta[i].store((s.gen as u64) << 32 | s.seq as u64, Ordering::Release);
    }

    /// The stamp of sample `seq`; `None` when it was never stamped (dropped,
    /// or the stream is not stamped) or its entry now holds a newer sample.
    pub fn lookup(&self, seq: u32) -> Option<Stamp> {
        let i = seq as usize & (K - 1);
        let m1 = self.meta[i].load(Ordering::Acquire);
        // Canary: the entry's own sequence is not compared with the one asked.
        #[cfg(not(feature = "canary-stamp-no-seq-check"))]
        if m1 == 0 || m1 as u32 != seq {
            return None;
        }
        #[cfg(feature = "canary-stamp-no-seq-check")]
        if m1 == 0 {
            return None;
        }
        let ts_ns = self.ts[i].load(Ordering::Relaxed);
        fence(Ordering::Acquire);
        let m2 = self.meta[i].load(Ordering::Relaxed);
        (m1 == m2).then_some(Stamp { gen: (m1 >> 32) as u32, seq: m1 as u32, ts_ns })
    }
}

impl<const K: usize> Default for StampBook<K> {
    fn default() -> Self {
        Self::new()
    }
}
