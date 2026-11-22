// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's stamp on a published sample (Kconfig `EFFECT_FRESHNESS`).
//!
//! The consumer maps the stream read-write, because it stores the tail, so a
//! slot can be forged. The stamp the effect gate trusts lives in a [`StampBook`]
//! only the kernel holds, one entry per stream slot, written by that stream's
//! one producer before the slot is published. The slot header does not carry
//! it. A consumer names a sample by stream and `seq`, not by a stamp it copied.
//!
//! `ts_ns` is the monotonic clock in nanoseconds. `0` means the clock was not
//! running, and that sample does not age.

use core::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};

/// Generation, sequence and monotonic time of one published sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    /// Device generation at the write. Never 0. It moves when the device is
    /// re-initialised, so an older generation is a sensor that has been reset.
    pub gen: u32,
    pub seq: u32,
    /// Monotonic time at the write, or `0` if the clock was not running.
    pub ts_ns: u64,
}

/// One device's generation. Starts at 1. A rebind, reset or driver restart
/// advances it, and the counter skips 0.
pub struct GenCounter(AtomicU32);

impl GenCounter {
    pub const fn new() -> Self {
        Self::at(1)
    }

    /// Start at `gen`. A 0 is stored as 1.
    pub const fn at(gen: u32) -> Self {
        GenCounter(AtomicU32::new(if gen == 0 { 1 } else { gen }))
    }

    pub fn current(&self) -> u32 {
        self.0.load(Ordering::Acquire)
    }

    /// Advance for a re-init. Returns the generation just stored.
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

/// The last `K` stamps of one stream. `K` is a power of two, the stream's
/// slot count. The stream's producer is the only writer.
pub struct StampBook<const K: usize> {
    /// `gen` in the high half, `seq` in the low. 0 means never written.
    /// A real generation is never 0, so an empty entry cannot look live.
    meta: [AtomicU64; K],
    ts: [AtomicU64; K],
}

impl<const K: usize> StampBook<K> {
    pub const fn new() -> Self {
        assert!(K.is_power_of_two(), "a stamp book has a power-of-two number of entries");
        StampBook { meta: [const { AtomicU64::new(0) }; K], ts: [const { AtomicU64::new(0) }; K] }
    }

    /// Record `s` under `s.seq`, replacing the sample `K` back.
    /// The producer calls this before it publishes the slot.
    pub fn record(&self, s: Stamp) {
        debug_assert!(s.gen != 0, "generation 0 is no generation");
        let i = s.seq as usize & (K - 1);
        // Clear the entry before writing the new time. A reader that races the
        // overwrite sees the hole and will not pair the old time with the new sequence.
        self.meta[i].store(0, Ordering::Relaxed);
        fence(Ordering::Release);
        self.ts[i].store(s.ts_ns, Ordering::Relaxed);
        self.meta[i].store((s.gen as u64) << 32 | s.seq as u64, Ordering::Release);
    }

    /// Stamp for `seq`. `None` if it was never stamped, the stream is not
    /// stamped, or a newer sample owns the entry.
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
