// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A native 64-bit atomic word, or two atomic halves under a single-writer seqlock.

#![forbid(unsafe_code)]

use core::sync::atomic::{fence, AtomicU32, Ordering};

#[cfg(target_has_atomic = "64")]
pub type Atomic64 = core::sync::atomic::AtomicU64;
#[cfg(not(target_has_atomic = "64"))]
pub type Atomic64 = SeqCell;

/// The odd sequence admits one writer. A reader or writer must not interrupt
/// an active writer on the same CPU and spin waiting for it.
pub struct SeqCell {
    seq: AtomicU32,
    lo: AtomicU32,
    hi: AtomicU32,
}

impl SeqCell {
    pub const fn new(v: u64) -> Self {
        Self { seq: AtomicU32::new(0), lo: AtomicU32::new(v as u32), hi: AtomicU32::new((v >> 32) as u32) }
    }

    fn words(&self) -> u64 {
        self.lo.load(Ordering::Relaxed) as u64 | (self.hi.load(Ordering::Relaxed) as u64) << 32
    }

    pub fn load(&self, order: Ordering) -> u64 {
        assert!(!matches!(order, Ordering::Release | Ordering::AcqRel));
        let acquire = if order == Ordering::SeqCst { order } else { Ordering::Acquire };
        loop {
            let before = self.seq.load(acquire);
            if before & 1 == 0 {
                let v = self.words();
                fence(Ordering::Acquire);
                if self.seq.load(acquire) == before {
                    return v;
                }
            }
            core::hint::spin_loop();
        }
    }

    fn claim(&self, order: Ordering) -> u32 {
        let acquire = if order == Ordering::SeqCst { order } else { Ordering::Acquire };
        loop {
            let seq = self.seq.load(Ordering::Relaxed);
            if seq & 1 == 0 && self.seq.compare_exchange_weak(seq, seq.wrapping_add(1), acquire, Ordering::Relaxed).is_ok() {
                fence(Ordering::Release);
                return seq;
            }
            core::hint::spin_loop();
        }
    }

    fn publish(&self, seq: u32, v: u64, order: Ordering) {
        self.lo.store(v as u32, Ordering::Relaxed);
        self.hi.store((v >> 32) as u32, Ordering::Relaxed);
        let release = if order == Ordering::SeqCst { order } else { Ordering::Release };
        self.seq.store(seq.wrapping_add(2), release);
    }

    pub fn store(&self, v: u64, order: Ordering) {
        assert!(!matches!(order, Ordering::Acquire | Ordering::AcqRel));
        self.publish(self.claim(order), v, order);
    }

    pub fn fetch_add(&self, n: u64, order: Ordering) -> u64 {
        let seq = self.claim(order);
        let old = self.words();
        self.publish(seq, old.wrapping_add(n), order);
        old
    }
}
