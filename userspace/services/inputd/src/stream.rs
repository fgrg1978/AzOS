// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The drivers' event stream as the input server reads it. The page is the
//! drivers' to write, but the indices are not taken on trust: a fill above the
//! ring's capacity cannot come from a driver, so the consumer skips to the head
//! and counts the skip as a drop. That bounds one batch and keeps garbage slots
//! from being read as events.

use azos_input_wire::event::{STREAM_CAP, STREAM_DROPS_OFFSET, STREAM_OFFSET};
use azos_rings::region::{atomic_at, RingStep, SpscRing, RING_HEAD, RING_TAIL};
use core::sync::atomic::{AtomicU32, Ordering};

pub struct Stream {
    /// The focus page the ring sits on.
    page: usize,
    pub ring: SpscRing,
    resyncs: u32,
}

impl Stream {
    /// `page` is the mapped focus page, at least `FOCUS_BYTES` long.
    pub fn new(page: usize) -> Self {
        Stream { page, ring: SpscRing { base: page + STREAM_OFFSET, cap: STREAM_CAP }, resyncs: 0 }
    }

    pub fn pop(&mut self) -> Option<u64> {
        if self.ring.len() > STREAM_CAP {
            self.resync();
            return None;
        }
        match self.ring.try_pop() {
            (RingStep::Blocked, _) => None,
            (_, w) => Some(w),
        }
    }

    /// Events lost since the start, from the drivers' count and from skips; wraps.
    pub fn drops(&self) -> u32 {
        atomic_at::<AtomicU32>(self.page, STREAM_DROPS_OFFSET).load(Ordering::Acquire).wrapping_add(self.resyncs)
    }

    fn resync(&mut self) {
        let head = atomic_at::<AtomicU32>(self.ring.base, RING_HEAD).load(Ordering::Acquire);
        atomic_at::<AtomicU32>(self.ring.base, RING_TAIL).store(head, Ordering::Release);
        self.resyncs = self.resyncs.wrapping_add(1);
    }
}
