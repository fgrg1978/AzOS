// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The drivers' event stream as the input server reads it. The page is the
//! drivers' to write, but the indices are not taken on trust: a fill above the
//! ring's capacity cannot come from a driver, so the consumer skips to the head
//! and counts the skip as a drop. That bounds one batch and keeps garbage slots
//! from being read as events.

use azos_input_wire::event::{FOCUS_BYTES, STREAM_CAP, STREAM_DROPS_OFFSET, STREAM_OFFSET};
use azos_rings::region::{RingStep, SharedMap, SharedWords, SpscRing, RING_HEAD, RING_TAIL};
use core::sync::atomic::{AtomicU32, Ordering};

pub struct Stream {
    /// The focus page the ring sits on.
    page: SharedWords<'static, FOCUS_BYTES>,
    pub ring: SpscRing<'static>,
    resyncs: u32,
}

impl Stream {
    /// `page` is the focus page. `None` when it is shorter than `FOCUS_BYTES`.
    pub fn new(page: SharedMap<'static>) -> Option<Self> {
        let ring = page.part(STREAM_OFFSET, SpscRing::bytes(STREAM_CAP))?;
        Some(Stream { page: page.words()?, ring: SpscRing::new(ring, STREAM_CAP)?, resyncs: 0 })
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
        self.page.word::<AtomicU32, STREAM_DROPS_OFFSET>().load(Ordering::Acquire).wrapping_add(self.resyncs)
    }

    fn resync(&mut self) {
        let head = self.ring.head().word::<AtomicU32, RING_HEAD>().load(Ordering::Acquire);
        self.ring.head().word::<AtomicU32, RING_TAIL>().store(head, Ordering::Release);
        self.resyncs = self.resyncs.wrapping_add(1);
    }
}
