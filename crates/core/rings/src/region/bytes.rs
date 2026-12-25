// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A full ring drops the newest item and still consumes `seq`. Advancing the consumer's tail would race the reader.
//! The consumer maps the region read-write, so the producer trusts nothing it loads from there.

use super::{
    ring_consumer_sleep, ring_init, ring_len, ring_pop_release, ring_pop_reserve,
    ring_producer_sleep, ring_push_publish, ring_word, RingSleep, RingStep, RING_CONS_WAIT,
    RING_HEAD, RING_PROD_WAIT, RING_SLOTS, RING_TAIL,
};
use core::sync::atomic::Ordering;

/// In the head's line. A consumer with only the mapping reads this.
pub const RING_DROPS: usize = 8;
pub const RING_WAKES: usize = 12;
pub const RING_GEOM_CAP: usize = 16;
pub const RING_GEOM_SLOT_BYTES: usize = 20;
pub const SLOT_HDR_BYTES: usize = 16;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlotInfo {
    pub len: u32,
    /// Consecutive unless an item was dropped.
    pub seq: u32,
    /// 0 means unknown.
    pub acq_ns: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct SpscBytes {
    pub base: usize,
    /// A power of two.
    pub cap: u32,
    /// Header included. A multiple of 8.
    pub slot_bytes: u32,
}

impl SpscBytes {
    pub const fn bytes(cap: u32, slot_bytes: u32) -> usize {
        RING_SLOTS + cap as usize * slot_bytes as usize
    }

    pub const fn payload_max(&self) -> usize { self.slot_bytes as usize - SLOT_HDR_BYTES }

    #[inline(always)]
    fn slot(&self, i: u32) -> usize {
        self.base + RING_SLOTS + ((i & (self.cap - 1)) as usize) * self.slot_bytes as usize
    }

    pub fn init(&self) {
        ring_init(self.base);
        for off in [RING_DROPS, RING_WAKES] {
            ring_word(self.base, off).store(0, Ordering::Relaxed);
        }
        ring_word(self.base, RING_GEOM_CAP).store(self.cap, Ordering::Relaxed);
        ring_word(self.base, RING_GEOM_SLOT_BYTES).store(self.slot_bytes, Ordering::Release);
    }

    pub fn len(&self) -> u32 { ring_len(self.base) }

    pub fn is_empty(&self) -> bool { self.len() == 0 }

    /// The consumer has nothing but the mapping.
    pub fn from_header(base: usize, mapped: usize) -> Option<SpscBytes> {
        if mapped < RING_SLOTS {
            return None;
        }
        let cap = ring_word(base, RING_GEOM_CAP).load(Ordering::Acquire);
        let slot_bytes = ring_word(base, RING_GEOM_SLOT_BYTES).load(Ordering::Acquire);
        let ok = cap.is_power_of_two()
            && slot_bytes % 8 == 0
            && slot_bytes as usize > SLOT_HDR_BYTES
            && (cap as u64) * (slot_bytes as u64) + RING_SLOTS as u64 <= mapped as u64;
        ok.then_some(SpscBytes { base, cap, slot_bytes })
    }

    pub fn wakes(&self) -> u32 { ring_word(self.base, RING_WAKES).load(Ordering::Relaxed) }

    pub fn drops(&self) -> u32 { ring_word(self.base, RING_DROPS).load(Ordering::Relaxed) }

    pub fn try_pop(&self, out: &mut [u8]) -> (RingStep, SlotInfo) {
        match self.peek(out) {
            Some((t, info)) => (self.release(t), info),
            None => (RingStep::Blocked, SlotInfo::default()),
        }
    }

    /// Give back the slot [`peek`](Self::peek) named.
    pub fn release(&self, t: u32) -> RingStep { ring_pop_release(self.base, t) }

    /// Copy the oldest item and leave it on the ring until [`release`](Self::release).
    pub fn peek(&self, out: &mut [u8]) -> Option<(u32, SlotInfo)> {
        let t = ring_pop_reserve(self.base)?;
        let s = self.slot(t);
        // SAFETY: slot `t` was published by the producer's Release on head
        // and is consumer-owned until the tail passes it.
        let info = unsafe {
            SlotInfo {
                len: core::ptr::read_volatile(s as *const u32),
                seq: core::ptr::read_volatile((s + 4) as *const u32),
                acq_ns: core::ptr::read_volatile((s + 8) as *const u64),
            }
        };
        let n = (info.len as usize).min(self.payload_max()).min(out.len());
        // SAFETY: `n` is within the slot's payload room and `out`.
        unsafe { core::ptr::copy_nonoverlapping((s + SLOT_HDR_BYTES) as *const u8, out.as_mut_ptr(), n) };
        Some((t, info))
    }

    pub fn consumer_sleep(&self) -> RingSleep { ring_consumer_sleep(self.base) }

    /// The consumer looks no more, whatever is on the ring: the push after this asks for the doorbell. What is on it already waits
    /// for that push.
    pub fn consumer_left(&self) {
        ring_word(self.base, RING_CONS_WAIT).store(1, Ordering::Release);
    }

    pub fn consumer_woke(&self) {
        ring_word(self.base, RING_CONS_WAIT).store(0, Ordering::Relaxed);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Publish {
    Done,
    /// The consumer may be asleep. Ring the doorbell on the head word.
    Wake,
    Dropped,
}

/// Head and counts live here. Nothing loaded from the region is used as an address.
#[derive(Debug)]
pub struct BytesProducer {
    ring: SpscBytes,
    head: u32,
    seq: u32,
    drops: u32,
    wakes: u32,
}

impl BytesProducer {
    pub fn new(ring: SpscBytes) -> Self {
        ring.init();
        BytesProducer { ring, head: 0, seq: 0, drops: 0, wakes: 0 }
    }

    /// The producer of a ring its consumer laid out. The header stays as the consumer wrote it, a wait it announced included,
    /// which [`new`](Self::new) would forget: that consumer would then sleep on what is pushed.
    pub fn attach(ring: SpscBytes) -> Self {
        let head = ring_word(ring.base, RING_HEAD).load(Ordering::Acquire);
        BytesProducer { ring, head, seq: 0, drops: 0, wakes: 0 }
    }

    pub fn ring(&self) -> &SpscBytes { &self.ring }

    /// Geometry, head and counts stay. A kernel producer keeps no address between pushes.
    pub fn rebase(&mut self, base: usize) { self.ring.base = base; }

    pub fn drops(&self) -> u32 { self.drops }

    pub fn wakes(&self) -> u32 { self.wakes }

    pub fn seq(&self) -> u32 { self.seq }

    pub fn push_with(&mut self, acq_ns: u64, fill: impl FnOnce(*mut u8, usize) -> usize) -> Publish {
        self.push_inner(acq_ns, fill, |_| {})
    }

    /// `before_publish` runs once the slot bytes are written, before the slot is visible. A drop does not call it.
    fn push_inner(
        &mut self,
        acq_ns: u64,
        fill: impl FnOnce(*mut u8, usize) -> usize,
        before_publish: impl FnOnce(u32),
    ) -> Publish {
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        // The tail is the consumer's word, and untrusted. Anything `cap` or
        // more ahead of this producer's head, a full ring or garbage, is full.
        let tail = ring_word(self.ring.base, RING_TAIL).load(Ordering::Acquire);
        if self.head.wrapping_sub(tail) >= self.ring.cap {
            self.drops = self.drops.wrapping_add(1);
            ring_word(self.ring.base, RING_DROPS).store(self.drops, Ordering::Relaxed);
            // Canary: a dropped item is stamped as if it had been published.
            #[cfg(feature = "canary-stamp-dropped")]
            before_publish(seq);
            return Publish::Dropped;
        }
        let s = self.ring.slot(self.head);
        let room = self.ring.payload_max();
        let len = fill((s + SLOT_HDR_BYTES) as *mut u8, room).min(room);
        // SAFETY: the slot lies inside the region (index masked by our own
        // `cap`, our own `slot_bytes`) and is producer-owned until the head
        // store below publishes it.
        unsafe {
            core::ptr::write_volatile(s as *mut u32, len as u32);
            core::ptr::write_volatile((s + 4) as *mut u32, seq);
            core::ptr::write_volatile((s + 8) as *mut u64, acq_ns);
        }
        before_publish(seq);
        let h = self.head;
        self.head = h.wrapping_add(1);
        match ring_push_publish(self.ring.base, h) {
            RingStep::DoneWake { .. } => {
                self.wakes = self.wakes.wrapping_add(1);
                ring_word(self.ring.base, RING_WAKES).store(self.wakes, Ordering::Relaxed);
                Publish::Wake
            }
            _ => Publish::Done,
        }
    }

    pub fn is_full(&self) -> bool {
        let tail = ring_word(self.ring.base, RING_TAIL).load(Ordering::Acquire);
        self.head.wrapping_sub(tail) >= self.ring.cap
    }

    pub fn producer_sleep(&self) -> RingSleep { ring_producer_sleep(self.ring.base, self.ring.cap) }

    pub fn producer_woke(&self) {
        ring_word(self.ring.base, RING_PROD_WAIT).store(0, Ordering::Relaxed);
    }

    pub fn push_parts(&mut self, acq_ns: u64, head: &[u8], body: &[u8]) -> Publish {
        self.push_with(acq_ns, |dst, room| {
            let a = head.len().min(room);
            let b = body.len().min(room - a);
            // SAFETY: `dst` has `room` bytes inside the slot, and `a + b` is at
            // most `room`.
            unsafe {
                core::ptr::copy_nonoverlapping(head.as_ptr(), dst, a);
                core::ptr::copy_nonoverlapping(body.as_ptr(), dst.add(a), b);
            }
            a + b
        })
    }

    /// Kernel time, before the slot is visible. `acq_ns` is not the stamp the effect gate trusts.
    #[cfg(feature = "stamp")]
    pub fn push_stamped<const K: usize>(
        &mut self,
        book: &crate::StampBook<K>,
        gen: u32,
        now_ns: u64,
        acq_ns: u64,
        src: &[u8],
    ) -> Publish {
        self.push_inner(
            acq_ns,
            |dst, room| {
                let n = src.len().min(room);
                // SAFETY: `dst` has `room` bytes inside the slot.
                unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst, n) };
                n
            },
            |seq| book.record(crate::Stamp { gen, seq, ts_ns: now_ns }),
        )
    }

    pub fn push(&mut self, acq_ns: u64, src: &[u8]) -> Publish {
        self.push_with(acq_ns, |dst, room| {
            let n = src.len().min(room);
            // SAFETY: `dst` has `room` bytes inside the slot.
            unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst, n) };
            n
        })
    }
}
