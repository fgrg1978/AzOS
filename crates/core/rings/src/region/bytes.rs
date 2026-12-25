// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A full ring drops the newest item and still consumes `seq`. Advancing the consumer's tail would race the reader.
//! The consumer maps the region read-write, so the producer trusts nothing it loads from there.

use super::{
    ring_consumer_sleep, ring_init, ring_len, ring_pop_release, ring_pop_reserve,
    lines, ring_producer_sleep, ring_push_publish, ring_word, RingCap, RingHead, RingSleep, RingStep, SharedMap, RING_CONS_WAIT,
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
pub struct SpscBytes<'m> {
    head: RingHead<'m>,
    cap: u32,
    slot_bytes: u32,
}

impl<'m> SpscBytes<'m> {
    pub const fn bytes(cap: u32, slot_bytes: u32) -> usize {
        RING_SLOTS + cap as usize * slot_bytes as usize
    }

    /// `cap` slots of `slot_bytes` each, slot header included, at the start of `map`. `None` unless `cap` is a power of two,
    /// `slot_bytes` a multiple of 8 with room for a payload, and all of it fits.
    #[inline(always)]
    pub const fn new(map: SharedMap<'m>, cap: u32, slot_bytes: u32) -> Option<Self> {
        match RingCap::new(cap) {
            Some(cap) => Self::with_cap(map, cap, slot_bytes),
            None => None,
        }
    }

    #[inline(always)]
    pub const fn with_cap(map: SharedMap<'m>, cap: RingCap, slot_bytes: u32) -> Option<Self> {
        if slot_bytes % 8 != 0 || slot_bytes as usize <= SLOT_HDR_BYTES {
            return None;
        }
        match lines(map, cap, slot_bytes as usize) {
            Some(head) => Some(SpscBytes { head, cap: cap.get(), slot_bytes }),
            None => None,
        }
    }

    pub const fn base(&self) -> usize { self.head.base() }

    pub const fn cap(&self) -> u32 { self.cap }

    /// Of one slot, header included.
    pub const fn slot_bytes(&self) -> u32 { self.slot_bytes }

    pub const fn payload_max(&self) -> usize { self.slot_bytes as usize - SLOT_HDR_BYTES }

    #[inline(always)]
    fn slot(&self, i: u32) -> usize {
        self.head.base() + RING_SLOTS + ((i & (self.cap - 1)) as usize) * self.slot_bytes as usize
    }

    pub fn init(&self) {
        ring_init(self.head);
        ring_word::<RING_DROPS>(self.head).store(0, Ordering::Relaxed);
        ring_word::<RING_WAKES>(self.head).store(0, Ordering::Relaxed);
        ring_word::<RING_GEOM_CAP>(self.head).store(self.cap, Ordering::Relaxed);
        ring_word::<RING_GEOM_SLOT_BYTES>(self.head).store(self.slot_bytes, Ordering::Release);
    }

    pub fn len(&self) -> u32 { ring_len(self.head) }

    pub fn is_empty(&self) -> bool { self.len() == 0 }

    /// The consumer has nothing but the mapping, and the other side wrote the header: read once, then held to [`new`](Self::new).
    pub fn from_header(map: SharedMap<'m>) -> Option<Self> {
        let head: RingHead<'m> = map.words()?;
        let cap = ring_word::<RING_GEOM_CAP>(head).load(Ordering::Acquire);
        let slot_bytes = ring_word::<RING_GEOM_SLOT_BYTES>(head).load(Ordering::Acquire);
        Self::new(map, cap, slot_bytes)
    }

    pub fn wakes(&self) -> u32 { ring_word::<RING_WAKES>(self.head).load(Ordering::Relaxed) }

    pub fn drops(&self) -> u32 { ring_word::<RING_DROPS>(self.head).load(Ordering::Relaxed) }

    pub fn try_pop(&self, out: &mut [u8]) -> (RingStep, SlotInfo) {
        match self.peek(out) {
            Some((t, info)) => (self.release(t), info),
            None => (RingStep::Blocked, SlotInfo::default()),
        }
    }

    /// Give back the slot [`peek`](Self::peek) named.
    pub fn release(&self, t: u32) -> RingStep { ring_pop_release(self.head, t) }

    /// Copy the oldest item and leave it on the ring until [`release`](Self::release).
    pub fn peek(&self, out: &mut [u8]) -> Option<(u32, SlotInfo)> {
        let t = ring_pop_reserve(self.head)?;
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

    pub fn consumer_sleep(&self) -> RingSleep { ring_consumer_sleep(self.head) }

    /// The consumer looks no more, whatever is on the ring: the push after this asks for the doorbell. What is on it already waits
    /// for that push.
    pub fn consumer_left(&self) {
        ring_word::<RING_CONS_WAIT>(self.head).store(1, Ordering::Release);
    }

    pub fn consumer_woke(&self) {
        ring_word::<RING_CONS_WAIT>(self.head).store(0, Ordering::Relaxed);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Publish {
    Done,
    /// The consumer may be asleep. Ring the doorbell on the head word.
    Wake,
    Dropped,
}

/// What a producer knows of its ring and never reads back from it: head, sequence and counts, and no address. A kernel producer
/// keeps this alone and names the ring at every push. Any ring will do for memory safety: a slot is masked by the ring's own `cap`.
#[derive(Debug, Default)]
pub struct ProducerState {
    head: u32,
    seq: u32,
    drops: u32,
    wakes: u32,
}

impl ProducerState {
    /// Lays `ring` out, empty.
    pub fn init(ring: &SpscBytes<'_>) -> Self {
        ring.init();
        Self::default()
    }

    fn is_full(&self, ring: &SpscBytes<'_>) -> bool {
        // The tail is the consumer's word, and untrusted. Anything `cap` or
        // more ahead of this producer's head, a full ring or garbage, is full.
        self.head.wrapping_sub(ring_word::<RING_TAIL>(ring.head).load(Ordering::Acquire)) >= ring.cap
    }

    /// `before_publish` runs once the slot bytes are written, before the slot is visible. A drop does not call it.
    fn push_inner(
        &mut self,
        ring: &SpscBytes<'_>,
        acq_ns: u64,
        fill: impl FnOnce(*mut u8, usize) -> usize,
        before_publish: impl FnOnce(u32),
    ) -> Publish {
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        if self.is_full(ring) {
            self.drops = self.drops.wrapping_add(1);
            ring_word::<RING_DROPS>(ring.head).store(self.drops, Ordering::Relaxed);
            // Canary: a dropped item is stamped as if it had been published.
            #[cfg(feature = "canary-stamp-dropped")]
            before_publish(seq);
            return Publish::Dropped;
        }
        let s = ring.slot(self.head);
        let room = ring.payload_max();
        let len = fill((s + SLOT_HDR_BYTES) as *mut u8, room).min(room);
        // SAFETY: the slot lies inside the ring's map (`with_cap`; the index is
        // masked) and is producer-owned until the head store below publishes it.
        unsafe {
            core::ptr::write_volatile(s as *mut u32, len as u32);
            core::ptr::write_volatile((s + 4) as *mut u32, seq);
            core::ptr::write_volatile((s + 8) as *mut u64, acq_ns);
        }
        before_publish(seq);
        let h = self.head;
        self.head = h.wrapping_add(1);
        match ring_push_publish(ring.head, h) {
            RingStep::DoneWake { .. } => {
                self.wakes = self.wakes.wrapping_add(1);
                ring_word::<RING_WAKES>(ring.head).store(self.wakes, Ordering::Relaxed);
                Publish::Wake
            }
            _ => Publish::Done,
        }
    }

    /// `head`, then `body`, cut to a slot.
    #[inline(always)]
    fn push_copied(&mut self, ring: &SpscBytes<'_>, acq_ns: u64, head: &[u8], body: &[u8], before_publish: impl FnOnce(u32)) -> Publish {
        let fill = |dst: *mut u8, room: usize| {
            let a = head.len().min(room);
            let b = body.len().min(room - a);
            // SAFETY: `push_inner` gives `room` bytes inside the slot, and `a + b` is at most `room`.
            unsafe {
                core::ptr::copy_nonoverlapping(head.as_ptr(), dst, a);
                core::ptr::copy_nonoverlapping(body.as_ptr(), dst.add(a), b);
            }
            a + b
        };
        self.push_inner(ring, acq_ns, fill, before_publish)
    }

    pub fn push_parts(&mut self, ring: &SpscBytes<'_>, acq_ns: u64, head: &[u8], body: &[u8]) -> Publish {
        self.push_copied(ring, acq_ns, head, body, |_| {})
    }
}

/// A producer and the ring it fills.
#[derive(Debug)]
pub struct BytesProducer<'m> {
    ring: SpscBytes<'m>,
    own: ProducerState,
}

impl<'m> BytesProducer<'m> {
    pub fn new(ring: SpscBytes<'m>) -> Self {
        BytesProducer { own: ProducerState::init(&ring), ring }
    }

    /// The producer of a ring its consumer laid out. The header stays as the consumer wrote it, a wait it announced included,
    /// which [`new`](Self::new) would forget: that consumer would then sleep on what is pushed.
    pub fn attach(ring: SpscBytes<'m>) -> Self {
        let head = ring_word::<RING_HEAD>(ring.head).load(Ordering::Acquire);
        BytesProducer { ring, own: ProducerState { head, ..ProducerState::default() } }
    }

    pub fn ring(&self) -> &SpscBytes<'m> { &self.ring }

    pub fn drops(&self) -> u32 { self.own.drops }

    pub fn wakes(&self) -> u32 { self.own.wakes }

    pub fn seq(&self) -> u32 { self.own.seq }

    pub fn push_with(&mut self, acq_ns: u64, fill: impl FnOnce(*mut u8, usize) -> usize) -> Publish {
        self.own.push_inner(&self.ring, acq_ns, fill, |_| {})
    }

    pub fn is_full(&self) -> bool { self.own.is_full(&self.ring) }

    pub fn producer_sleep(&self) -> RingSleep { ring_producer_sleep(self.ring.head, self.ring.cap) }

    pub fn producer_woke(&self) {
        ring_word::<RING_PROD_WAIT>(self.ring.head).store(0, Ordering::Relaxed);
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
        self.own.push_copied(&self.ring, acq_ns, src, &[], |seq| book.record(crate::Stamp { gen, seq, ts_ns: now_ns }))
    }

    pub fn push_parts(&mut self, acq_ns: u64, head: &[u8], body: &[u8]) -> Publish {
        self.own.push_parts(&self.ring, acq_ns, head, body)
    }

    pub fn push(&mut self, acq_ns: u64, src: &[u8]) -> Publish {
        self.own.push_copied(&self.ring, acq_ns, src, &[], |_| {})
    }
}
