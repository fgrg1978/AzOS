// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Fixed-size slots with a variable-length payload (SHMRING). The kernel
//! publishes camera frames and LiDAR scans through this form.
//!
//! The header is [`super::SpscRing`]'s: head, tail and the two wait flags,
//! each on its own line. The head's line also holds [`RING_DROPS`],
//! [`RING_WAKES`] and the geometry ([`RING_GEOM_CAP`], [`RING_GEOM_SLOT_BYTES`])
//! a consumer rebuilds its view from. Slot `i` starts at
//! `RING_SLOTS + (i & (cap - 1)) * slot_bytes`. It begins with a [`SlotInfo`]
//! ([`SLOT_HDR_BYTES`]: `len` u32, `seq` u32, `acq_ns` u64, stored as the
//! machine stores them) and then `len` payload bytes.
//!
//! The producer does not block and does not wait for the consumer. A push
//! into a full ring is refused, counted in [`RING_DROPS`], and still consumes
//! `seq`, so the consumer sees the gap. Dropping the oldest instead would
//! mean the producer advances the consumer's tail. That races a consumer
//! reading the same slot, and it needs a lock or a CAS on the consumer's
//! index, which would let the consumer make the producer retry. This ring
//! exists so that does not happen. A consumer that drains in batches sees
//! the newest data on its next drain.
//!
//! The consumer maps the region read-write, because it stores its tail and
//! its wait flag. The producer treats every word the consumer can write as
//! untrusted, so a hostile or broken consumer can only damage its own stream.
//! The head lives in [`BytesProducer`] and is only stored to the shared word,
//! never loaded back. The tail is a number. `head - tail` (wrapping) at or
//! above `cap` means full, whatever produced it, so a garbage tail makes the
//! producer drop and never write outside a slot. Every slot address is
//! `RING_SLOTS + (index & (cap - 1)) * slot_bytes`, with `cap` and
//! `slot_bytes` held by the producer, so it falls inside the region, and a
//! payload is clamped to the slot. Nothing the producer reads from the region
//! is used as an address, a length or a count for memory outside it.
//!
//! Holding the stream's `Cap<Shm>` is the authority to read it. There is no
//! per-frame capability check. `Sensor` checks its endpoint on every call.
//! Here the check happens when the capability is granted.

use super::{
    ring_consumer_sleep, ring_init, ring_len, ring_pop_release, ring_pop_reserve,
    ring_producer_sleep, ring_push_publish, ring_word, RingSleep, RingStep, RING_CONS_WAIT,
    RING_PROD_WAIT, RING_SLOTS, RING_TAIL,
};
use core::sync::atomic::Ordering;

/// Items refused because the ring was full. A `u32` in the head's line, written
/// by the producer.
pub const RING_DROPS: usize = 8;
/// Doorbells the producer has asked for. A `u32` on the head's line. A
/// consumer reads it to see which wakes were suppressed.
pub const RING_WAKES: usize = 12;
/// Slot count, written by [`BytesProducer::new`] so a consumer that only has
/// the mapping can build its view ([`SpscBytes::from_header`]).
pub const RING_GEOM_CAP: usize = 16;
/// Bytes per slot, header included. Paired with [`RING_GEOM_CAP`].
pub const RING_GEOM_SLOT_BYTES: usize = 20;
/// [`SlotInfo`] occupies this many bytes at the front of every slot.
pub const SLOT_HDR_BYTES: usize = 16;

/// What the producer writes in front of one slot's payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlotInfo {
    /// Payload bytes written. Never more than the slot's payload room.
    pub len: u32,
    /// Producer sequence. Consecutive unless an item was dropped.
    pub seq: u32,
    /// When the producer acquired the item, on its own clock. 0 means unknown.
    pub acq_ns: u64,
}

/// One byte-slot ring at `base`. The mapping is at least [`SpscBytes::bytes`]
/// long and 64-byte aligned.
#[derive(Clone, Copy, Debug)]
pub struct SpscBytes {
    pub base: usize,
    /// Slot count. A power of two.
    pub cap: u32,
    /// Bytes per slot, header included. A multiple of 8.
    pub slot_bytes: u32,
}

impl SpscBytes {
    /// Header plus `cap` slots of `slot_bytes` each.
    pub const fn bytes(cap: u32, slot_bytes: u32) -> usize {
        RING_SLOTS + cap as usize * slot_bytes as usize
    }

    pub const fn payload_max(&self) -> usize { self.slot_bytes as usize - SLOT_HDR_BYTES }

    #[inline(always)]
    fn slot(&self, i: u32) -> usize {
        self.base + RING_SLOTS + ((i & (self.cap - 1)) as usize) * self.slot_bytes as usize
    }

    /// Zero the header, including the drop and wake counts, and store the
    /// geometry at [`RING_GEOM_CAP`].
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

    /// The ring a producer described in the header at `base`, when it fits in
    /// `mapped` bytes. `cap` must be a power of two, and a slot must be a
    /// multiple of 8 and larger than its header. The consumer needs nothing
    /// but the mapping.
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

    /// Copy the oldest payload into `out`, cut to `out`'s length, and release
    /// the slot. [`RingStep::Blocked`] when the ring is empty.
    pub fn try_pop(&self, out: &mut [u8]) -> (RingStep, SlotInfo) {
        let Some(t) = ring_pop_reserve(self.base) else { return (RingStep::Blocked, SlotInfo::default()) };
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
        (ring_pop_release(self.base, t), info)
    }

    /// Empty. Set the wait flag, re-read the head, then sleep or retry.
    pub fn consumer_sleep(&self) -> RingSleep { ring_consumer_sleep(self.base) }

    /// Clear the consumer flag after its wait returns.
    pub fn consumer_woke(&self) {
        ring_word(self.base, RING_CONS_WAIT).store(0, Ordering::Relaxed);
    }
}

/// What [`BytesProducer::push_with`] did with one item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Publish {
    /// Published. The consumer is not asleep.
    Done,
    /// Published, and the consumer said it may be asleep. Ring the doorbell
    /// on the head word ([`super::RING_HEAD`], offset 0).
    Wake,
    /// The ring was full. The newest item was dropped and counted.
    Dropped,
}

/// Producing side of a [`SpscBytes`] ring. Head, sequence and drop count live
/// here. Nothing loaded from the shared region is used as an address.
#[derive(Debug)]
pub struct BytesProducer {
    ring: SpscBytes,
    head: u32,
    seq: u32,
    drops: u32,
    wakes: u32,
}

impl BytesProducer {
    /// Take `ring` over and reset it. Header zeroed, head and counts at 0.
    pub fn new(ring: SpscBytes) -> Self {
        ring.init();
        BytesProducer { ring, head: 0, seq: 0, drops: 0, wakes: 0 }
    }

    pub fn ring(&self) -> &SpscBytes { &self.ring }

    /// Point at the mapping the region has for this step. Geometry, head and
    /// counts stay. A kernel producer keeps no address between pushes. It asks
    /// the region table each time, so a region freed in between is a refused
    /// step and not a stray write.
    pub fn rebase(&mut self, base: usize) { self.ring.base = base; }

    /// Drops this producer has counted. The same value is stored at [`RING_DROPS`].
    pub fn drops(&self) -> u32 { self.drops }

    /// Times [`Publish::Wake`] has been returned.
    pub fn wakes(&self) -> u32 { self.wakes }

    /// Items published or dropped. The next `seq` a push will use.
    pub fn seq(&self) -> u32 { self.seq }

    /// Publish one item. `fill(dst, room)` writes at most `room` payload bytes
    /// at `dst`, inside the slot, and returns how many it wrote. Does not
    /// block. A full ring drops the item ([`Publish::Dropped`]) and does not
    /// call `fill`.
    pub fn push_with(&mut self, acq_ns: u64, fill: impl FnOnce(*mut u8, usize) -> usize) -> Publish {
        self.push_inner(acq_ns, fill, |_| {})
    }

    /// [`BytesProducer::push_with`], plus `before_publish(seq)` after the slot
    /// is written and before it is visible. A drop does not call it.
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

    /// Full, from this producer's head and the consumer's tail. A producer
    /// that is allowed to wait (ring 3, not the kernel) checks this and sleeps
    /// ([`BytesProducer::producer_sleep`]) instead of pushing into a drop.
    pub fn is_full(&self) -> bool {
        let tail = ring_word(self.ring.base, RING_TAIL).load(Ordering::Acquire);
        self.head.wrapping_sub(tail) >= self.ring.cap
    }

    /// Full, and this producer is about to sleep. Set the flag, re-read the
    /// tail, then sleep on that word or retry. The consumer's pop answers
    /// `RingStep::DoneWake` on the tail.
    pub fn producer_sleep(&self) -> RingSleep { ring_producer_sleep(self.ring.base, self.ring.cap) }

    /// Clear the producer flag after its wait returns.
    pub fn producer_woke(&self) {
        ring_word(self.ring.base, RING_PROD_WAIT).store(0, Ordering::Relaxed);
    }

    /// Copy `head` then `body` into one slot, cut to the slot. A descriptor
    /// and the frame behind it, with no staging buffer for the pair.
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

    /// [`BytesProducer::push`] that also records the sample in `book` with
    /// device generation `gen` and kernel time `now_ns`, before the slot is
    /// published. That is the kernel's stamp. The producer's `acq_ns` is not
    /// (Kconfig `EFFECT_FRESHNESS`). A dropped item is not stamped.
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

    /// Copy `src` into one slot, cut to the slot.
    pub fn push(&mut self, acq_ns: u64, src: &[u8]) -> Publish {
        self.push_with(acq_ns, |dst, room| {
            let n = src.len().min(room);
            // SAFETY: `dst` has `room` bytes inside the slot.
            unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst, n) };
            n
        })
    }
}
