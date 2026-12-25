// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The doorbell rings only when the other side said it may be asleep. No `ecall` here. Each decision is pure.
//! Indices are free-running `u32`s, so `head - tail` (wrapping) is the fill. Capacity is a power of two no larger than 2^31.
// Ring 3 closes a lost wakeup with Dekker: the sleeper stores its flag, fences, and re-reads the index; the waker stores the index, fences, and reads the flag.
// `SYS_FUTEX_WAIT` compares the index with the value last seen, under the same lock as `SYS_FUTEX_WAKE`, so a wake that raced the flag returns at once.

use core::sync::atomic::AtomicU32;

/// Header fields, one per 64-byte line, so the two sides do not false-share.
pub const RING_HEAD: usize = 0;
pub const RING_TAIL: usize = 64;
pub const RING_CONS_WAIT: usize = 128;
pub const RING_PROD_WAIT: usize = 192;
pub const RING_SLOTS: usize = 256;

/// A ring of `u64` slots. Only [`SpscRing::new`] makes one, from mapped memory.
#[derive(Clone, Copy, Debug)]
pub struct SpscRing<'m> {
    head: RingHead<'m>,
    cap: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RingStep {
    Done,
    /// `addr` is the index word for `SYS_FUTEX_WAKE`.
    DoneWake { addr: usize },
    Blocked,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RingSleep {
    Retry,
    Wait { addr: usize, expected: u32 },
}

// The caller copies the slot between reserve and publish. One handshake covers every slot width.

/// The slots of a ring, a power of two. A holder that finds its memory again for every call keeps this, and what it makes the
/// ring from is then only compared in length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingCap(u32);

impl RingCap {
    #[inline(always)]
    pub const fn new(slots: u32) -> Option<RingCap> {
        if slots.is_power_of_two() { Some(RingCap(slots)) } else { None }
    }

    /// The most slots of `slot_bytes` that fit in `len` bytes behind the header, `None` below two.
    pub const fn largest(len: usize, slot_bytes: usize) -> Option<RingCap> {
        let Some(data) = len.checked_sub(RING_SLOTS) else { return None };
        let room = data / slot_bytes;
        if room < 2 {
            return None;
        }
        let shift = usize::BITS - 1 - room.leading_zeros();
        Some(RingCap(1 << if shift < 31 { shift } else { 31 }))
    }

    #[inline(always)]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// The header lines of a ring of `cap` slots of `slot_bytes` at the start of `map`. `None` when it does not fit, header included.
#[inline(always)]
const fn lines<'m>(map: SharedMap<'m>, cap: RingCap, slot_bytes: usize) -> Option<RingHead<'m>> {
    let Some(data) = (cap.0 as usize).checked_mul(slot_bytes) else { return None };
    match data.checked_add(RING_SLOTS) {
        Some(end) if end <= map.len() => map.words(),
        _ => None,
    }
}

#[inline(always)]
pub(crate) fn ring_word<'m, const OFF: usize>(h: RingHead<'m>) -> &'m AtomicU32 {
    h.word::<AtomicU32, OFF>()
}

pub(crate) fn ring_init(ring: RingHead<'_>) {
    use core::sync::atomic::Ordering::Relaxed;
    ring_word::<RING_HEAD>(ring).store(0, Relaxed);
    ring_word::<RING_TAIL>(ring).store(0, Relaxed);
    ring_word::<RING_CONS_WAIT>(ring).store(0, Relaxed);
    ring_word::<RING_PROD_WAIT>(ring).store(0, Relaxed);
}

/// Withdraw the sleep announced at `OFF`.
pub(crate) fn ring_woke<const OFF: usize>(ring: RingHead<'_>) {
    ring_word::<OFF>(ring).store(0, core::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn ring_len(ring: RingHead<'_>) -> u32 {
    use core::sync::atomic::Ordering::Acquire;
    ring_word::<RING_HEAD>(ring).load(Acquire).wrapping_sub(ring_word::<RING_TAIL>(ring).load(Acquire))
}

#[inline(always)]
pub(crate) fn ring_push_reserve(ring: RingHead<'_>, cap: u32) -> Option<u32> {
    use core::sync::atomic::Ordering::*;
    let h = ring_word::<RING_HEAD>(ring).load(Relaxed);
    let t = ring_word::<RING_TAIL>(ring).load(Acquire);
    if h.wrapping_sub(t) >= cap { None } else { Some(h) }
}

#[inline(always)]
pub(crate) fn ring_push_publish(ring: RingHead<'_>, h: u32) -> RingStep {
    ring_push_publish_n(ring, h, 1)
}

#[inline(always)]
pub(crate) fn ring_push_publish_n(ring: RingHead<'_>, h: u32, n: u32) -> RingStep {
    use core::sync::atomic::{fence, Ordering::*};
    ring_word::<RING_HEAD>(ring).store(h.wrapping_add(n), Release);
    // Dekker: the head store above happens before the flag load below.
    fence(SeqCst);
    // Swap, not store. A late `store(0)` clears the flag of the next sleep, and that sleeper misses every wake until it times out.
    // Load first, so the common case (nobody asleep) skips the read-modify-write.
    let f = ring_word::<RING_CONS_WAIT>(ring);
    if f.load(Relaxed) != 0 && f.swap(0, AcqRel) != 0 {
        return RingStep::DoneWake { addr: ring.base() + RING_HEAD };
    }
    RingStep::Done
}

#[inline(always)]
pub(crate) fn ring_pop_reserve(ring: RingHead<'_>) -> Option<u32> {
    use core::sync::atomic::Ordering::*;
    let t = ring_word::<RING_TAIL>(ring).load(Relaxed);
    // Acquire pairs with the producer's Release on head, so slot `t` is complete before it is read.
    let h = ring_word::<RING_HEAD>(ring).load(Acquire);
    if h == t { None } else { Some(t) }
}

// No producer-flag check: a polling producer never announces a sleep.
#[inline(always)]
pub(crate) fn ring_pop_commit(ring: RingHead<'_>, t: u32) {
    ring_pop_commit_n(ring, t, 1)
}

#[inline(always)]
pub(crate) fn ring_pop_commit_n(ring: RingHead<'_>, t: u32, n: u32) {
    use core::sync::atomic::Ordering::Release;
    ring_word::<RING_TAIL>(ring).store(t.wrapping_add(n), Release);
}

#[inline(always)]
pub(crate) fn ring_pop_release(ring: RingHead<'_>, t: u32) -> RingStep {
    ring_pop_release_n(ring, t, 1)
}

#[inline(always)]
pub(crate) fn ring_pop_release_n(ring: RingHead<'_>, t: u32, n: u32) -> RingStep {
    use core::sync::atomic::{fence, Ordering::*};
    ring_pop_commit_n(ring, t, n);
    fence(SeqCst);
    let f = ring_word::<RING_PROD_WAIT>(ring);
    if f.load(Relaxed) != 0 && f.swap(0, AcqRel) != 0 {
        return RingStep::DoneWake { addr: ring.base() + RING_TAIL };
    }
    RingStep::Done
}

pub(crate) fn ring_consumer_sleep(ring: RingHead<'_>) -> RingSleep {
    use core::sync::atomic::{fence, Ordering::*};
    let t = ring_word::<RING_TAIL>(ring).load(Relaxed);
    ring_word::<RING_CONS_WAIT>(ring).store(1, Relaxed);
    fence(SeqCst);
    let h = ring_word::<RING_HEAD>(ring).load(Acquire);
    if h != t {
        ring_word::<RING_CONS_WAIT>(ring).store(0, Relaxed);
        return RingSleep::Retry;
    }
    RingSleep::Wait { addr: ring.base() + RING_HEAD, expected: h }
}

pub(crate) fn ring_producer_sleep(ring: RingHead<'_>, cap: u32) -> RingSleep {
    use core::sync::atomic::{fence, Ordering::*};
    let h = ring_word::<RING_HEAD>(ring).load(Relaxed);
    ring_word::<RING_PROD_WAIT>(ring).store(1, Relaxed);
    fence(SeqCst);
    let t = ring_word::<RING_TAIL>(ring).load(Acquire);
    if h.wrapping_sub(t) < cap {
        ring_word::<RING_PROD_WAIT>(ring).store(0, Relaxed);
        return RingSleep::Retry;
    }
    RingSleep::Wait { addr: ring.base() + RING_TAIL, expected: t }
}

impl<'m> SpscRing<'m> {
    pub const fn bytes(cap: u32) -> usize { RING_SLOTS + cap as usize * 8 }

    /// `cap` slots at the start of `map`. `None` unless `cap` is a power of two and [`bytes`](Self::bytes)`(cap)` fit.
    #[inline(always)]
    pub const fn new(map: SharedMap<'m>, cap: u32) -> Option<Self> {
        let Some(slots) = RingCap::new(cap) else { return None };
        match lines(map, slots, 8) {
            Some(head) => Some(SpscRing { head, cap }),
            None => None,
        }
    }

    pub const fn base(&self) -> usize { self.head.base() }

    pub const fn cap(&self) -> u32 { self.cap }

    /// The header lines, for the words a layout keeps in their spare room.
    pub const fn head(&self) -> RingHead<'m> { self.head }

    #[inline(always)]
    fn slot(&self, i: u32) -> *mut u64 {
        (self.head.base() + RING_SLOTS + ((i & (self.cap - 1)) as usize) * 8) as *mut u64
    }

    /// Once, by the side that creates the region, before the other side maps it.
    pub fn init(&self) { ring_init(self.head) }

    /// Either index can move before the caller uses the number.
    pub fn len(&self) -> u32 { ring_len(self.head) }

    #[inline(always)]
    pub fn try_push(&self, v: u64) -> RingStep {
        let Some(h) = ring_push_reserve(self.head, self.cap) else { return RingStep::Blocked };
        // SAFETY: slot `h` is producer-owned until `head` passes it.
        unsafe { core::ptr::write_volatile(self.slot(h), v) };
        ring_push_publish(self.head, h)
    }

    #[inline(always)]
    pub fn try_pop(&self) -> (RingStep, u64) {
        let Some(t) = ring_pop_reserve(self.head) else { return (RingStep::Blocked, 0) };
        // SAFETY: slot `t` was published by the producer's Release on head.
        let v = unsafe { core::ptr::read_volatile(self.slot(t)) };
        (ring_pop_release(self.head, t), v)
    }

    pub fn consumer_sleep(&self) -> RingSleep { ring_consumer_sleep(self.head) }

    pub fn producer_sleep(&self) -> RingSleep { ring_producer_sleep(self.head, self.cap) }

    /// The consumer is already up. Clear the flag so a later publish does not wake it.
    pub fn consumer_woke(&self) {
        ring_woke::<RING_CONS_WAIT>(self.head);
    }

    pub fn producer_woke(&self) {
        ring_woke::<RING_PROD_WAIT>(self.head);
    }
}

/// `W`-word slots, copied as aligned words. A 64-byte driver request is `SpscSlots<8>`.
#[derive(Clone, Copy, Debug)]
pub struct SpscSlots<'m, const W: usize> {
    head: RingHead<'m>,
    cap: u32,
}

impl<'m, const W: usize> SpscSlots<'m, W> {
    pub const fn bytes(cap: u32) -> usize { RING_SLOTS + cap as usize * W * 8 }

    /// As [`SpscRing::new`].
    #[inline(always)]
    pub const fn new(map: SharedMap<'m>, cap: u32) -> Option<Self> {
        match RingCap::new(cap) {
            Some(cap) => Self::with_cap(map, cap),
            None => None,
        }
    }

    /// `None` unless [`bytes`](Self::bytes) of `cap` fit.
    #[inline(always)]
    pub const fn with_cap(map: SharedMap<'m>, cap: RingCap) -> Option<Self> {
        match lines(map, cap, W * 8) {
            Some(head) => Some(SpscSlots { head, cap: cap.0 }),
            None => None,
        }
    }

    pub const fn base(&self) -> usize { self.head.base() }

    pub const fn cap(&self) -> u32 { self.cap }

    #[inline(always)]
    fn slot(&self, i: u32) -> *mut [u64; W] {
        (self.head.base() + RING_SLOTS + ((i & (self.cap - 1)) as usize) * W * 8) as *mut [u64; W]
    }

    pub fn init(&self) { ring_init(self.head) }

    pub fn len(&self) -> u32 { ring_len(self.head) }

    #[inline(always)]
    pub fn try_push(&self, item: &[u64; W]) -> RingStep {
        let Some(h) = ring_push_reserve(self.head, self.cap) else { return RingStep::Blocked };
        // SAFETY: slot `h` is producer-owned until `head` passes it. The Release in `ring_push_publish` orders this copy before that store.
        // Word by word: a volatile store of a whole array can lower to a byte-wise `memcpy`.
        let s = self.slot(h) as *mut u64;
        for (i, w) in item.iter().enumerate() {
            unsafe { core::ptr::write_volatile(s.add(i), *w) };
        }
        ring_push_publish(self.head, h)
    }

    #[inline(always)]
    pub fn try_pop(&self, out: &mut [u64; W]) -> RingStep {
        let Some(t) = ring_pop_reserve(self.head) else { return RingStep::Blocked };
        // SAFETY: slot `t` was published by the producer's Release on head.
        let s = self.slot(t) as *const u64;
        for (i, w) in out.iter_mut().enumerate() {
            *w = unsafe { core::ptr::read_volatile(s.add(i)) };
        }
        ring_pop_release(self.head, t)
    }

    pub fn consumer_sleep(&self) -> RingSleep { ring_consumer_sleep(self.head) }

    pub fn producer_sleep(&self) -> RingSleep { ring_producer_sleep(self.head, self.cap) }

    pub fn consumer_woke(&self) {
        ring_woke::<RING_CONS_WAIT>(self.head);
    }

    pub fn producer_woke(&self) {
        ring_woke::<RING_PROD_WAIT>(self.head);
    }
}

mod bytes;
pub use bytes::*;

mod map;
pub use map::*;

mod stream;
pub use stream::*;

mod merge;
pub mod record;
mod slot;
pub mod trace;
mod trace_slot;
