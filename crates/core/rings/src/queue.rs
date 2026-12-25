// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The fields sit where a region ring's fields sit, and every index and wake decision is the region's. A Dekker change lands there and both forms follow.

use crate::region::{
    ring_consumer_sleep, ring_len, ring_pop_commit, ring_pop_reserve, ring_push_publish, ring_push_reserve,
    ring_woke, RingHead, RingSleep, RingStep, RING_CONS_WAIT, RING_HEAD, RING_PROD_WAIT, RING_SLOTS, RING_TAIL,
};
use crate::{Doorbell, Pad, CLAIM_CONSUMER, CLAIM_PRODUCER};
use core::cell::UnsafeCell;
use core::mem::{offset_of, MaybeUninit};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Full {
    Backpressure,
    DropNewest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Push<T> {
    Pushed,
    Full(T),
    Dropped,
}
#[repr(C, align(64))]
pub struct Queue<T: Copy, const N: usize, D: Doorbell = ()> {
    head: Pad<AtomicU32>,
    tail: Pad<AtomicU32>,
    cons_wait: Pad<AtomicU32>,
    prod_wait: Pad<AtomicU32>,
    slots: UnsafeCell<[MaybeUninit<T>; N]>,
    claims: AtomicU32,
    policy: u32,
    dropped: AtomicU64,
    bell: D,
}

unsafe impl<T: Copy + Send, const N: usize, D: Doorbell + Sync> Sync for Queue<T, N, D> {}
unsafe impl<T: Copy + Send, const N: usize, D: Doorbell + Send> Send for Queue<T, N, D> {}

impl<T: Copy, const N: usize> Queue<T, N, ()> {
    pub const fn new(full: Full) -> Self {
        Self::with_bell(full, ())
    }
}

impl<T: Copy, const N: usize, D: Doorbell> Queue<T, N, D> {
    /// `bell` rings after a push only when the consumer has announced it may be asleep.
    pub const fn with_bell(full: Full, bell: D) -> Self {
        // Same byte offsets as a region ring. A mismatch fails the build.
        const {
            assert!(offset_of!(Queue<T, N, D>, head) == RING_HEAD);
            assert!(offset_of!(Queue<T, N, D>, tail) == RING_TAIL);
            assert!(offset_of!(Queue<T, N, D>, cons_wait) == RING_CONS_WAIT);
            assert!(offset_of!(Queue<T, N, D>, prod_wait) == RING_PROD_WAIT);
            assert!(offset_of!(Queue<T, N, D>, slots) == RING_SLOTS);
        };
        assert!(N.is_power_of_two() && N as u64 <= 1 << 31, "a queue's capacity is a power of two");
        Queue {
            head: Pad(AtomicU32::new(0)),
            tail: Pad(AtomicU32::new(0)),
            cons_wait: Pad(AtomicU32::new(0)),
            prod_wait: Pad(AtomicU32::new(0)),
            slots: UnsafeCell::new([MaybeUninit::uninit(); N]),
            claims: AtomicU32::new(0),
            policy: full as u32,
            dropped: AtomicU64::new(0),
            bell,
        }
    }

    #[inline(always)]
    fn head(&self) -> RingHead<'_> {
        // SAFETY: `with_bell` holds the four index words, atomics all, at a region header's offsets, and `self` outlives the handle.
        unsafe { RingHead::at(self as *const Self as usize) }
    }

    #[inline(always)]
    fn slot(&self, i: u32) -> *mut MaybeUninit<T> {
        (self.slots.get() as *mut MaybeUninit<T>).wrapping_add((i as usize) & (N - 1))
    }

    pub fn policy(&self) -> Full {
        if self.policy == Full::DropNewest as u32 {
            Full::DropNewest
        } else {
            Full::Backpressure
        }
    }

    pub fn len(&self) -> usize {
        ring_len(self.head()) as usize
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// `None` once it has been handed out.
    pub fn producer(&self) -> Option<Producer<'_, T, N, D>> {
        let old = self.claims.fetch_or(CLAIM_PRODUCER, Ordering::AcqRel);
        if old & CLAIM_PRODUCER != 0 {
            return None;
        }
        Some(Producer { q: self })
    }

    /// `None` once it has been handed out.
    pub fn consumer(&self) -> Option<Consumer<'_, T, N, D>> {
        let old = self.claims.fetch_or(CLAIM_CONSUMER, Ordering::AcqRel);
        if old & CLAIM_CONSUMER != 0 {
            return None;
        }
        Some(Consumer { q: self })
    }
}

pub struct Producer<'a, T: Copy, const N: usize, D: Doorbell = ()> {
    q: &'a Queue<T, N, D>,
}

impl<T: Copy, const N: usize, D: Doorbell> Producer<'_, T, N, D> {
    pub fn push(&mut self, v: T) -> Push<T> {
        let q = self.q;
        let ring = q.head();
        // Canary: a full queue overwrites its oldest slot instead of refusing.
        #[cfg(feature = "canary-queue-overwrites")]
        let reserved = Some(crate::region::ring_word::<RING_HEAD>(ring).load(Ordering::Relaxed));
        #[cfg(not(feature = "canary-queue-overwrites"))]
        let reserved = ring_push_reserve(ring, N as u32);
        let Some(h) = reserved else {
            return match q.policy() {
                Full::Backpressure => Push::Full(v),
                Full::DropNewest => {
                    q.dropped.fetch_add(1, Ordering::Relaxed);
                    Push::Dropped
                }
            };
        };
        // Safety: the consumer cannot see slot `h` until `ring_push_publish` stores the head, and only this producer writes the slot.
        unsafe { q.slot(h).write(MaybeUninit::new(v)) };
        if let RingStep::DoneWake { .. } = ring_push_publish(ring, h) {
            q.bell.ring(h.wrapping_add(1) as u64);
        }
        Push::Pushed
    }

    /// Under [`Full::DropNewest`] this does not wait.
    pub fn push_wait(&mut self, mut v: T, mut wait: impl FnMut()) -> Push<T> {
        loop {
            match self.push(v) {
                Push::Full(back) => {
                    v = back;
                    wait();
                }
                done => return done,
            }
        }
    }
}

impl<T: Copy, const N: usize, D: Doorbell> Drop for Producer<'_, T, N, D> {
    fn drop(&mut self) {
        self.q.claims.fetch_and(!CLAIM_PRODUCER, Ordering::AcqRel);
    }
}

pub struct Consumer<'a, T: Copy, const N: usize, D: Doorbell = ()> {
    q: &'a Queue<T, N, D>,
}

impl<T: Copy, const N: usize, D: Doorbell> Consumer<'_, T, N, D> {
    pub fn pop(&mut self) -> Option<T> {
        let q = self.q;
        let ring = q.head();
        let t = ring_pop_reserve(ring)?;
        // Safety: `ring_pop_reserve` acquired the producer's slot write, and the producer does not reuse the slot before `ring_pop_commit` stores the tail.
        let v = unsafe { q.slot(t).read().assume_init() };
        ring_pop_commit(ring, t);
        Some(v)
    }

    /// Announce the sleep, then re-check, so the next push rings the bell.
    pub fn sleep(&mut self) -> RingSleep {
        ring_consumer_sleep(self.q.head())
    }

    /// The producer then skips the wake.
    pub fn woke(&mut self) {
        ring_woke::<RING_CONS_WAIT>(self.q.head());
    }
}

impl<T: Copy, const N: usize, D: Doorbell> Drop for Consumer<'_, T, N, D> {
    fn drop(&mut self) {
        self.q.claims.fetch_and(!CLAIM_CONSUMER, Ordering::AcqRel);
    }
}
