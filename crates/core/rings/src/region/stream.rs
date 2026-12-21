// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Indices count bytes. `head - tail` (wrapping `u32`) is how many are in the ring. Capacity is a power of two, at most 2^31.

use super::{
    ring_init, ring_len, ring_pop_release_n, ring_pop_reserve, ring_push_publish_n,
    ring_push_reserve, ring_word, RingStep, RING_CONS_WAIT, RING_HEAD, RING_PROD_WAIT, RING_SLOTS,
    RING_TAIL,
};
use core::sync::atomic::{fence, Ordering};

/// The mapping is at least [`SpscStream::bytes`] long and 64-byte aligned.
#[derive(Clone, Copy, Debug)]
pub struct SpscStream {
    pub base: usize,
    /// A power of two, at most 2^31.
    pub cap: u32,
}

impl SpscStream {

    pub const fn bytes(cap: u32) -> usize {
        RING_SLOTS + cap as usize
    }

    /// Once, by the side that creates the region, before the other side maps it.
    pub fn init(&self) {
        ring_init(self.base)
    }

    pub fn len(&self) -> u32 {
        ring_len(self.base)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Only the producer makes this smaller, so for the producer it is a lower bound.
    pub fn free(&self) -> u32 {
        self.cap.saturating_sub(self.len())
    }


    pub fn write(&self, src: &[u8]) -> (usize, RingStep) {
        // SAFETY: `at(pos)` is in the data area, `len` bytes of it. `write_by` never passes a span that crosses the end.
        self.write_by(src, |pos, s| unsafe {
            core::ptr::copy_nonoverlapping(s.as_ptr(), (self.base + RING_SLOTS + pos) as *mut u8, s.len())
        })
    }


    pub fn read(&self, dst: &mut [u8]) -> (usize, RingStep) {
        // SAFETY: same span rule as `write`.
        self.read_by(dst, |pos, d| unsafe {
            core::ptr::copy_nonoverlapping((self.base + RING_SLOTS + pos) as *const u8, d.as_mut_ptr(), d.len())
        })
    }

    /// # Safety
    /// `scatter` covers the region this ring lives in (its first frame is at
    /// `self.base`, and the ring's [`SpscStream::bytes`] lie within it).
    pub unsafe fn write_scattered(&self, src: &[u8], scatter: &Scatter) -> (usize, RingStep) {
        // SAFETY: the contract; `write_by` keeps `pos + len <= cap`.
        self.write_by(src, |pos, s| unsafe { scatter.put(RING_SLOTS + pos, s) })
    }

    /// # Safety
    /// As [`SpscStream::write_scattered`].
    pub unsafe fn read_scattered(&self, dst: &mut [u8], scatter: &Scatter) -> (usize, RingStep) {
        // SAFETY: same contract as `write_scattered`.
        self.read_by(dst, |pos, d| unsafe { scatter.get(RING_SLOTS + pos, d) })
    }

    /// `put` writes `[pos, pos + bytes.len())`. A wrap is two calls.
    #[inline(always)]
    fn write_by(&self, src: &[u8], put: impl Fn(usize, &[u8])) -> (usize, RingStep) {
        let Some(h) = ring_push_reserve(self.base, self.cap) else { return (0, RingStep::Blocked) };
        let t = ring_word(self.base, RING_TAIL).load(Ordering::Acquire);
        let room = self.cap - h.wrapping_sub(t).min(self.cap);
        let n = (room as usize).min(src.len());
        if n == 0 {
            return (0, RingStep::Blocked);
        }
        let start = (h & (self.cap - 1)) as usize;
        let first = n.min(self.cap as usize - start);
        // Bytes `[h, h + n)` belong to the producer until the head store below. Both spans stay inside the data area.
        put(start, &src[..first]);
        if n > first {
            put(0, &src[first..n]);
        }
        (n, ring_push_publish_n(self.base, h, n as u32))
    }


    #[inline(always)]
    fn read_by(&self, dst: &mut [u8], get: impl Fn(usize, &mut [u8])) -> (usize, RingStep) {
        let Some(t) = ring_pop_reserve(self.base) else { return (0, RingStep::Blocked) };
        let h = ring_word(self.base, RING_HEAD).load(Ordering::Acquire);
        let avail = h.wrapping_sub(t).min(self.cap);
        let n = (avail as usize).min(dst.len());
        if n == 0 {
            return (0, RingStep::Blocked);
        }
        let start = (t & (self.cap - 1)) as usize;
        let first = n.min(self.cap as usize - start);
        // The producer's Release on head published these bytes. They stay the consumer's until the tail store.
        get(start, &mut dst[..first]);
        if n > first {
            get(0, &mut dst[first..n]);
        }
        (n, ring_pop_release_n(self.base, t, n as u32))
    }

    /// Set the flag, then fence. The caller re-checks before sleeping. Do not clear it here: one sleeper clearing the flag hides another.
    pub fn announce_consumer(&self) {
        ring_word(self.base, RING_CONS_WAIT).store(1, Ordering::Relaxed);
        fence(Ordering::SeqCst);
    }


    pub fn announce_producer(&self) {
        ring_word(self.base, RING_PROD_WAIT).store(1, Ordering::Relaxed);
        fence(Ordering::SeqCst);
    }
}

/// Five is the usual pipe.
pub const SCATTER_MAX: usize = 16;

/// One frame per page. Byte `off` is `frames[off / page] + off % page`.
#[derive(Clone, Copy, Debug)]
pub struct Scatter {
    page: usize,
    n: usize,
    frames: [usize; SCATTER_MAX],
}

impl Scatter {
    /// `None` if `frames` is empty or longer than [`SCATTER_MAX`], the first frame is not 64-byte aligned, or `page` is not a power of two big enough for the ring header.
    pub fn new(page: usize, frames: &[usize]) -> Option<Scatter> {
        if !page.is_power_of_two() || page < RING_SLOTS || frames.is_empty() || frames.len() > SCATTER_MAX || frames[0] % 64 != 0 {
            return None;
        }
        let mut f = [0usize; SCATTER_MAX];
        f[..frames.len()].copy_from_slice(frames);
        Some(Scatter { page, n: frames.len(), frames: f })
    }


    pub fn first(&self) -> usize {
        self.frames[0]
    }

    pub fn bytes(&self) -> usize {
        self.page * self.n
    }

    /// # Safety
    /// Every frame is valid for `page` writable bytes and the span is not used by another
    /// writer.
    unsafe fn put(&self, mut off: usize, mut src: &[u8]) {
        while !src.is_empty() {
            let Some(&frame) = self.frames[..self.n].get(off / self.page) else { return };
            let at = off % self.page;
            let k = src.len().min(self.page - at);
            // SAFETY: the contract; `at + k <= page`.
            unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), (frame + at) as *mut u8, k) };
            src = &src[k..];
            off += k;
        }
    }

    /// # Safety
    /// Every frame is valid for `page` readable bytes.
    unsafe fn get(&self, mut off: usize, mut dst: &mut [u8]) {
        while !dst.is_empty() {
            let Some(&frame) = self.frames[..self.n].get(off / self.page) else { return };
            let at = off % self.page;
            let k = dst.len().min(self.page - at);
            // SAFETY: the contract; `at + k <= page`.
            unsafe { core::ptr::copy_nonoverlapping((frame + at) as *const u8, dst.as_mut_ptr(), k) };
            let (_, rest) = dst.split_at_mut(k);
            dst = rest;
            off += k;
        }
    }
}
