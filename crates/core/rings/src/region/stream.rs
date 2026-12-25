// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Indices count bytes. `head - tail` (wrapping `u32`) is how many are in the ring. Capacity is a power of two, at most 2^31.

use super::{
    lines, ring_init, ring_len, ring_pop_release_n, ring_pop_reserve, ring_push_publish_n, ring_push_reserve, ring_word, RingCap,
    RingHead, RingStep, SharedMap, RING_CONS_WAIT, RING_HEAD, RING_PROD_WAIT, RING_SLOTS, RING_TAIL,
};
use core::ops::Deref;
use core::sync::atomic::{fence, Ordering};

/// The indices of a byte ring, without the bytes: [`SpscStream`] and [`ScatterStream`] differ only in how they reach those.
#[derive(Clone, Copy, Debug)]
pub struct StreamHead<'m> {
    head: RingHead<'m>,
    /// A power of two, at most 2^31.
    cap: u32,
}

impl<'m> StreamHead<'m> {
    pub const fn base(&self) -> usize {
        self.head.base()
    }

    pub const fn cap(&self) -> u32 {
        self.cap
    }

    /// The header lines, for the words a layout keeps in their spare room.
    pub const fn head(&self) -> RingHead<'m> {
        self.head
    }

    /// Once, by the side that creates the region, before the other side maps it.
    pub fn init(&self) {
        ring_init(self.head)
    }

    pub fn len(&self) -> u32 {
        ring_len(self.head)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Only the producer makes this smaller, so for the producer it is a lower bound.
    pub fn free(&self) -> u32 {
        self.cap.saturating_sub(self.len())
    }

    /// `put` writes `[pos, pos + bytes.len())`. A wrap is two calls.
    #[inline(always)]
    fn write_by(&self, src: &[u8], put: impl Fn(usize, &[u8])) -> (usize, RingStep) {
        let Some(h) = ring_push_reserve(self.head, self.cap) else { return (0, RingStep::Blocked) };
        let t = ring_word::<RING_TAIL>(self.head).load(Ordering::Acquire);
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
        (n, ring_push_publish_n(self.head, h, n as u32))
    }

    #[inline(always)]
    fn read_by(&self, dst: &mut [u8], get: impl Fn(usize, &mut [u8])) -> (usize, RingStep) {
        let Some(t) = ring_pop_reserve(self.head) else { return (0, RingStep::Blocked) };
        let h = ring_word::<RING_HEAD>(self.head).load(Ordering::Acquire);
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
        (n, ring_pop_release_n(self.head, t, n as u32))
    }

    /// Set the flag, then fence. The caller re-checks before sleeping. Do not clear it here: one sleeper clearing the flag hides another.
    pub fn announce_consumer(&self) {
        ring_word::<RING_CONS_WAIT>(self.head).store(1, Ordering::Relaxed);
        fence(Ordering::SeqCst);
    }

    pub fn announce_producer(&self) {
        ring_word::<RING_PROD_WAIT>(self.head).store(1, Ordering::Relaxed);
        fence(Ordering::SeqCst);
    }
}

/// The ring's bytes behind its header, in one piece.
#[derive(Clone, Copy, Debug)]
pub struct SpscStream<'m>(StreamHead<'m>);

impl<'m> Deref for SpscStream<'m> {
    type Target = StreamHead<'m>;
    #[inline(always)]
    fn deref(&self) -> &StreamHead<'m> {
        &self.0
    }
}

impl<'m> SpscStream<'m> {
    /// `cap` bytes behind the header at the start of `map`. `None` unless `cap` is a power of two and all of it fits.
    #[inline(always)]
    pub const fn new(map: SharedMap<'m>, cap: u32) -> Option<Self> {
        let Some(slots) = RingCap::new(cap) else { return None };
        match lines(map, slots, 1) {
            Some(head) => Some(SpscStream(StreamHead { head, cap })),
            None => None,
        }
    }

    pub const fn bytes(cap: u32) -> usize {
        RING_SLOTS + cap as usize
    }

    pub fn write(&self, src: &[u8]) -> (usize, RingStep) {
        // SAFETY: `new` saw the data area inside the map, and `write_by` never passes a span that crosses its end.
        self.write_by(src, |pos, s| unsafe {
            core::ptr::copy_nonoverlapping(s.as_ptr(), (self.base() + RING_SLOTS + pos) as *mut u8, s.len())
        })
    }

    pub fn read(&self, dst: &mut [u8]) -> (usize, RingStep) {
        // SAFETY: same span rule as `write`.
        self.read_by(dst, |pos, d| unsafe {
            core::ptr::copy_nonoverlapping((self.base() + RING_SLOTS + pos) as *const u8, d.as_mut_ptr(), d.len())
        })
    }
}

/// The ring in a region reached frame by frame.
#[derive(Clone, Copy, Debug)]
pub struct ScatterStream {
    at: StreamHead<'static>,
    frames: Scatter,
}

impl Deref for ScatterStream {
    type Target = StreamHead<'static>;
    #[inline(always)]
    fn deref(&self) -> &StreamHead<'static> {
        &self.at
    }
}

impl ScatterStream {
    /// As [`SpscStream::new`], the header being in the first frame.
    pub fn new(frames: Scatter, cap: u32) -> Option<Self> {
        if !cap.is_power_of_two() || SpscStream::bytes(cap) > frames.bytes() {
            return None;
        }
        Some(ScatterStream { at: StreamHead { head: frames.head, cap }, frames })
    }

    pub fn write(&self, src: &[u8]) -> (usize, RingStep) {
        self.write_by(src, |pos, s| self.frames.put(RING_SLOTS + pos, s))
    }

    pub fn read(&self, dst: &mut [u8]) -> (usize, RingStep) {
        self.read_by(dst, |pos, d| self.frames.get(RING_SLOTS + pos, d))
    }
}

/// Five is the usual pipe.
pub const SCATTER_MAX: usize = 16;

/// One frame per page. Byte `off` is `frames[off / page] + off % page`.
#[derive(Clone, Copy, Debug)]
pub struct Scatter {
    /// The first frame's.
    head: RingHead<'static>,
    page: usize,
    n: usize,
    frames: [usize; SCATTER_MAX],
}

impl Scatter {
    /// `None` if `frames` is empty or longer than [`SCATTER_MAX`], the first one is no place for a [`SharedMap`], or `page` is not a power of two big enough for the ring header.
    ///
    /// # Safety
    /// Every frame is [`SharedMap::from_mapping`]'s contract for `page` writable bytes, for as long as this or a copy is used.
    pub unsafe fn new(page: usize, frames: &[usize]) -> Option<Scatter> {
        if !page.is_power_of_two() || page < RING_SLOTS || frames.is_empty() || frames.len() > SCATTER_MAX {
            return None;
        }
        // SAFETY: the caller's.
        let head = unsafe { SharedMap::from_mapping(frames[0], page) }?.words()?;
        let mut f = [0usize; SCATTER_MAX];
        f[..frames.len()].copy_from_slice(frames);
        Some(Scatter { head, page, n: frames.len(), frames: f })
    }

    /// The lines at the start of the first frame, where a layout keeps the header.
    pub const fn head(&self) -> RingHead<'static> {
        self.head
    }

    pub fn bytes(&self) -> usize {
        self.page * self.n
    }

    fn put(&self, mut off: usize, mut src: &[u8]) {
        while !src.is_empty() {
            let Some(&frame) = self.frames[..self.n].get(off / self.page) else { return };
            let at = off % self.page;
            let k = src.len().min(self.page - at);
            // SAFETY: `new`'s contract covers the frame; `at + k <= page`.
            unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), (frame + at) as *mut u8, k) };
            src = &src[k..];
            off += k;
        }
    }

    fn get(&self, mut off: usize, mut dst: &mut [u8]) {
        while !dst.is_empty() {
            let Some(&frame) = self.frames[..self.n].get(off / self.page) else { return };
            let at = off % self.page;
            let k = dst.len().min(self.page - at);
            // SAFETY: `new`'s contract covers the frame; `at + k <= page`.
            unsafe { core::ptr::copy_nonoverlapping((frame + at) as *const u8, dst.as_mut_ptr(), k) };
            let (_, rest) = dst.split_at_mut(k);
            dst = rest;
            off += k;
        }
    }
}
