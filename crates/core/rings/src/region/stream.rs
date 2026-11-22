// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One producer, one consumer, a stream of bytes.
//!
//! The other region forms move items: a word, a request, a framed payload.
//! A POSIX pipe moves bytes, and a reader may take any prefix of what a
//! writer put in, so the indices here count bytes. `head - tail` (wrapping
//! `u32`) is how many bytes are in the ring. Capacity is a power of two no
//! larger than 2^31. A side moves its index once per call, by however many
//! bytes it copied. The header, the Dekker handshake and the wake decisions
//! are [`super::SpscRing`]'s, defined once in `mod.rs`. Only the unit of an
//! index step differs.
//!
//! The header is [`super::SpscRing`]'s (`RING_HEAD`, `RING_TAIL`,
//! `RING_CONS_WAIT`, `RING_PROD_WAIT`, one 64-byte line each, then
//! `RING_SLOTS`), with `cap` data bytes at [`super::RING_SLOTS`]. Byte `i` of
//! the stream is at `RING_SLOTS + (i & (cap - 1))`. Header words the ring
//! protocol does not use (the rest of each line, past the index) belong to
//! the owner. `azos_bytepipe` keeps its end counts and its sleep events there.
//!
//! No `ecall` here. The side that has to enter the kernel is told so
//! ([`RingStep::DoneWake`], [`RingSleep::Wait`]).

use super::{
    ring_init, ring_len, ring_pop_release_n, ring_pop_reserve, ring_push_publish_n,
    ring_push_reserve, ring_word, RingStep, RING_CONS_WAIT, RING_HEAD, RING_PROD_WAIT, RING_SLOTS,
    RING_TAIL,
};
use core::sync::atomic::{fence, Ordering};

/// One byte ring at `base`. The mapping is at least [`SpscStream::bytes`]
/// long and 64-byte aligned.
#[derive(Clone, Copy, Debug)]
pub struct SpscStream {
    pub base: usize,
    /// Data bytes. A power of two.
    pub cap: u32,
}

impl SpscStream {
    /// Header plus `cap` data bytes.
    pub const fn bytes(cap: u32) -> usize {
        RING_SLOTS + cap as usize
    }

    /// Zero the header. Once, by the side that creates the region, before the
    /// other side maps it.
    pub fn init(&self) {
        ring_init(self.base)
    }

    pub fn len(&self) -> u32 {
        ring_len(self.base)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Bytes of room at these loads. Only the producer makes that number
    /// smaller, so for the producer it is a lower bound.
    pub fn free(&self) -> u32 {
        self.cap.saturating_sub(self.len())
    }

    /// Append as much of `src` as fits, all of it or the room left, and publish
    /// that run with one head store. `(0, Blocked)` when the ring is full or
    /// `src` is empty.
    pub fn write(&self, src: &[u8]) -> (usize, RingStep) {
        // SAFETY: `at(pos)` is in the data area, `len` bytes of it.
        // `write_by` never passes a span that crosses the end.
        self.write_by(src, |pos, s| unsafe {
            core::ptr::copy_nonoverlapping(s.as_ptr(), (self.base + RING_SLOTS + pos) as *mut u8, s.len())
        })
    }

    /// Take up to `dst.len()` of the oldest bytes and release them with one
    /// tail store. `(0, Blocked)` when the ring is empty or `dst` is empty.
    pub fn read(&self, dst: &mut [u8]) -> (usize, RingStep) {
        // SAFETY: same span rule as `write`.
        self.read_by(dst, |pos, d| unsafe {
            core::ptr::copy_nonoverlapping((self.base + RING_SLOTS + pos) as *const u8, d.as_mut_ptr(), d.len())
        })
    }

    /// [`SpscStream::write`] when the data pages are not one flat run.
    /// `scatter` is the frames of a region the kernel sees through its direct
    /// map. The header is at `self.base`, the first frame's start.
    ///
    /// # Safety
    /// `scatter` covers the region this ring lives in (its first frame is at
    /// `self.base`, and the ring's [`SpscStream::bytes`] lie within it).
    pub unsafe fn write_scattered(&self, src: &[u8], scatter: &Scatter) -> (usize, RingStep) {
        // SAFETY: the contract; `write_by` keeps `pos + len <= cap`.
        self.write_by(src, |pos, s| unsafe { scatter.put(RING_SLOTS + pos, s) })
    }

    /// [`SpscStream::read`] over the same kind of scattered region.
    ///
    /// # Safety
    /// As [`SpscStream::write_scattered`].
    pub unsafe fn read_scattered(&self, dst: &mut [u8], scatter: &Scatter) -> (usize, RingStep) {
        // SAFETY: same contract as `write_scattered`.
        self.read_by(dst, |pos, d| unsafe { scatter.get(RING_SLOTS + pos, d) })
    }

    /// Producer step with the copy left to `put(pos, bytes)`. Those bytes go
    /// to `[pos, pos + bytes.len())` and do not cross the end of the data
    /// area. A wrap is two calls.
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
        // Bytes `[h, h + n)` belong to the producer until the head store below
        // publishes them. Both spans stay inside the data area.
        put(start, &src[..first]);
        if n > first {
            put(0, &src[first..n]);
        }
        (n, ring_push_publish_n(self.base, h, n as u32))
    }

    /// Consumer step with the copy left to `get(pos, out)`. Same span rule as
    /// [`SpscStream::write_by`].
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
        // Bytes `[t, t + n)` were published by the producer's Release on head.
        // They belong to the consumer until the tail store below.
        get(start, &mut dst[..first]);
        if n > first {
            get(0, &mut dst[first..n]);
        }
        (n, ring_pop_release_n(self.base, t, n as u32))
    }

    /// A consumer about to sleep on its own condition, not only an empty ring,
    /// sets the flag and then fences. The caller re-checks that condition
    /// after this returns and before it sleeps. The waker's half is a
    /// publishing [`SpscStream::write`] or [`SpscStream::read`]. A woken
    /// sleeper does not clear the flag. With more than one sleeper that would
    /// hide the others, so the waker clears it.
    pub fn announce_consumer(&self) {
        ring_word(self.base, RING_CONS_WAIT).store(1, Ordering::Relaxed);
        fence(Ordering::SeqCst);
    }

    /// Same announcement on the producer flag.
    pub fn announce_producer(&self) {
        ring_word(self.base, RING_PROD_WAIT).store(1, Ordering::Relaxed);
        fence(Ordering::SeqCst);
    }
}

/// Frames a [`Scatter`] can hold. The pipe regions the kernel views are a
/// handful of pages. Five is the usual count.
pub const SCATTER_MAX: usize = 16;

/// Frames of a region that is not one flat run, each the address of a page's
/// first byte. This is the kernel's direct map of a ring-3 region, one frame
/// per page. Byte `off` is `frames[off / page] + off % page`.
#[derive(Clone, Copy, Debug)]
pub struct Scatter {
    page: usize,
    n: usize,
    frames: [usize; SCATTER_MAX],
}

impl Scatter {
    /// Frames at `frames`, each the start of `page` bytes, `page` a power of
    /// two. `None` when there is no frame, more than [`SCATTER_MAX`], a first
    /// frame that is not 64-byte aligned, or a page size that is not a power
    /// of two.
    pub fn new(page: usize, frames: &[usize]) -> Option<Scatter> {
        if !page.is_power_of_two() || frames.is_empty() || frames.len() > SCATTER_MAX || frames[0] % 64 != 0 {
            return None;
        }
        let mut f = [0usize; SCATTER_MAX];
        f[..frames.len()].copy_from_slice(frames);
        Some(Scatter { page, n: frames.len(), frames: f })
    }

    /// Start of the first frame, which is where the header sits.
    pub fn first(&self) -> usize {
        self.frames[0]
    }

    pub fn bytes(&self) -> usize {
        self.page * self.n
    }

    /// Copy `src` to region offset `off`, page by page. Bytes past the last
    /// frame are left unwritten.
    ///
    /// # Safety
    /// Every frame is valid for `page` writable bytes and the span is not
    /// used by another writer.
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

    /// Copy region offset `off` into `dst`, page by page. The read side of `put`.
    ///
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
