// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The region's layout, which the kernel and the driver both compile.
//!
//! One page of header, then the rings (request, reply, events, and a pair per
//! core pipe), then the class's own rings (`upper`), then the DMA window. Every
//! ring is a [`SpscSlots`]: indices are free-running and masked, so whatever the
//! other side writes there can reorder or lose items but never move an access
//! outside the ring.

use core::sync::atomic::{fence, AtomicU32, Ordering};

use azos_rings::region::{atomic_at, SpscSlots};

use super::wire::{COMP_W, EVT_W, REP_W, REQ_W, SUB_W};
use crate::{MAX_PIPES, PIPE_DEPTH};

/// "USBR3RNG": the header's first word.
pub const MAGIC: u64 = 0x5553_4252_3352_4e47;
/// Bumped when a ring, a slot format or the header changes.
pub const VERSION: u32 = 1;
/// Slots of the request and reply rings: requests outstanding at once.
pub const CTL_CAP: u32 = 16;
/// Slots of the event ring.
pub const EVT_CAP: u32 = 16;

/// The largest window a region carries (the header is not trusted with more).
pub const MAX_WINDOW: usize = 1 << 28;
const PAGE: usize = 4096;
/// The window and the class's rings start on this boundary, and the window is a
/// whole number of them: the largest page the kernel's allocator and an IOMMU
/// map in (aarch64's 64 KiB granule), so the window is one mapping whatever the
/// build's page size.
pub const ALIGN: usize = 65536;
const HEADER_WORDS: usize = 8;
/// produced bumps, and a flag the side that sleeps sets.
const K_DOOR: usize = 128;
const K_SLEEP: usize = 192;
const D_DOOR: usize = 256;
const D_SLEEP: usize = 320;
/// The driver's announcement of a fresh start and the kernel's acknowledgement.
const HELLO: usize = 384;
const ACK: usize = 448;

const fn up(x: usize, a: usize) -> usize {
    x.div_ceil(a) * a
}

/// Where each ring and the window start, in bytes from the region's base.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub req: usize,
    pub rep: usize,
    pub evt: usize,
    pub pipes: usize,
    pub upper: usize,
    pub upper_len: usize,
    pub window: usize,
    pub window_len: usize,
    pub total: usize,
}

impl Layout {
    /// The layout for a class whose own rings take `upper_bytes` and whose DMA
    /// window is `window_bytes` (both rounded up to [`ALIGN`]).
    pub const fn new(upper_bytes: usize, window_bytes: usize) -> Layout {
        let req = PAGE;
        let rep = req + up(SpscSlots::<REQ_W>::bytes(CTL_CAP), 64);
        let evt = rep + up(SpscSlots::<REP_W>::bytes(CTL_CAP), 64);
        let pipes = evt + up(SpscSlots::<EVT_W>::bytes(EVT_CAP), 64);
        let upper = up(pipes + MAX_PIPES * Self::pipe_stride(), ALIGN);
        let upper_len = up(upper_bytes, ALIGN);
        let window = upper + upper_len;
        let window_len = up(window_bytes, ALIGN);
        Layout { req, rep, evt, pipes, upper, upper_len, window, window_len, total: window + window_len }
    }

    const fn pipe_stride() -> usize {
        up(SpscSlots::<SUB_W>::bytes(PIPE_DEPTH as u32), 64) + up(SpscSlots::<COMP_W>::bytes(PIPE_DEPTH as u32), 64)
    }

    /// Start of pipe `p`'s submission ring.
    pub const fn sub(&self, p: usize) -> usize {
        self.pipes + p * Self::pipe_stride()
    }

    /// Start of pipe `p`'s completion ring.
    pub const fn comp(&self, p: usize) -> usize {
        self.sub(p) + up(SpscSlots::<SUB_W>::bytes(PIPE_DEPTH as u32), 64)
    }
}

/// What a side that found nothing to do does after announcing its sleep on a
/// door.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DoorSleep {
    /// The door was rung while announcing: look again.
    Retry,
    /// `SYS_FUTEX_WAIT(addr, expected)` (the kernel waits on the same word
    /// through its own futex).
    Wait { addr: usize, expected: u32 },
}

/// A region seen from one address space: its base there and its layout.
#[derive(Clone, Copy, Debug)]
pub struct View {
    pub base: usize,
    pub layout: Layout,
}

impl View {
    pub fn req(&self) -> SpscSlots<REQ_W> {
        SpscSlots { base: self.base + self.layout.req, cap: CTL_CAP }
    }
    pub fn rep(&self) -> SpscSlots<REP_W> {
        SpscSlots { base: self.base + self.layout.rep, cap: CTL_CAP }
    }
    pub fn evt(&self) -> SpscSlots<EVT_W> {
        SpscSlots { base: self.base + self.layout.evt, cap: EVT_CAP }
    }
    pub fn sub(&self, p: usize) -> SpscSlots<SUB_W> {
        SpscSlots { base: self.base + self.layout.sub(p), cap: PIPE_DEPTH as u32 }
    }
    pub fn comp(&self, p: usize) -> SpscSlots<COMP_W> {
        SpscSlots { base: self.base + self.layout.comp(p), cap: PIPE_DEPTH as u32 }
    }
    /// The class's own rings start here.
    pub fn upper(&self) -> usize {
        self.base + self.layout.upper
    }
    /// The first byte of the window.
    pub fn window(&self) -> usize {
        self.base + self.layout.window
    }

    fn door(&self, off: usize) -> &'static AtomicU32 {
        atomic_at::<AtomicU32>(self.base, off)
    }

    fn ring(&self, door: usize, sleep: usize) -> Option<usize> {
        self.door(door).fetch_add(1, Ordering::Release);
        fence(Ordering::SeqCst);
        let f = self.door(sleep);
        (f.load(Ordering::Relaxed) != 0 && f.swap(0, Ordering::AcqRel) != 0).then_some(self.base + door)
    }

    fn sleep(&self, door: usize, sleep: usize, seen: u32) -> DoorSleep {
        self.door(sleep).store(1, Ordering::Relaxed);
        fence(Ordering::SeqCst);
        let now = self.door(door).load(Ordering::Acquire);
        if now != seen {
            self.door(sleep).store(0, Ordering::Relaxed);
            return DoorSleep::Retry;
        }
        DoorSleep::Wait { addr: self.base + door, expected: seen }
    }

    /// announced it sleeps on this word, so wake it (`SYS_FUTEX_WAKE`).
    pub fn ring_kernel(&self) -> Option<usize> {
        self.ring(K_DOOR, K_SLEEP)
    }

    /// `Some(addr)`: wake the driver's sleep on that word.
    pub fn ring_driver(&self) -> Option<usize> {
        self.ring(D_DOOR, D_SLEEP)
    }

    /// The word a driver sleeps on (`SYS_FUTEX_WAIT`) between rings of the
    /// driver door.
    pub fn driver_door_word(&self) -> &'static AtomicU32 {
        self.door(D_DOOR)
    }

    pub fn kernel_door(&self) -> u32 {
        self.door(K_DOOR).load(Ordering::Acquire)
    }

    pub fn driver_door(&self) -> u32 {
        self.door(D_DOOR).load(Ordering::Acquire)
    }

    pub fn sleep_kernel(&self, seen: u32) -> DoorSleep {
        self.sleep(K_DOOR, K_SLEEP, seen)
    }

    pub fn sleep_driver(&self, seen: u32) -> DoorSleep {
        self.sleep(D_DOOR, D_SLEEP, seen)
    }

    pub fn woke_kernel(&self) {
        self.door(K_SLEEP).store(0, Ordering::Relaxed);
    }

    pub fn woke_driver(&self) {
        self.door(D_SLEEP).store(0, Ordering::Relaxed);
    }

    /// [`View::acked`]; never 0.
    pub fn say_hello(&self) -> u32 {
        let w = self.door(HELLO);
        let n = w.load(Ordering::Relaxed).wrapping_add(1).max(1);
        w.store(n, Ordering::Release);
        n
    }

    pub fn hello(&self) -> u32 {
        self.door(HELLO).load(Ordering::Acquire)
    }

    pub fn ack(&self, n: u32) {
        self.door(ACK).store(n, Ordering::Release);
    }

    pub fn acked(&self) -> u32 {
        self.door(ACK).load(Ordering::Acquire)
    }

    ///
    /// # Safety
    /// `base` must be the start of `layout.total` writable bytes that nobody
    /// else is using yet.
    pub unsafe fn create(base: usize, layout: Layout) -> View {
        let words = [
            MAGIC,
            VERSION as u64 | (MAX_PIPES as u64) << 32,
            PIPE_DEPTH as u64,
            layout.upper as u64,
            layout.upper_len as u64,
            layout.window as u64,
            layout.window_len as u64,
            layout.total as u64,
        ];
        for (i, w) in words.iter().enumerate() {
            // SAFETY: inside the header page, which the caller owns.
            unsafe { core::ptr::write_volatile((base as *mut u64).add(i), *w) };
        }
        let v = View { base, layout };
        v.req().init();
        v.rep().init();
        v.evt().init();
        for p in 0..MAX_PIPES {
            v.sub(p).init();
            v.comp(p).init();
        }
        v
    }

    /// is what this build of the contract writes and the class's own rings are
    /// the size this build expects. The kernel wrote the header, but the check
    /// is still the driver's: a stale region of an older layout must not be
    /// walked with this one's offsets.
    ///
    /// # Safety
    /// `base` must be a readable mapping of at least `mapped` bytes.
    pub unsafe fn open(base: usize, mapped: usize, upper_bytes: usize) -> Option<View> {
        if mapped < PAGE {
            return None;
        }
        let mut w = [0u64; HEADER_WORDS];
        for (i, slot) in w.iter_mut().enumerate() {
            // SAFETY: inside the header page.
            *slot = unsafe { core::ptr::read_volatile((base as *const u64).add(i)) };
        }
        if w[0] != MAGIC || w[1] != (VERSION as u64 | (MAX_PIPES as u64) << 32) || w[2] != PIPE_DEPTH as u64 {
            return None;
        }
        if w[6] > MAX_WINDOW as u64 || upper_bytes > MAX_WINDOW {
            return None;
        }
        let layout = Layout::new(upper_bytes, w[6] as usize);
        let same = w[3] as usize == layout.upper
            && w[4] as usize == layout.upper_len
            && w[5] as usize == layout.window
            && w[7] as usize == layout.total;
        (same && layout.total <= mapped).then_some(View { base, layout })
    }
}
