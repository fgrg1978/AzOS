// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Layout compiled by both sides: header page, then request, reply, event and per-pipe rings, class rings (`upper`), then the DMA window: one slice per controller, each mapped for its own controller and no other, so none writes what another's devices report.
//! Each ring is a [`SpscSlots`] with free-running masked indices: a bad write can reorder or drop but cannot land outside the ring.

use core::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};

use azos_rings::region::{SharedMap, SharedWords, SpscSlots};

use super::wire::{COMP_W, EVT_W, REP_W, REQ_W, SUB_W};
use crate::{HC_MAX, MAX_PIPES, PIPE_DEPTH};

/// "USBR3RNG": the header's first word.
pub const MAGIC: u64 = 0x5553_4252_3352_4e47;
/// Bumped when a ring, a slot format or the header changes.
pub const VERSION: u32 = 4;
/// Slots of the request and reply rings: requests outstanding at once.
pub const CTL_CAP: u32 = 16;
pub const EVT_CAP: u32 = 16;

/// The largest window a region carries (the header is not trusted with more).
pub const MAX_WINDOW: usize = 1 << 28;
const PAGE: usize = 4096;
/// Window and class-ring alignment: the largest IOMMU page (aarch64's 64 KiB granule), so a slice is one mapping.
pub const ALIGN: usize = 65536;
const HEADER_WORDS: usize = 9;
const K_DOOR: usize = 128;
const K_SLEEP: usize = 192;
const D_DOOR: usize = 256;
const D_SLEEP: usize = 320;
/// The driver's announcement of a fresh start and the kernel's acknowledgement.
const HELLO: usize = 384;
const ACK: usize = 448;
/// Nonzero: the kernel has no controller window for this region, and a hello is never acknowledged.
const NOTHING: usize = 512;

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
    /// Of all the slices together.
    pub window_len: usize,
    pub total: usize,
}

impl Layout {
    /// `slice_bytes`: the window of one controller.
    pub const fn new(upper_bytes: usize, slice_bytes: usize) -> Layout {
        let req = PAGE;
        let rep = req + up(SpscSlots::<REQ_W>::bytes(CTL_CAP), 64);
        let evt = rep + up(SpscSlots::<REP_W>::bytes(CTL_CAP), 64);
        let pipes = evt + up(SpscSlots::<EVT_W>::bytes(EVT_CAP), 64);
        let upper = up(pipes + MAX_PIPES * Self::pipe_stride(), ALIGN);
        let upper_len = up(upper_bytes, ALIGN);
        let window = upper + upper_len;
        let window_len = HC_MAX * up(slice_bytes, ALIGN);
        Layout { req, rep, evt, pipes, upper, upper_len, window, window_len, total: window + window_len }
    }

    pub const fn slice_len(&self) -> usize {
        self.window_len / HC_MAX
    }

    const fn pipe_stride() -> usize {
        up(SpscSlots::<SUB_W>::bytes(PIPE_DEPTH as u32), 64) + up(SpscSlots::<COMP_W>::bytes(PIPE_DEPTH as u32), 64)
    }

    pub const fn sub(&self, p: usize) -> usize {
        self.pipes + p * Self::pipe_stride()
    }

    pub const fn comp(&self, p: usize) -> usize {
        self.sub(p) + up(SpscSlots::<SUB_W>::bytes(PIPE_DEPTH as u32), 64)
    }
}

/// The header page and the rings, whose places do not depend on the class rings or the window behind them.
const RINGS: Layout = Layout::new(0, 0);
const RINGS_END: usize = RINGS.sub(MAX_PIPES);
const STRIDE: usize = Layout::pipe_stride();

/// What a side that found nothing to do does after announcing its sleep on a door.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DoorSleep {
    /// The door was rung while announcing: look again.
    Retry,
    /// `SYS_FUTEX_WAIT(addr, expected)` (the kernel waits on the same word through its own futex).
    Wait { addr: usize, expected: u32 },
}

/// A region with this layout, mapped for good. Every ring lies inside it.
#[derive(Clone, Copy, Debug)]
pub struct View {
    /// Up to the window, which belongs to the controllers' memory.
    mem: SharedMap<'static>,
    head: SharedWords<'static, RINGS_END>,
    layout: Layout,
}

impl View {
    /// `None` when the layout does not fit in `mem`.
    fn over(mem: SharedMap<'static>, layout: Layout) -> Option<View> {
        let whole = Layout::new(layout.upper_len, layout.slice_len()) == layout && layout.total <= mem.len();
        if !whole {
            return None;
        }
        let mem = mem.part(0, layout.window)?;
        Some(View { mem, head: mem.words()?, layout })
    }

    pub fn base(&self) -> usize {
        self.mem.base()
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    pub fn req(&self) -> SpscSlots<'static, REQ_W> {
        self.head.slots::<REQ_W, { RINGS.req }, 0, 1, CTL_CAP>(0)
    }
    pub fn rep(&self) -> SpscSlots<'static, REP_W> {
        self.head.slots::<REP_W, { RINGS.rep }, 0, 1, CTL_CAP>(0)
    }
    pub fn evt(&self) -> SpscSlots<'static, EVT_W> {
        self.head.slots::<EVT_W, { RINGS.evt }, 0, 1, EVT_CAP>(0)
    }
    pub fn sub(&self, p: usize) -> SpscSlots<'static, SUB_W> {
        self.head.slots::<SUB_W, { RINGS.sub(0) }, STRIDE, MAX_PIPES, { PIPE_DEPTH as u32 }>(p)
    }
    pub fn comp(&self, p: usize) -> SpscSlots<'static, COMP_W> {
        self.head.slots::<COMP_W, { RINGS.comp(0) }, STRIDE, MAX_PIPES, { PIPE_DEPTH as u32 }>(p)
    }
    /// The class rings. `None` when the region has none.
    pub fn upper(&self) -> Option<SharedMap<'static>> {
        self.mem.part(self.layout.upper, self.layout.upper_len)
    }
    /// The slice of controller `index`, which is less than [`HC_MAX`].
    pub fn slice(&self, index: usize) -> usize {
        self.base() + self.layout.window + index * self.layout.slice_len()
    }

    fn door<const OFF: usize>(&self) -> &'static AtomicU32 {
        self.head.word::<AtomicU32, OFF>()
    }

    fn ring<const DOOR: usize, const SLEEP: usize>(&self) -> Option<usize> {
        self.door::<DOOR>().fetch_add(1, Ordering::Release);
        fence(Ordering::SeqCst);
        let f = self.door::<SLEEP>();
        (f.load(Ordering::Relaxed) != 0 && f.swap(0, Ordering::AcqRel) != 0).then_some(self.base() + DOOR)
    }

    fn sleep<const DOOR: usize, const SLEEP: usize>(&self, seen: u32) -> DoorSleep {
        self.door::<SLEEP>().store(1, Ordering::Relaxed);
        fence(Ordering::SeqCst);
        let now = self.door::<DOOR>().load(Ordering::Acquire);
        if now != seen {
            self.door::<SLEEP>().store(0, Ordering::Relaxed);
            return DoorSleep::Retry;
        }
        DoorSleep::Wait { addr: self.base() + DOOR, expected: seen }
    }

    /// The kernel announced it sleeps on this word, so wake it (`SYS_FUTEX_WAKE`).
    pub fn ring_kernel(&self) -> Option<usize> {
        self.ring::<K_DOOR, K_SLEEP>()
    }

    /// `Some(addr)`: wake the driver's sleep on that word.
    pub fn ring_driver(&self) -> Option<usize> {
        self.ring::<D_DOOR, D_SLEEP>()
    }

    /// The word a driver sleeps on (`SYS_FUTEX_WAIT`) between rings of the driver door.
    pub fn driver_door_word(&self) -> &'static AtomicU32 {
        self.door::<D_DOOR>()
    }

    /// The word [`View::sleep_kernel`] waits on.
    pub fn kernel_door_word(&self) -> &'static AtomicU32 {
        self.door::<K_DOOR>()
    }

    pub fn kernel_door(&self) -> u32 {
        self.door::<K_DOOR>().load(Ordering::Acquire)
    }

    pub fn driver_door(&self) -> u32 {
        self.door::<D_DOOR>().load(Ordering::Acquire)
    }

    pub fn sleep_kernel(&self, seen: u32) -> DoorSleep {
        self.sleep::<K_DOOR, K_SLEEP>(seen)
    }

    pub fn sleep_driver(&self, seen: u32) -> DoorSleep {
        self.sleep::<D_DOOR, D_SLEEP>(seen)
    }

    pub fn woke_kernel(&self) {
        self.door::<K_SLEEP>().store(0, Ordering::Relaxed);
    }

    pub fn woke_driver(&self) {
        self.door::<D_SLEEP>().store(0, Ordering::Relaxed);
    }

    /// [`View::acked`]; never 0.
    pub fn say_hello(&self) -> u32 {
        let w = self.door::<HELLO>();
        let n = w.load(Ordering::Relaxed).wrapping_add(1).max(1);
        w.store(n, Ordering::Release);
        n
    }

    pub fn hello(&self) -> u32 {
        self.door::<HELLO>().load(Ordering::Acquire)
    }

    pub fn ack(&self, n: u32) {
        self.door::<ACK>().store(n, Ordering::Release);
    }

    pub fn acked(&self) -> u32 {
        self.door::<ACK>().load(Ordering::Acquire)
    }

    /// Kernel side, once and for good: no controller window will be mapped for this region.
    pub fn say_nothing_to_serve(&self) {
        self.door::<NOTHING>().store(1, Ordering::Release);
    }

    pub fn nothing_to_serve(&self) -> bool {
        self.door::<NOTHING>().load(Ordering::Acquire) != 0
    }

    /// Write a fresh header and empty rings in `mem`, which nobody else is using yet. `None` when they do not fit.
    pub fn create(mem: SharedMap<'static>, layout: Layout) -> Option<View> {
        let v = View::over(mem, layout)?;
        v.clear();
        Some(v)
    }

    /// Write a fresh header and empty rings, for a region whose other side has stopped.
    pub fn clear(&self) {
        let layout = &self.layout;
        let words = [
            MAGIC,
            VERSION as u64 | (MAX_PIPES as u64) << 32,
            PIPE_DEPTH as u64,
            layout.upper as u64,
            layout.upper_len as u64,
            layout.window as u64,
            layout.window_len as u64,
            layout.total as u64,
            HC_MAX as u64,
        ];
        for (w, v) in self.mem.cells::<AtomicU64>(0, words.len()).into_iter().flatten().zip(words) {
            w.store(v, Ordering::Relaxed);
        }
        self.req().init();
        self.rep().init();
        self.evt().init();
        for p in 0..MAX_PIPES {
            self.sub(p).init();
            self.comp(p).init();
        }
    }

    /// The kernel wrote the header; the driver still checks, so a stale region is not walked with these offsets.
    pub fn open(mem: SharedMap<'static>, upper_bytes: usize) -> Option<View> {
        let mut w = [0u64; HEADER_WORDS];
        for (slot, word) in w.iter_mut().zip(mem.cells::<AtomicU64>(0, HEADER_WORDS)?) {
            *slot = word.load(Ordering::Relaxed);
        }
        if w[0] != MAGIC || w[1] != (VERSION as u64 | (MAX_PIPES as u64) << 32) || w[2] != PIPE_DEPTH as u64 {
            return None;
        }
        if w[6] > MAX_WINDOW as u64 || upper_bytes > MAX_WINDOW || w[8] != HC_MAX as u64 {
            return None;
        }
        let layout = Layout::new(upper_bytes, w[6] as usize / HC_MAX);
        let same = w[6] as usize == layout.window_len
            && w[3] as usize == layout.upper
            && w[4] as usize == layout.upper_len
            && w[5] as usize == layout.window
            && w[7] as usize == layout.total;
        if same { View::over(mem, layout) } else { None }
    }
}
