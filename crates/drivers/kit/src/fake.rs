// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Register file, port space, and clock a driver can run against on the host. Each logs what the driver did.

use crate::{Mmio, PortIo, Ticks, Width};
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};

/// `Mmio` for a model whose registers are all 32-bit (`rd` and `wr` on `u32`). Any other width is a driver bug and fails the test.
#[macro_export]
macro_rules! model32 {
    ($t:ty) => {
        impl $crate::Mmio for $t {
            fn load(&self, off: usize, w: $crate::Width) -> u64 {
                assert_eq!(w, $crate::Width::W32, "read of {off:#x}");
                self.rd(off) as u64
            }
            fn store(&self, off: usize, w: $crate::Width, v: u64) {
                assert_eq!(w, $crate::Width::W32, "write of {off:#x}");
                self.wr(off, v as u32)
            }
            fn base(&self) -> usize {
                0
            }
        }
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read { off: usize, width: u8, val: u64 },
    Write { off: usize, width: u8, val: u64 },
}

/// `N` register bytes, little-endian, like every ISA in the tree. A wider access is consecutive bytes, so a wrong width, offset, or byte order shows up.
/// `poke*` and `peek*` are the test's side. They are not logged.
pub struct FakeMmio<const N: usize> {
    base: usize,
    bytes: [Cell<u8>; N],
    log: RefCell<Vec<Access>>,
}

impl<const N: usize> FakeMmio<N> {
    pub fn new() -> Self {
        Self::at(0)
    }

    /// Block mapped at `base`.
    pub fn at(base: usize) -> Self {
        FakeMmio { base, bytes: [const { Cell::new(0) }; N], log: RefCell::new(Vec::new()) }
    }

    fn get(&self, off: usize, width: usize) -> u64 {
        (0..width).fold(0u64, |v, i| v | (self.bytes[off + i].get() as u64) << (8 * i))
    }

    fn put(&self, off: usize, width: usize, v: u64) {
        for i in 0..width {
            self.bytes[off + i].set((v >> (8 * i)) as u8);
        }
    }

    pub fn poke8(&self, off: usize, v: u8) {
        self.put(off, 1, v as u64)
    }
    pub fn poke32(&self, off: usize, v: u32) {
        self.put(off, 4, v as u64)
    }
    pub fn peek8(&self, off: usize) -> u8 {
        self.get(off, 1) as u8
    }
    pub fn peek32(&self, off: usize) -> u32 {
        self.get(off, 4) as u32
    }

    /// Accesses the driver made, in order. Clears the log.
    pub fn take_log(&self) -> Vec<Access> {
        core::mem::take(&mut *self.log.borrow_mut())
    }

    /// Offsets and values written, in order. Clears the log.
    pub fn take_writes(&self) -> Vec<(usize, u64)> {
        self.take_log()
            .into_iter()
            .filter_map(|a| match a {
                Access::Write { off, val, .. } => Some((off, val)),
                Access::Read { .. } => None,
            })
            .collect()
    }
}

impl<const N: usize> Default for FakeMmio<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Mmio for FakeMmio<N> {
    fn load(&self, off: usize, w: Width) -> u64 {
        let n = w.bytes();
        assert!(off % n == 0 && off + n <= N, "{n}-byte read at {off:#x} outside the {N:#x}-byte block");
        let val = self.get(off, n);
        self.log.borrow_mut().push(Access::Read { off, width: n as u8, val });
        val
    }

    fn base(&self) -> usize {
        self.base
    }

    fn store(&self, off: usize, w: Width, v: u64) {
        let n = w.bytes();
        assert!(off % n == 0 && off + n <= N, "{n}-byte write at {off:#x} outside the {N:#x}-byte block");
        let val = if n == 8 { v } else { v & ((1u64 << (8 * n)) - 1) };
        self.log.borrow_mut().push(Access::Write { off, width: n as u8, val });
        self.put(off, n, val);
    }
}

/// A port returns the last byte written, unless the test queued reads. Queued bytes come out in order, then the last one sticks, so a status port can move.
pub struct FakePorts {
    held: RefCell<Vec<(u16, u8)>>,
    queued: RefCell<Vec<(u16, Vec<u8>)>>,
    log: RefCell<Vec<PortAccess>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortAccess {
    In { port: u16, val: u8 },
    Out { port: u16, val: u8 },
}

impl FakePorts {
    pub fn new() -> Self {
        FakePorts { held: RefCell::new(Vec::new()), queued: RefCell::new(Vec::new()), log: RefCell::new(Vec::new()) }
    }

    /// Next reads of `port` return `bytes` in order, then repeat the last byte.
    pub fn queue(&self, port: u16, bytes: &[u8]) {
        self.queued.borrow_mut().push((port, bytes.to_vec()));
    }

    pub fn take_log(&self) -> Vec<PortAccess> {
        core::mem::take(&mut *self.log.borrow_mut())
    }
}

impl Default for FakePorts {
    fn default() -> Self {
        Self::new()
    }
}

impl PortIo for FakePorts {
    fn inb(&self, port: u16) -> u8 {
        let mut queued = self.queued.borrow_mut();
        let val = match queued.iter_mut().find(|(p, q)| *p == port && !q.is_empty()) {
            Some((_, q)) if q.len() > 1 => q.remove(0),
            Some((_, q)) => q[0],
            None => self.held.borrow().iter().find(|(p, _)| *p == port).map_or(0xff, |&(_, v)| v),
        };
        self.log.borrow_mut().push(PortAccess::In { port, val });
        val
    }

    fn outb(&self, port: u16, val: u8) {
        self.log.borrow_mut().push(PortAccess::Out { port, val });
        let mut held = self.held.borrow_mut();
        match held.iter_mut().find(|(p, _)| *p == port) {
            Some(slot) => slot.1 = val,
            None => held.push((port, val)),
        }
    }
}

/// Each read moves `step` ticks, so a bounded wait on the host ends after a known number of polls.
pub struct FakeTicks {
    now: Cell<u64>,
    step: u64,
    freq: u64,
}

impl FakeTicks {
    pub fn new(freq_hz: u64, step: u64) -> Self {
        FakeTicks { now: Cell::new(0), step, freq: freq_hz }
    }

    pub fn advance(&self, ticks: u64) {
        self.now.set(self.now.get() + ticks);
    }
}

impl Ticks for FakeTicks {
    fn now(&self) -> u64 {
        let v = self.now.get();
        self.now.set(v + self.step);
        v
    }
    fn freq_hz(&self) -> u64 {
        self.freq
    }
}

/// Deliveries coalesce until the next `wait`. One raised while masked is dropped.
/// With nothing pending, `wait` returns immediately. The test does not sit out a timeout.
pub struct FakeIrq {
    pending: Cell<bool>,
    masked: Cell<bool>,
    acks: Cell<u32>,
    held: Cell<bool>,
}

impl FakeIrq {
    pub fn new() -> Self {
        FakeIrq { pending: Cell::new(false), masked: Cell::new(false), acks: Cell::new(0), held: Cell::new(false) }
    }

    pub fn deliver(&self) {
        if !self.masked.get() {
            self.pending.set(true);
        }
    }

    /// Later acks return [`Ack::Held`] (budget spent) or [`Ack::Live`].
    pub fn hold(&self, held: bool) {
        self.held.set(held);
    }

    pub fn acks(&self) -> u32 {
        self.acks.get()
    }

    pub fn is_masked(&self) -> bool {
        self.masked.get()
    }
}

impl Default for FakeIrq {
    fn default() -> Self {
        Self::new()
    }
}

impl crate::Irq for FakeIrq {
    fn wait(&self, _timeout_us: u64) -> bool {
        self.pending.replace(false)
    }
    fn ack(&self) -> crate::Ack {
        self.acks.set(self.acks.get() + 1);
        if self.held.get() { crate::Ack::Held } else { crate::Ack::Live }
    }
    fn mask(&self) {
        self.masked.set(true);
        self.pending.set(false);
    }
    fn unmask(&self) {
        self.masked.set(false);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sync {
    ForDevice { bus: u64, off: usize, len: usize },
    ForCpu { bus: u64, off: usize, len: usize },
}

#[derive(Clone, Copy, Debug)]
pub struct FakeBuf {
    cpu: *mut u8,
    bus: u64,
    len: usize,
    log: *const RefCell<Vec<Sync>>,
}

impl FakeBuf {
    /// No buffer. A driver's state before bring-up.
    pub const IDLE: FakeBuf = FakeBuf { cpu: core::ptr::null_mut(), bus: 0, len: 0, log: core::ptr::null() };
}

impl crate::DmaBuf for FakeBuf {
    fn cpu(&self) -> *mut u8 {
        self.cpu
    }
    fn bus(&self) -> u64 {
        self.bus
    }
    fn len(&self) -> usize {
        self.len
    }
    unsafe fn sync_for_device(&self, off: usize, len: usize, _dir: crate::Direction) {
        assert!(off + len <= self.len, "sync of {off:#x}+{len:#x} past the {:#x}-byte buffer", self.len);
        // SAFETY: the log outlives every buffer (`FakeDma` is leaked by `new`).
        unsafe { &*self.log }.borrow_mut().push(Sync::ForDevice { bus: self.bus, off, len });
    }
    unsafe fn sync_for_cpu(&self, off: usize, len: usize, _dir: crate::Direction) {
        assert!(off + len <= self.len, "sync of {off:#x}+{len:#x} past the {:#x}-byte buffer", self.len);
        // SAFETY: as `sync_for_device`.
        unsafe { &*self.log }.borrow_mut().push(Sync::ForCpu { bus: self.bus, off, len });
    }
}

/// Heap buffers a device can DMA. Bus addresses count up from `bus_base`, a page apart. Every sync is logged. At most `cap` bytes are outstanding.
pub struct FakeDma {
    bus_base: u64,
    next: Cell<u64>,
    out: Cell<usize>,
    cap: usize,
    coherent: bool,
    log: RefCell<Vec<Sync>>,
    freed: RefCell<Vec<u64>>,
}

impl FakeDma {
    /// Leaked so each buffer's view of the log stays valid for the test.
    pub fn new(bus_base: u64, cap: usize, coherent: bool) -> &'static FakeDma {
        alloc::boxed::Box::leak(alloc::boxed::Box::new(FakeDma {
            bus_base,
            next: Cell::new(0),
            out: Cell::new(0),
            cap,
            coherent,
            log: RefCell::new(Vec::new()),
            freed: RefCell::new(Vec::new()),
        }))
    }

    pub fn take_syncs(&self) -> Vec<Sync> {
        core::mem::take(&mut *self.log.borrow_mut())
    }

    pub fn freed(&self) -> Vec<u64> {
        self.freed.borrow().clone()
    }
}

impl crate::Dma for FakeDma {
    type Buf = FakeBuf;
    fn coherent(&self) -> bool {
        self.coherent
    }
    fn alloc(&self, len: usize, _dir: crate::Direction) -> Result<FakeBuf, crate::DmaError> {
        let pages = len.div_ceil(4096).max(1);
        if self.out.get() + pages * 4096 > self.cap {
            return Err(crate::DmaError::NoMemory);
        }
        let mem: &'static mut [u8] = alloc::vec![0u8; pages * 4096 + 4096].leak();
        let off = (4096 - (mem.as_ptr() as usize & 4095)) & 4095;
        let bus = self.bus_base + self.next.get();
        self.next.set(self.next.get() + (pages * 4096) as u64);
        self.out.set(self.out.get() + pages * 4096);
        Ok(FakeBuf { cpu: mem[off..].as_mut_ptr(), bus, len, log: &self.log })
    }
    fn free(&self, buf: FakeBuf) -> Result<(), crate::DmaError> {
        let mut freed = self.freed.borrow_mut();
        if freed.contains(&buf.bus) {
            return Err(crate::DmaError::Refused);
        }
        freed.push(buf.bus);
        self.out.set(self.out.get() - buf.len.div_ceil(4096).max(1) * 4096);
        Ok(())
    }
}

/// 4 KiB of config space for one function. Writes stick. Each one is logged as (offset, value).
pub struct FakePci {
    dwords: [Cell<u32>; 1024],
    writes: RefCell<Vec<(u16, u32)>>,
}

impl FakePci {
    pub fn new() -> Self {
        FakePci { dwords: [const { Cell::new(0) }; 1024], writes: RefCell::new(Vec::new()) }
    }

    pub fn poke32(&self, off: u16, v: u32) {
        self.dwords[off as usize / 4].set(v)
    }

    pub fn peek32(&self, off: u16) -> u32 {
        self.dwords[off as usize / 4].get()
    }

    pub fn take_writes(&self) -> Vec<(u16, u32)> {
        core::mem::take(&mut *self.writes.borrow_mut())
    }
}

impl Default for FakePci {
    fn default() -> Self {
        Self::new()
    }
}

impl crate::PciConfig for FakePci {
    fn read32(&self, off: u16) -> u32 {
        assert!(off % 4 == 0 && off < 4096, "config read at {off:#x}");
        self.dwords[off as usize / 4].get()
    }
    fn write32(&mut self, off: u16, val: u32) {
        assert!(off % 4 == 0 && off < 4096, "config write at {off:#x}");
        self.writes.borrow_mut().push((off, val));
        self.dwords[off as usize / 4].set(val)
    }
}
