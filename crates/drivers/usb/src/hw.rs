// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the driver needs from the machine: [`Regs`] (the controller window),
//! [`Memory`] (DMA already mapped under the device's mask) and [`Clock`].
//! The kernel implements them in `kernel/src/boot/usb.rs`.

use azos_drvkit::Mmio;
use core::ptr;

/// Register window. Offsets are bytes from the capability registers. A 64-bit
/// register is two 32-bit writes, low first ([`Mmio::write64_lo_hi`]): xHCI
/// allows it, so a bus that cannot store 64 bits needs no special case.
pub trait Regs: Mmio {}

impl<M: Mmio + ?Sized> Regs for M {}

/// Time. The driver waits in small steps, so a clock that advances only in [`Clock::delay_us`] is enough for a test.
pub trait Clock {
    fn now_us(&self) -> u64;
    fn delay_us(&self, us: u32);
}

/// DMA memory: CPU address, bus address, length. Copyable; whoever allocated it frees it.
#[derive(Clone, Copy, Debug)]
pub struct DmaBuf {
    cpu: *mut u8,
    bus: u64,
    len: usize,
}

// SAFETY: a `DmaBuf` is an address pair; the memory behind it is accessed
// only by volatile word accesses and by the device, never through a Rust
// reference.
unsafe impl Send for DmaBuf {}

impl DmaBuf {
    /// `cpu` and `bus` name the same `len` bytes.
    ///
    /// # Safety
    /// `cpu` must be mapped, writable memory of `len` bytes for as long as the
    /// value is used.
    pub const unsafe fn new(cpu: *mut u8, bus: u64, len: usize) -> Self {
        DmaBuf { cpu, bus, len }
    }
    pub const EMPTY: DmaBuf = DmaBuf { cpu: ptr::null_mut(), bus: 0, len: 0 };

    pub fn cpu(&self) -> *mut u8 {
        self.cpu
    }
    pub fn bus(&self) -> u64 {
        self.bus
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// Bus address of byte `off`.
    pub fn bus_at(&self, off: usize) -> u64 {
        self.bus + off as u64
    }
    /// The `len` bytes at `off`, as a buffer of their own.
    pub fn sub(&self, off: usize, len: usize) -> DmaBuf {
        assert!(off.checked_add(len).is_some_and(|e| e <= self.len), "DmaBuf::sub out of range");
        DmaBuf { cpu: self.cpu.wrapping_add(off), bus: self.bus + off as u64, len }
    }

    pub fn r32(&self, off: usize) -> u32 {
        assert!(off + 4 <= self.len && off % 4 == 0);
        // SAFETY: in range (checked) of memory `new` promised is mapped; the
        // device may write it, hence volatile.
        unsafe { ptr::read_volatile(self.cpu.add(off) as *const u32) }
    }
    pub fn w32(&self, off: usize, v: u32) {
        assert!(off + 4 <= self.len && off % 4 == 0);
        // SAFETY: as for `r32`.
        unsafe { ptr::write_volatile(self.cpu.add(off) as *mut u32, v) }
    }
    pub fn r64(&self, off: usize) -> u64 {
        self.r32(off) as u64 | (self.r32(off + 4) as u64) << 32
    }
    pub fn w64(&self, off: usize, v: u64) {
        self.w32(off, v as u32);
        self.w32(off + 4, (v >> 32) as u32);
    }
    pub fn zero(&self) {
        let mut o = 0;
        while o < self.len {
            self.w32(o, 0);
            o += 4;
        }
    }
    /// Copy `out.len()` bytes from `off` (bytewise, so any alignment).
    pub fn read_bytes(&self, off: usize, out: &mut [u8]) {
        assert!(off + out.len() <= self.len);
        for (i, b) in out.iter_mut().enumerate() {
            // SAFETY: in range (checked).
            *b = unsafe { ptr::read_volatile(self.cpu.add(off + i)) };
        }
    }
    pub fn write_bytes(&self, off: usize, data: &[u8]) {
        assert!(off + data.len() <= self.len);
        for (i, b) in data.iter().enumerate() {
            // SAFETY: in range (checked).
            unsafe { ptr::write_volatile(self.cpu.add(off + i), *b) };
        }
    }
}

/// DMA memory for the controller.
pub trait Memory {
    /// Zeroed, contiguous `len` bytes (a multiple of 4 KiB), aligned to `align`,
    /// mapped, and entirely under `mask`. Cleaned so a non-snooping device sees
    /// the zeroes. `None` when none is free.
    fn alloc_region(&self, len: usize, align: usize, mask: u64) -> Option<DmaBuf>;
    /// Give a block back (unmapped first).
    fn free_region(&self, b: DmaBuf);
    /// The controller died without proof it stopped: `free_region` leaks until reboot.
    fn quarantine(&self);
    /// Start enforcing the DMA domain, once, before the controller runs. `false`: it would not start.
    fn enable(&self) -> bool;
    /// Clean `[cpu, cpu + len)` before the device reads it. A no-op when the device is coherent.
    fn to_device(&self, cpu: *const u8, len: usize);
    /// Drop stale lines on `[cpu, cpu + len)` after the device wrote it. A no-op when coherent.
    fn from_device(&self, cpu: *const u8, len: usize);
    /// CPU address of `len` bytes at bus `bus`, for a bounce copy (`crate::dwc2`). `None`: refuse the transfer.
    fn cpu_of(&self, _bus: u64, _len: usize) -> Option<*mut u8> {
        None
    }
}

/// One arena page: the xHCI minimum, and what every context, ring and table below fits in.
pub const PAGE: usize = 4096;

/// Arena pages: fixed controller tables, then a device context and endpoint-0 ring per device, and one transfer ring per pipe.
pub const ARENA_PAGES: usize = 8 + 2 * crate::MAX_DEVICES + crate::MAX_PIPES;
const ARENA_WORDS: usize = ARENA_PAGES.div_ceil(64);

/// Page allocator inside the one DMA region the controller owns.
pub struct Arena {
    base: DmaBuf,
    used: [u64; ARENA_WORDS],
}

impl Arena {
    /// Arena over `region`. At least [`ARENA_PAGES`] pages are used; the rest is wasted.
    pub fn new(region: DmaBuf) -> Option<Arena> {
        if region.len() < ARENA_PAGES * PAGE {
            return None;
        }
        Some(Arena { base: region, used: [0; ARENA_WORDS] })
    }

    /// One zeroed page, cleaned so a non-snooping controller cannot see a stale TRB cycle bit. `None` when all are in use.
    pub fn page<M: Memory>(&mut self, m: &M) -> Option<DmaBuf> {
        for p in 0..ARENA_PAGES {
            let (w, b) = (p / 64, p % 64);
            if self.used[w] & (1 << b) == 0 {
                self.used[w] |= 1 << b;
                let page = self.base.sub(p * PAGE, PAGE);
                page.zero();
                #[cfg(not(feature = "canary-arena-clean"))]
                m.to_device(page.cpu(), PAGE);
                #[cfg(feature = "canary-arena-clean")]
                let _ = m;
                return Some(page);
            }
        }
        None
    }

    /// Give a page back. A page that is not in use is ignored, so a double free cannot free someone else's.
    pub fn release(&mut self, page: DmaBuf) {
        let off = page.bus().wrapping_sub(self.base.bus()) as usize;
        if off % PAGE != 0 || off / PAGE >= ARENA_PAGES {
            return;
        }
        let p = off / PAGE;
        self.used[p / 64] &= !(1 << (p % 64));
    }

    pub fn free_pages(&self) -> usize {
        ARENA_PAGES - self.used.iter().map(|w| w.count_ones() as usize).sum::<usize>()
    }

    pub fn region(&self) -> DmaBuf {
        self.base
    }
}
