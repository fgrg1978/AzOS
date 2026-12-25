// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! DMA buffers for `azos_drvkit::Dma`, carved from one run of pages a device.
//! Kconfig sizes the run. The first bring-up takes it from the page allocator, so a device that is not there costs none.

use super::Dma;
use azos_dma::Direction;
use azos_drvkit::{DmaBuf, DmaError};
use azos_sync::SpinLock;
use core::cell::Cell;

/// A translating domain maps whole pages, and a device write must not share a page with driver state.
const PAGE: usize = 4096;

/// `N` bytes of whole pages, kept from the first bring-up on. Holds their physical address, 0 until then.
pub struct Storage<const N: usize>(SpinLock<usize>);

impl<const N: usize> Storage<N> {
    pub const fn new() -> Self {
        Storage(SpinLock::new(0))
    }

    /// All of it at or below physical address `limit`. Pages taken for a device that reaches further are refused to one that does not.
    fn base(&self, limit: u64) -> Result<*mut u8, DmaError> {
        let mut at = self.0.lock();
        if *at == 0 {
            *at = azos_dma::alloc_below(&azos_mm::dma_pages::DmaPages, limit, N).map_err(|_| DmaError::NoMemory)? as usize;
        }
        if limit != u64::MAX && (*at + N - 1) as u64 > limit {
            return Err(DmaError::Refused);
        }
        Ok(azos_mm::addr::phys_to_virt(*at) as *mut u8)
    }
}

impl<const N: usize> Default for Storage<N> {
    fn default() -> Self {
        Self::new()
    }
}

pub const fn storage_bytes(lens: &[usize]) -> usize {
    let mut i = 0;
    let mut n = 0;
    while i < lens.len() {
        n += lens[i].div_ceil(PAGE) * PAGE;
        i += 1;
    }
    n
}

#[derive(Clone, Copy)]
pub struct KernelBuf {
    cpu: *mut u8,
    bus: u64,
    len: usize,
    dma: Dma,
}

impl KernelBuf {
    /// No buffer: what a driver's `static` state holds before bring-up.
    pub const IDLE: KernelBuf = KernelBuf { cpu: core::ptr::null_mut(), bus: 0, len: 0, dma: Dma::fallback() };
}

impl DmaBuf for KernelBuf {
    #[inline(always)]
    fn cpu(&self) -> *mut u8 {
        self.cpu
    }
    #[inline(always)]
    fn bus(&self) -> u64 {
        self.bus
    }
    #[inline(always)]
    fn len(&self) -> usize {
        self.len
    }
    #[inline(always)]
    unsafe fn sync_for_device(&self, off: usize, len: usize, dir: Direction) {
        // SAFETY: the caller keeps `[off, off + len)` inside the buffer, which is mapped kernel memory.
        unsafe { self.dma.sync_for_device(self.cpu.wrapping_add(off), len, dir) }
    }
    #[inline(always)]
    unsafe fn sync_for_cpu(&self, off: usize, len: usize, dir: Direction) {
        // SAFETY: as `sync_for_device`.
        unsafe { self.dma.sync_for_cpu(self.cpu.wrapping_add(off), len, dir) }
    }
}

/// Buffers from one [`Storage`], each the next pages of it.
pub struct KernelDma {
    dma: Dma,
    base: *mut u8,
    size: usize,
    next: Cell<usize>,
    /// The domain did not confirm taking a buffer back.
    kept: Cell<bool>,
}

impl KernelDma {
    /// Carved from the start of `storage`. A second bring-up hands out the same bytes. `mask`: the highest bus address the
    /// device reaches. `NoMemory` when no pages below it can be had.
    pub fn new<const N: usize>(dma: Dma, storage: &'static Storage<N>, mask: u64) -> Result<KernelDma, DmaError> {
        Ok(KernelDma { dma, base: storage.base(dma.domain.cpu_limit(mask))?, size: N, next: Cell::new(0), kept: Cell::new(false) })
    }

    /// Once its buffers went back: whether the device reaches nothing of the storage any more, the flush those unmaps owed included.
    pub fn let_go(&self) -> bool {
        self.dma.settle().is_ok() && !self.kept.get()
    }

    pub fn domain(&self) -> Dma {
        self.dma
    }
}

impl azos_drvkit::Dma for KernelDma {
    type Buf = KernelBuf;

    fn coherent(&self) -> bool {
        self.dma.coherent()
    }

    fn alloc(&self, len: usize, dir: Direction) -> Result<KernelBuf, DmaError> {
        let at = self.next.get();
        let span = len.div_ceil(PAGE).max(1) * PAGE;
        if len == 0 || span > self.size - at {
            return Err(DmaError::NoMemory);
        }
        let cpu = self.base.wrapping_add(at);
        // SAFETY: `[cpu, cpu + len)` is inside the storage and handed out by no earlier call of this reach. The device is given it only below.
        unsafe {
            azos_dma::cache::write_for_device(self.dma.domain, cpu as usize, len, dir, || {
                if !cfg!(feature = "kit-dma-no-zero-canary") {
                    core::ptr::write_bytes(cpu, 0, len)
                }
            })
        };
        let bus = self.dma.map(cpu as *const u8, len, dir).map_err(|e| {
            self.kept.set(self.kept.get() || e == azos_dma::DmaError::MaybeMapped);
            DmaError::Refused
        })?;
        self.next.set(at + span);
        Ok(KernelBuf { cpu, bus, len, dma: self.dma })
    }

    fn free(&self, buf: KernelBuf) -> Result<(), DmaError> {
        self.dma.unmap(buf.bus, buf.len).map_err(|_| {
            self.kept.set(true);
            DmaError::Refused
        })?;
        let span = buf.len.div_ceil(PAGE).max(1) * PAGE;
        if buf.cpu.wrapping_add(span) == self.base.wrapping_add(self.next.get()) {
            self.next.set(self.next.get() - span);
        }
        Ok(())
    }
}
