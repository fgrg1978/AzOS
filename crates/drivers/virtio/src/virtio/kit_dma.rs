// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel host of `azos_drvkit::Dma`: buffers carved from storage a driver
//! declares in `.bss` ([`Storage`]), mapped through the device's DMA domain
//! ([`Dma`]) and synced through it.
//!
//! A kernel driver's DMA memory is sized by Kconfig and lives as long as the
//! kernel, so it is storage in the image, not the page allocator's: no
//! allocation that can fail at bring-up, and the same `.bss` the driver had
//! when it mapped its statics itself.

use super::Dma;
use azos_dma::Direction;
use azos_drvkit::{DmaBuf, DmaError};
use core::cell::{Cell, UnsafeCell};

/// The page buffers are aligned to: a translating domain maps whole pages,
/// and what the device writes must not share one with the driver's state.
const PAGE: usize = 4096;

/// `N` bytes a driver's buffers are carved from.
#[repr(C, align(4096))]
pub struct Storage<const N: usize>(UnsafeCell<[u8; N]>);

// SAFETY: the bytes are handed out once each ([`KernelDma::alloc`]); who may
// touch a buffer is the driver's own rule, as for any DMA memory.
unsafe impl<const N: usize> Sync for Storage<N> {}

impl<const N: usize> Storage<N> {
    pub const fn new() -> Self {
        Storage(UnsafeCell::new([0; N]))
    }
}

impl<const N: usize> Default for Storage<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Bytes that hold buffers of `lens`, each rounded up to whole pages.
pub const fn storage_bytes(lens: &[usize]) -> usize {
    let mut i = 0;
    let mut n = 0;
    while i < lens.len() {
        n += lens[i].div_ceil(PAGE) * PAGE;
        i += 1;
    }
    n
}

/// One buffer: where the CPU and the device see it, and the domain its syncs
/// go through.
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
        // SAFETY: the caller keeps `[off, off + len)` inside the buffer, which
        // is mapped kernel memory.
        unsafe { self.dma.sync_for_device(self.cpu.wrapping_add(off), len, dir) }
    }
    #[inline(always)]
    unsafe fn sync_for_cpu(&self, off: usize, len: usize, dir: Direction) {
        // SAFETY: as `sync_for_device`.
        unsafe { self.dma.sync_for_cpu(self.cpu.wrapping_add(off), len, dir) }
    }
}

/// A device's reach over one [`Storage`]: each buffer the next pages of it.
pub struct KernelDma {
    dma: Dma,
    base: *mut u8,
    size: usize,
    next: Cell<usize>,
}

impl KernelDma {
    /// The device behind `dma`, its buffers carved from `storage` from the
    /// start: a bring-up that is run again hands out the same bytes again.
    pub fn new<const N: usize>(dma: Dma, storage: &'static Storage<N>) -> KernelDma {
        KernelDma { dma, base: storage.0.get() as *mut u8, size: N, next: Cell::new(0) }
    }

    /// The domain, for what only the kernel host does with it (`enable`,
    /// `allow_msi`).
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
        // SAFETY: `[cpu, cpu + len)` is inside the storage and handed out by
        // no earlier call of this reach; the device is given it only below.
        unsafe {
            azos_dma::cache::write_for_device(self.dma.domain, cpu as usize, len, dir, || {
                if !cfg!(feature = "kit-dma-no-zero-canary") {
                    core::ptr::write_bytes(cpu, 0, len)
                }
            })
        };
        let bus = self.dma.map(cpu as *const u8, len, dir).map_err(|_| DmaError::Refused)?;
        self.next.set(at + span);
        Ok(KernelBuf { cpu, bus, len, dma: self.dma })
    }

    fn free(&self, buf: KernelBuf) -> Result<(), DmaError> {
        self.dma.unmap(buf.bus, buf.len).map_err(|_| DmaError::Refused)?;
        let span = buf.len.div_ceil(PAGE).max(1) * PAGE;
        if buf.cpu.wrapping_add(span) == self.base.wrapping_add(self.next.get()) {
            self.next.set(self.next.get() - span);
        }
        Ok(())
    }
}
