// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`Dma`] and [`DmaBuf`]: memory a device reaches, as its driver sees it.
//!
//! A driver asks its device's domain for a buffer of a direction, tells the
//! device the buffer's bus address, and brackets each transfer with the two
//! syncs; on a device that snoops the CPU's caches both are nothing. Where the
//! memory comes from is the host's: the kernel hands out storage it maps
//! through the device's domain (`crates/drivers/dma`, the IOMMU behind it),
//! ring 3 a physically contiguous memory object bound to its `Device`
//! capability (`DEVICE_DMA_MAP`), which an IOMMU confines to those pages.
//!
//! A [`DmaBuf`] is a plain view (address, bus address, length): `Copy`, so a
//! driver keeps it in its state under whatever lock that state has. Using a
//! view after [`Dma::free`] is the driver's bug, as any pointer after a free.

pub use azos_dma::Direction;

/// Why a buffer was not handed out or given back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaError {
    /// No memory of that size is left.
    NoMemory,
    /// The domain refused the mapping, or the unmap.
    Refused,
    /// The device does not snoop the CPU's caches and this host cannot
    /// maintain them around a transfer.
    NonCoherent,
}

/// One buffer the device reaches.
pub trait DmaBuf: Copy {
    /// The CPU's address of byte 0.
    fn cpu(&self) -> *mut u8;
    /// The address the device is given for byte 0.
    fn bus(&self) -> u64;
    fn len(&self) -> usize;

    /// `[off, off + len)` was written by the CPU: the device may now move it
    /// `dir`. The direction is the call's, not the buffer's, so a driver
    /// that knows it writes a constant (a descriptor ring is both ways, a
    /// part of it only one) and the host's cache routine sees it folded.
    ///
    /// # Safety
    /// `off + len <= self.len()`, and the buffer has not been freed.
    unsafe fn sync_for_device(&self, off: usize, len: usize, dir: Direction);

    /// The device has finished moving `[off, off + len)` `dir`: the CPU may
    /// read what it wrote.
    ///
    /// # Safety
    /// As [`DmaBuf::sync_for_device`].
    unsafe fn sync_for_cpu(&self, off: usize, len: usize, dir: Direction);
}

/// The DMA reach of one device.
pub trait Dma {
    type Buf: DmaBuf;

    /// Whether the device snoops the CPU's caches (the syncs are then free).
    fn coherent(&self) -> bool;

    /// `len` bytes, zeroed, aligned to a page, the data moving `dir`.
    fn alloc(&self, len: usize, dir: Direction) -> Result<Self::Buf, DmaError>;

    /// End the device's reach of `buf`. The device must be stopped from using it.
    fn free(&self, buf: Self::Buf) -> Result<(), DmaError>;
}

impl<T: Dma + ?Sized> Dma for &T {
    type Buf = T::Buf;
    #[inline(always)]
    fn coherent(&self) -> bool {
        (**self).coherent()
    }
    #[inline(always)]
    fn alloc(&self, len: usize, dir: Direction) -> Result<Self::Buf, DmaError> {
        (**self).alloc(len, dir)
    }
    #[inline(always)]
    fn free(&self, buf: Self::Buf) -> Result<(), DmaError> {
        (**self).free(buf)
    }
}
