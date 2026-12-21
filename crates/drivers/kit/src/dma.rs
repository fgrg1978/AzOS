// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`DmaBuf`] is only a view. Use after [`Dma::free`] is the driver's bug. Both syncs do nothing when the device snoops.

pub use azos_dma::Direction;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaError {
    NoMemory,
    /// Domain refused the map, or the unmap.
    Refused,
    /// Device does not snoop, and this host cannot keep the caches coherent.
    NonCoherent,
}

pub trait DmaBuf: Copy {
    fn cpu(&self) -> *mut u8;
    fn bus(&self) -> u64;
    fn len(&self) -> usize;

    /// `dir` belongs to this call, not the buffer, so a constant folds into the cache op.
    /// # Safety
    /// `off + len <= self.len()`, and the buffer has not been freed.
    unsafe fn sync_for_device(&self, off: usize, len: usize, dir: Direction);

    /// # Safety
    /// Same contract as [`DmaBuf::sync_for_device`].
    unsafe fn sync_for_cpu(&self, off: usize, len: usize, dir: Direction);
}

pub trait Dma {
    type Buf: DmaBuf;

    fn coherent(&self) -> bool;

    /// `len` bytes, zeroed and page-aligned, for data moving `dir`.
    fn alloc(&self, len: usize, dir: Direction) -> Result<Self::Buf, DmaError>;

    /// The device must already have stopped using `buf`.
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
