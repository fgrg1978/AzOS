// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Cycles stay inside this driver's PCI function. Offsets are counted from its header.

pub trait PciConfig {
    /// `off` is 4-byte aligned.
    fn read32(&self, off: u16) -> u32;
    /// `off` is 4-byte aligned, same as the read.
    fn write32(&mut self, off: u16, val: u32);

    #[inline(always)]
    fn read16(&self, off: u16) -> u16 {
        (self.read32(off & !3) >> ((off & 2) * 8)) as u16
    }

    #[inline(always)]
    fn read8(&self, off: u16) -> u8 {
        (self.read32(off & !3) >> ((off & 3) * 8)) as u8
    }
}

impl<T: PciConfig + ?Sized> PciConfig for &mut T {
    #[inline(always)]
    fn read32(&self, off: u16) -> u32 {
        (**self).read32(off)
    }
    #[inline(always)]
    fn write32(&mut self, off: u16, val: u32) {
        (**self).write32(off, val)
    }
}
