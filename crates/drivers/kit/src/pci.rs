// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`PciConfig`]: the configuration space of the one PCI function a driver
//! holds.
//!
//! A driver is given its own function, not the bus: offsets are from the
//! function's header, and no call names another function. The enumerator
//! keeps the bus (`azos_pci::ConfigSpace`) and assigns the BARs; the driver
//! uses this view for what is the device's own (its interrupt message, its
//! capabilities).

pub trait PciConfig {
    /// The dword at `off` (4-byte aligned).
    fn read32(&self, off: u16) -> u32;
    /// Write the dword at `off` (4-byte aligned).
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
