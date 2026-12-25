// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Cycles stay inside this driver's PCI function. Offsets are counted from its header.

pub trait PciConfig {
    /// `off` is 4-byte aligned.
    fn read32(&self, off: u16) -> u32;
    /// `off` is 4-byte aligned, same as the read.
    fn write32(&mut self, off: u16, val: u32);

    /// Set the Command bits `set` and clear `clear`, as one read-modify-write. A view of a space with other writers of the register
    /// (a hot-plug stop, the handler of a shared line) goes through the lock they take; [`rmw_command`] is the plain body.
    fn update_command(&mut self, set: u16, clear: u16) {
        rmw_command(self, set, clear)
    }

    #[inline(always)]
    fn read16(&self, off: u16) -> u16 {
        (self.read32(off & !3) >> ((off & 2) * 8)) as u16
    }

    #[inline(always)]
    fn read8(&self, off: u16) -> u8 {
        (self.read32(off & !3) >> ((off & 3) * 8)) as u8
    }
}

const OFF_COMMAND: u16 = 0x04;

/// The read-modify-write of [`PciConfig::update_command`]. Status, the upper half of the dword, clears where a 1 is written: it gets 0.
pub fn rmw_command<P: PciConfig + ?Sized>(f: &mut P, set: u16, clear: u16) {
    let cur = f.read16(OFF_COMMAND);
    f.write32(OFF_COMMAND, u32::from((cur | set) & !clear));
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
    #[inline(always)]
    fn update_command(&mut self, set: u16, clear: u16) {
        (**self).update_command(set, clear)
    }
}
