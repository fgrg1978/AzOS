// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Traits a driver uses to reach the machine: [`Mmio`], [`PortIo`], [`I2cDev`], [`Ticks`], [`Irq`], [`Dma`], [`PciConfig`]. Always compiled in.
//! An impl exists only where the machine has the hardware. With `fake`, every access is logged so a test can check the register sequence.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

pub const API_LEVEL: u16 = 5;

#[cfg(feature = "fake")]
extern crate alloc;

pub mod az;
#[cfg(feature = "fake")]
pub mod fake;
mod dma;
mod irq;
mod pci;
#[cfg(feature = "ring3")]
pub mod ring3;
pub use dma::{Direction, Dma, DmaBuf, DmaError};
pub use irq::{Ack, Irq};
pub use pci::{rmw_command, PciConfig};
#[cfg(feature = "az-module")]
pub mod module;
#[cfg(feature = "window")]
mod window;
#[cfg(feature = "window")]
pub use window::Window;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Width {
    W8,
    W16,
    W32,
    W64,
}

impl Width {
    pub const fn bytes(self) -> usize {
        match self {
            Width::W8 => 1,
            Width::W16 => 2,
            Width::W32 => 4,
            Width::W64 => 8,
        }
    }
}

macro_rules! typed_accessors {
    ($($t:ty, $read:ident, $write:ident, $w:ident;)*) => {$(
        #[inline(always)]
        fn $read(&self, off: usize) -> $t {
            self.load(off, Width::$w) as $t
        }
        #[inline(always)]
        fn $write(&self, off: usize, v: $t) {
            self.store(off, Width::$w, v as u64)
        }
    )*};
}

/// Device register block. `off` is a byte offset from the base, aligned to the access width.
/// Each `read*` or `write*` is a single access of that width.
pub trait Mmio {
    /// Read `w` bytes at `off` and zero-extend.
    fn load(&self, off: usize, w: Width) -> u64;
    /// Write the low `w` bytes of `v` at `off`, as one access.
    fn store(&self, off: usize, w: Width, v: u64);
    /// Mapped base. The DMA registry names the device by this.
    fn base(&self) -> usize;

    typed_accessors! {
        u8,  read8,  write8,  W8;
        u16, read16, write16, W16;
        u32, read32, write32, W32;
        u64, read64, write64, W64;
    }

    /// Two 32-bit accesses, low half first. Virtio-pci common config requires that order.
    #[inline(always)]
    fn read64_lo_hi(&self, off: usize) -> u64 {
        self.read32(off) as u64 | (self.read32(off + 4) as u64) << 32
    }
    #[inline(always)]
    fn write64_lo_hi(&self, off: usize, v: u64) {
        self.write32(off, v as u32);
        self.write32(off + 4, (v >> 32) as u32)
    }
}

impl<T: Mmio + ?Sized> Mmio for &T {
    #[inline(always)]
    fn load(&self, off: usize, w: Width) -> u64 {
        (**self).load(off, w)
    }
    #[inline(always)]
    fn store(&self, off: usize, w: Width, v: u64) {
        (**self).store(off, w, v)
    }
    #[inline(always)]
    fn base(&self) -> usize {
        (**self).base()
    }
}

/// x86 port I/O. Other ISAs have no port space, and no impl.
pub trait PortIo {
    fn inb(&self, port: u16) -> u8;
    fn outb(&self, port: u16, v: u8);
}

impl<T: PortIo + ?Sized> PortIo for &T {
    #[inline(always)]
    fn inb(&self, port: u16) -> u8 {
        (**self).inb(port)
    }
    #[inline(always)]
    fn outb(&self, port: u16, v: u8) {
        (**self).outb(port, v)
    }
}

/// One device on an I2C bus. Transfers use the register form.
pub trait I2cDev {
    /// `data` starts with the register address. `true` if the device accepted it.
    fn write(&mut self, data: &[u8]) -> bool;
    /// `buf.len()` bytes from `reg`. `true` only when the whole transfer completes.
    fn read(&mut self, reg: u8, buf: &mut [u8]) -> bool;
}

/// Monotonic clock a driver uses to bound a wait.
pub trait Ticks {
    /// Current count. It never goes backwards, and it wraps after 2^64 ticks.
    fn now(&self) -> u64;
    /// Tick rate, in hertz.
    fn freq_hz(&self) -> u64;

    /// Current count, in microseconds.
    fn now_us(&self) -> u64 {
        let (t, f) = (self.now(), self.freq_hz());
        (t / f) * 1_000_000 + (t % f) * 1_000_000 / f
    }

    /// Ticks covering `us` microseconds. Rounds up, then saturates.
    fn ticks_for_us(&self, us: u64) -> u64 {
        (us as u128 * self.freq_hz() as u128).div_ceil(1_000_000).min(u64::MAX as u128) as u64
    }

    /// True if `done` returns true. Tried at least once, then once more after the deadline.
    /// The extra poll covers a deschedule that runs past the bound.
    fn wait_us(&self, us: u64, mut done: impl FnMut() -> bool) -> bool {
        let start = self.now();
        let span = self.ticks_for_us(us);
        loop {
            if done() {
                return true;
            }
            if self.now().wrapping_sub(start) >= span {
                return done();
            }
        }
    }
}

impl<T: Ticks + ?Sized> Ticks for &T {
    #[inline(always)]
    fn now(&self) -> u64 {
        (**self).now()
    }
    #[inline(always)]
    fn freq_hz(&self) -> u64 {
        (**self).freq_hz()
    }
}
