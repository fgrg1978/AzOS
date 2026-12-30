// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An address as a fault line may show it. The console and the log are read by who must not learn where the kernel lies: with
//! Kconfig `KASLR_PRINT_SLIDE` off, an address inside the image is its offset, which the symbol tools take, and any other
//! address of the kernel is not given. An address of a program is shown as it is.

use core::fmt;

pub struct Shown {
    addr: u64,
    /// First address of the image and the one past its last.
    image: (u64, u64),
    plain: bool,
}

impl Shown {
    pub const fn new(addr: u64, image: (u64, u64), plain: bool) -> Self {
        Self { addr, image, plain }
    }
}

impl fmt::Display for Shown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.plain {
            write!(f, "{:#x}", self.addr)
        } else if self.addr >= self.image.0 && self.addr < self.image.1 {
            write!(f, "image+{:#x}", self.addr - self.image.0)
        } else if self.addr >> 63 != 0 {
            f.write_str("(kernel address)")
        } else {
            write!(f, "{:#x}", self.addr)
        }
    }
}
