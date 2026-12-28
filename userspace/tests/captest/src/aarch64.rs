// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! aarch64's addresses and numbers for the checks, under the names the other ISAs give theirs.

#![cfg(target_arch = "aarch64")]

impl super::Isa {
    /// Pages of the kernel's devices, which no program may unmap.
    pub(crate) const KERNEL_CRITICAL: [(&'static [u8], u64); 3] = [
        (b"munmap(GICD) is refused", 0x0800_0000u64),
        (b"munmap(GICR) is refused", 0x080A_0000u64),
        (b"munmap(UART) is refused", 0x0900_0000u64),
    ];

    /// SPI 1000: past the GICv3 distributor's `ITLinesNumber`.
    pub(crate) const ABSENT_IRQ: u32 = 1000;
}
