// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! riscv64's addresses and numbers for the checks, under the names the other ISAs give theirs.

#![cfg(target_arch = "riscv64")]

impl super::Isa {
    /// Pages of the kernel's devices, which no program may unmap.
    pub(crate) const KERNEL_CRITICAL: [(&'static [u8], u64); 3] = [
        (b"munmap(CLINT) is refused", 0x0200_0000u64),
        (b"munmap(PLIC) is refused",  0x0C00_0000u64),
        (b"munmap(UART) is refused",  0x1000_0000u64),
    ];

    /// Inside the capability range, not implemented by QEMU `virt`: PLIC
    /// source 100. The PLIC has 1..=95, the APLIC 1..=96.
    pub(crate) const ABSENT_IRQ: u32 = 100;
}
