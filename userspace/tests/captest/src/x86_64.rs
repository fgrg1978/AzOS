// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! x86_64's addresses and numbers for the checks, under the names the other ISAs give theirs.

#![cfg(target_arch = "x86_64")]

impl super::Isa {
    /// Pages of the kernel's devices, which no program may unmap.
    /// QEMU microvm: the local APIC, the I/O APIC, and the first virtio-mmio slot, which holds the boot volume. The console
    /// is port I/O, so there is no UART page to unmap.
    pub(crate) const KERNEL_CRITICAL: [(&'static [u8], u64); 3] = [
        (b"munmap(LAPIC) is refused", 0xFEE0_0000u64),
        (b"munmap(IOAPIC) is refused", 0xFEC0_0000u64),
        (b"munmap(virtio-mmio) is refused", 0xFEB0_0000u64),
    ];

    /// GSI 1000: an I/O APIC has 24 inputs (the topology's x86_64 placeholder).
    pub(crate) const ABSENT_IRQ: u32 = 1000;
}
