// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! riscv64 device windows `boot::early_main` maps before the kernel table
//! goes live (the `kernel_mmio_windows` hook): the interrupt controller,
//! then QEMU virt's fixed windows.

/// The interrupt controller, the timer block and QEMU virt's devices,
/// identity-mapped by `early_main` before `enable_paging` (after the
/// console).
#[inline(always)]
pub(crate) fn kernel_mmio_windows() -> impl Iterator<Item = (usize, usize)> {
    // PLIC (all platforms — up to 4 MiB is sufficient for enable/threshold/claim),
    // then the S-domain APLIC (32 KiB), only when the DTB selected AIA. The
    // IMSIC needs no mapping: the kernel reaches its own file through CSRs;
    // only devices write the file's physical page.
    let aplic = azos_irq::irqchip::aplic_mmio_base().map(|b| (b, 0x8000));
    let plic = Some(azos_arch::irq::plic::base()).filter(|&b| b != 0).map(|b| (b, 0x40_0000));
    plic.into_iter()
        .chain(aplic)
        .chain(BOARD_WINDOWS.iter().copied())
}

/// QEMU virt's fixed device windows, after the interrupt controller: the
/// machine's virtio-mmio slots and its CLINT, and fw_cfg for ramfb. A SoC
/// driver set's controllers are not here: each driver maps its node's window
/// when it binds (kernel/src/boot/hwbus.rs).
const BOARD_WINDOWS: &[(usize, usize)] = {
    #[allow(unused_imports)]
    use azos_drv_base::platform::hw;
    &[
        // VirtIO MMIO 0x10001000 - 0x10008000 (8 devices); CLINT 0x02000000
        // (64 KiB, mtime/mtimecmp via SBI but read rdtime); fw_cfg (--features
        // ramfb only, crates/drivers/display/src/ramfb.rs: found by booting
        // with ramfb and faulting at 0x10100008).
        #[cfg(not(any(feature = "starfive", feature = "spacemit")))]
        (0x1000_1000, 0x8000),
        #[cfg(not(any(feature = "starfive", feature = "spacemit")))]
        (0x0200_0000, 0x1_0000),
        #[cfg(all(feature = "ramfb", not(any(feature = "starfive", feature = "spacemit"))))]
        (hw::FW_CFG_BASE, 0x1000),
    ]
};
