// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#[inline(always)]
pub(crate) fn kernel_mmio_windows() -> impl Iterator<Item = (usize, usize)> {
    // The IMSIC needs no mapping: the kernel reaches its own file through CSRs.
    let aplic = azos_irq::irqchip::aplic_mmio_base().map(|b| (b, 0x8000));
    let plic = Some(azos_arch::irq::plic::base()).filter(|&b| b != 0).map(|b| (b, 0x40_0000));
    plic.into_iter()
        .chain(aplic)
        .chain(BOARD_WINDOWS.iter().copied())
}

const BOARD_WINDOWS: &[(usize, usize)] = {
    #[allow(unused_imports, reason = "ramfb on non-starfive and non-spacemit boards uses the firmware window address")]
    use azos_drv_base::platform::hw;
    &[
        #[cfg(not(any(feature = "starfive", feature = "spacemit")))]
        (0x1000_1000, 0x8000),
        #[cfg(not(any(feature = "starfive", feature = "spacemit")))]
        (0x0200_0000, 0x1_0000),
        #[cfg(all(feature = "ramfb", not(any(feature = "starfive", feature = "spacemit"))))]
        (hw::FW_CFG_BASE, 0x1000),
    ]
};
