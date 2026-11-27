// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use azos_arch::irq::{bcm2836, gic, gicv2};

/// All `MAX_HARTS` redistributor frames: a walk past a mapped one data-aborts.
#[inline(always)]
pub(crate) fn kernel_mmio_windows() -> impl Iterator<Item = (usize, usize)> {
    let [gicd, gicc] = gicv2::windows();
    let [local, armctrl] = bcm2836::windows();
    let windows = if bcm2836::active() {
        [local, armctrl, (0, 0)]
    } else if gicv2::active() {
        [gicd, gicc, (0, 0)]
    } else {
        [
            (gic::GICD_BASE, 0x1_0000),
            (gic::GICR_BASE, gic::GICR_STRIDE * crate::MAX_HARTS),
            (azos_arch::irq::its::ITS_BASE, 0x2_0000),
        ]
    };
    windows.into_iter().filter(|&(_, bytes)| bytes != 0)
}
