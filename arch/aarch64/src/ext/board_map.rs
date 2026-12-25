// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use crate::irq::{bcm2836, gic, gicv2};

/// The controller's windows. A redistributor region is mapped as far as its walk can go: past that a read aborts.
#[inline(always)]
pub fn kernel_mmio_windows() -> impl Iterator<Item = (usize, usize)> {
    let mut windows = [(0, 0); gic::V3_WINDOWS];
    if bcm2836::active() {
        windows[..2].copy_from_slice(&bcm2836::windows());
    } else if gicv2::active() {
        windows[..2].copy_from_slice(&gicv2::windows());
    } else {
        windows = gic::v3_windows();
    }
    windows.into_iter().filter(|&(_, bytes)| bytes != 0)
}
