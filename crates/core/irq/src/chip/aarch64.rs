// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! aarch64 GIC (v3, v2, or the BCM2836 pair, as the device tree chose). A ring-3 line is an SPI.

use azos_arch::irq::gic;
use azos_arch::{WiredLines as _, ARCH};

pub struct Gic;

impl Gic {
    pub const NEW: Self = Self;
}

/// `ICC_IAR1_EL1` with nothing pending.
const SPURIOUS: u32 = 1023;

impl crate::IrqChip for Gic {
    fn line_limit(&self) -> u32 { u32::MAX }

    fn open_cpu(&self, _cpu: u32, _lines: u32) -> bool { true }

    const LPI_DESCS: usize = crate::desc::LPI_POOL;

    fn ipi_work(&self) {}
    #[inline(always)]
    fn claim(&self, _cpu: u32) -> Option<u32> {
        match gic::iar1() {
            SPURIOUS => None,
            intid => Some(intid),
        }
    }

    #[inline(always)]
    fn complete(&self, cpu: u32, line: u32) {
        ARCH.line_complete(cpu, line);
    }

    #[inline(always)]
    fn mask(&self, line: u32) {
        ARCH.line_set_masked(line, true);
    }

    #[inline(always)]
    fn unmask(&self, line: u32) {
        ARCH.line_set_masked(line, false);
    }

    #[inline(always)]
    fn bindable(&self, line: u32) -> bool {
        gic::user_spi_bindable(line)
    }

    #[inline(always)]
    fn owned(&self, line: u32) -> bool {
        gic::user_spi_owned(line)
    }

    /// Enables on every call. A driver that died before ACK left the line masked.
    #[inline]
    fn route_user(&self, line: u32, cpu: u32) -> Option<u32> {
        if line >= ARCH.line_limit() || !gic::user_spi_mark(line) {
            return None;
        }
        if !ARCH.line_route(line, cpu, gic::dtb_trigger(line), None) {
            let _ = gic::user_spi_unmark(line);
            return None;
        }
        Some(cpu)
    }

    /// Mask first. A PE that already sees the line unowned must not take it unmasked.
    fn release_user(&self, line: u32) {
        if gic::user_spi_owned(line) {
            ARCH.line_release(line);
            let _ = gic::user_spi_unmark(line);
        }
    }

    /// A pending edge is kept while the line is masked.
    fn loses_masked_edge(&self, _line: u32) -> bool {
        false
    }

    fn retrigger(&self, _line: u32, _cpu: u32) {}

    fn move_kernel(&self, line: u32, from: u32, to: u32) -> bool {
        ARCH.line_move(line, from, to)
    }
}
