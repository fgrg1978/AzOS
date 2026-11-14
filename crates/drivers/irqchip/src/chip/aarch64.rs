// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! aarch64: the GIC (v3, v2 or the BCM2836 pair, as the device tree chose;
//! `azos_arch::irq::gic` dispatches). A ring-3 line is an SPI.

use azos_arch::irq::gic;

pub struct Gic;

impl Gic {
    pub const NEW: Self = Self;
}

/// `ICC_IAR1_EL1` with nothing pending.
const SPURIOUS: u32 = 1023;

impl azos_irq::IrqChip for Gic {
    #[inline(always)]
    fn claim(&self, _cpu: u32) -> Option<u32> {
        match gic::iar1() {
            SPURIOUS => None,
            intid => Some(intid),
        }
    }

    #[inline(always)]
    fn complete(&self, _cpu: u32, line: u32) {
        gic::eoir1(line);
    }

    #[inline(always)]
    fn mask(&self, line: u32) {
        gic::disable_spi(line);
    }

    #[inline(always)]
    fn unmask(&self, line: u32) {
        gic::enable_spi(line);
    }

    #[inline(always)]
    fn bindable(&self, line: u32) -> bool {
        gic::user_spi_bindable(line)
    }

    #[inline(always)]
    fn owned(&self, line: u32) -> bool {
        gic::user_spi_owned(line)
    }

    /// The PE `cpu` names; a CPU that has not come up falls back to the PE
    /// that binds.
    #[inline]
    fn route_user(&self, line: u32, cpu: u32) -> Option<u32> {
        let mpidr = azos_arch::cpu::cpu_mpidr(cpu as usize).unwrap_or_else(|| azos_arch::cpu::read_mpidr().raw);
        gic::user_spi_bind(line, mpidr).then_some(cpu)
    }

    #[inline(always)]
    fn release_user(&self, line: u32) {
        gic::user_spi_release(line);
    }
}
