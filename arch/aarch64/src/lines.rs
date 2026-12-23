// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Shared peripheral interrupts of the GIC (v3, v2 or the BCM2836 pair).

use azos_arch_api::WiredLines;

use crate::api_impl::Aarch64;
use crate::cpu;
use crate::irq::gic;

impl WiredLines for Aarch64 {
    #[inline]
    fn line_limit(&self) -> u32 {
        gic::spi_limit()
    }

    #[inline(always)]
    fn line_complete(&self, _cpu: u32, line: u32) {
        gic::eoir1(line);
    }

    #[inline]
    fn line_set_masked(&self, line: u32, masked: bool) {
        if masked { gic::disable_spi(line) } else { gic::enable_spi(line) }
    }

    /// To the PE `cpu` names, or the calling PE if that CPU has not come up. Level when the firmware names no trigger.
    fn line_route(&self, line: u32, cpu: u32, edge: Option<bool>, _old: Option<u32>) -> bool {
        if !gic::user_spi_implemented(line) {
            return false;
        }
        let mpidr = cpu::cpu_mpidr(cpu as usize).unwrap_or_else(|| cpu::read_mpidr().raw);
        gic::route_spi_raw(line, mpidr, edge.unwrap_or(false));
        true
    }

    fn line_release(&self, line: u32) {
        gic::disable_spi(line);
    }

    fn line_move(&self, line: u32, _from: u32, to: u32) -> bool {
        let Some(mpidr) = cpu::cpu_mpidr(to as usize) else { return false };
        let (_, edge, _) = gic::spi_state(line);
        gic::route_spi(line, mpidr, edge);
        true
    }

    /// A disabled SPI keeps its pending bit.
    #[inline(always)]
    fn line_loses_masked_edge(&self, _line: u32, _edge: Option<bool>) -> bool {
        false
    }

    #[inline(always)]
    fn line_raise(&self, _line: u32, _cpu: u32) {}
}
