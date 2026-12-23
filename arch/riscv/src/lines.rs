// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PLIC sources. With the AIA selected, `azos_irq::irqchip` drives the lines and none of this is called.

use azos_arch_api::WiredLines;

use crate::api_impl::Riscv64;
use crate::irq::plic;

impl WiredLines for Riscv64 {
    #[inline]
    fn line_limit(&self) -> u32 {
        plic::MAX_IRQS
    }

    #[inline(always)]
    fn line_complete(&self, cpu: u32, line: u32) {
        plic::complete(cpu, line);
    }

    /// By priority, which is global: the completion needs the enable bit of its context.
    #[inline]
    fn line_set_masked(&self, line: u32, masked: bool) {
        plic::set_priority(line, u32::from(!masked));
    }

    /// The PLIC has no trigger configuration. The old enable goes first.
    fn line_route(&self, line: u32, cpu: u32, _edge: Option<bool>, old: Option<u32>) -> bool {
        if !plic::implemented(line) || !plic::has_s_context(cpu) {
            return false;
        }
        if let Some(old) = old.filter(|&o| o != cpu) {
            plic::disable_irq(old, line);
        }
        plic::set_priority(line, 1);
        plic::enable_irq(cpu, line);
        true
    }

    fn line_release(&self, line: u32) {
        self.line_set_masked(line, true);
    }

    fn line_move(&self, line: u32, from: u32, to: u32) -> bool {
        plic::enable_irq(to, line);
        if from != to {
            plic::disable_irq(from, line);
        }
        true
    }

    /// The gateway holds the request until it is claimed.
    #[inline(always)]
    fn line_loses_masked_edge(&self, _line: u32, _edge: Option<bool>) -> bool {
        false
    }

    #[inline(always)]
    fn line_raise(&self, _line: u32, _cpu: u32) {}
}
