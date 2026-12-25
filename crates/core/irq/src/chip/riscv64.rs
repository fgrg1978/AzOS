// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PLIC, or the APLIC in MSI mode with per-hart IMSIC files when the device
//! tree describes them (`irqchip::is_aia`).

use azos_arch::{Cpu as _, WiredLines as _, ARCH};

use crate::{irqchip, user_irq};

pub struct Plic;

impl Plic {
    pub const NEW: Self = Self;
}

impl crate::IrqChip for Plic {
    const LPI_DESCS: usize = 0;

    /// On the AIA a wired source's identity is its number, so also below the identities the IMSIC tables hold.
    fn line_limit(&self) -> u32 {
        if irqchip::is_aia() {
            (irqchip::aia_num_sources() + 1).min(irqchip::msi_id_limit())
        } else {
            ARCH.line_limit()
        }
    }

    fn open_cpu(&self, cpu: u32, lines: u32) -> bool {
        irqchip::open_hart(cpu, lines)
    }

    #[inline(always)]
    fn claim(&self, cpu: u32) -> Option<u32> {
        match irqchip::claim(cpu) {
            0 => None,
            line => Some(line),
        }
    }

    #[inline(always)]
    fn complete(&self, cpu: u32, line: u32) {
        irqchip::complete(cpu, line);
    }

    /// Before the completion. From any hart: the APLIC's enable and the PLIC's priority are global.
    #[inline]
    fn mask(&self, line: u32) {
        if irqchip::is_aia() {
            irqchip::aia_source_enable(line, false);
        } else {
            ARCH.line_set_masked(line, true);
        }
    }

    /// An asserted level line is delivered again at once: the APLIC re-arms it here.
    #[inline]
    fn unmask(&self, line: u32) {
        if irqchip::is_aia() {
            irqchip::aia_source_enable(line, true);
        } else {
            ARCH.line_set_masked(line, false);
        }
    }

    #[inline(always)]
    fn bindable(&self, line: u32) -> bool {
        user_irq::bindable(line)
    }

    #[inline(always)]
    fn owned(&self, line: u32) -> bool {
        user_irq::owned(line)
    }

    #[inline]
    fn route_user(&self, line: u32, cpu: u32) -> Option<u32> {
        let here = ARCH.hart_id() as u32;
        let hart = user_irq::target_hart(Some(cpu), here);
        let edge = user_irq::dtb_trigger(line);
        user_irq::bind(line, hart, |old| {
            if irqchip::is_aia() {
                irqchip::wire_aia_user_source(line, hart, edge.unwrap_or(false)).is_some()
            } else {
                ARCH.line_route(line, hart, edge, old)
            }
        }).then_some(hart)
    }

    #[inline(always)]
    fn release_user(&self, line: u32) {
        user_irq::release(line, || self.mask(line));
    }

    /// A pending edge is kept while the line is masked.
    fn loses_masked_edge(&self, _line: u32) -> bool {
        false
    }

    fn retrigger(&self, _line: u32, _cpu: u32) {}

    /// On the AIA the identity stays enabled on `from`: a message already pending there is served there, and completing it re-arms the source.
    fn move_kernel(&self, line: u32, from: u32, to: u32) -> bool {
        if user_irq::target_hart(Some(to), from) != to {
            return false;
        }
        if !irqchip::is_aia() {
            user_irq::mark_kernel(line);
            return ARCH.line_move(line, from, to);
        }
        let wired = irqchip::wire_aia_source(line, to).is_some();
        irqchip::enable_irq(to, line);
        if !wired && from != to {
            irqchip::disable_irq(from, line);
        }
        true
    }

    #[inline(always)]
    fn ipi_work(&self) {
        irqchip::msi_ipi_work();
    }
}
