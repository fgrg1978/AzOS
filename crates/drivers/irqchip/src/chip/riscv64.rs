// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! riscv64: the PLIC, or the APLIC in MSI mode with the per-hart IMSIC files
//! when the device tree describes them (`irqchip::is_aia`, one load).

use crate::{irqchip, user_irq};

pub struct Plic;

impl Plic {
    pub const NEW: Self = Self;
}

impl azos_irq::IrqChip for Plic {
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

    #[inline(always)]
    fn mask(&self, line: u32) {
        user_irq::mask(line);
    }

    #[inline(always)]
    fn unmask(&self, line: u32) {
        user_irq::unmask(line);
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
        use azos_arch::Cpu as _;
        let here = azos_arch::ARCH.hart_id() as u32;
        let hart = user_irq::target_hart(cpu.min(i8::MAX as u32) as i8, here);
        user_irq::bind(line, hart, user_irq::dtb_trigger(line)).then_some(hart)
    }

    #[inline(always)]
    fn release_user(&self, line: u32) {
        user_irq::release(line);
    }
}
