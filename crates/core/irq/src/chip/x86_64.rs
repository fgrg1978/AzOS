// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! x86_64: the IOAPIC for the wired lines (a line is a GSI) and the local APIC for the end of interrupt.

use azos_arch::{WiredLines as _, ARCH};

use crate::user_irq;

pub struct Apic;

impl Apic {
    pub const NEW: Self = Self;
}

impl crate::IrqChip for Apic {
    const LPI_DESCS: usize = 0;

    fn open_cpu(&self, _cpu: u32, _lines: u32) -> bool { true }

    fn line_limit(&self) -> u32 {
        ARCH.line_limit()
    }

    fn ipi_work(&self) {}
    /// The IDT already claimed it. The vector the CPU took is `apic::IRQ_VECTOR_BASE + gsi`, and the LAPIC has no claim register.
    #[inline(always)]
    fn claim(&self, _cpu: u32) -> Option<u32> {
        None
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

    /// Every GSI may be asked for. [`crate::IrqChip::route_user`] refuses a GSI the IOAPIC lacks or one the kernel took, and the bind then answers `NoDevice`.
    #[inline(always)]
    fn bindable(&self, _line: u32) -> bool {
        true
    }

    #[inline(always)]
    fn owned(&self, line: u32) -> bool {
        user_irq::owned(line)
    }

    #[inline]
    fn route_user(&self, line: u32, cpu: u32) -> Option<u32> {
        user_irq::bind(line, cpu, |old| ARCH.line_route(line, cpu, user_irq::dtb_trigger(line), old)).then_some(cpu)
    }

    #[inline(always)]
    fn release_user(&self, line: u32) {
        user_irq::release(line, || ARCH.line_release(line));
    }

    #[inline]
    fn loses_masked_edge(&self, line: u32) -> bool {
        ARCH.line_loses_masked_edge(line, user_irq::dtb_trigger(line))
    }

    fn move_kernel(&self, line: u32, from: u32, to: u32) -> bool {
        ARCH.line_move(line, from, to)
    }

    #[inline]
    fn retrigger(&self, line: u32, cpu: u32) {
        ARCH.line_raise(line, cpu);
    }
}
