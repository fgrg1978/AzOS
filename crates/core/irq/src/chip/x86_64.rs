// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! x86_64: the IOAPIC for the wired lines (a line is a GSI) and the local APIC for the end of interrupt.

use crate::user_irq;

pub struct Apic;

impl Apic {
    pub const NEW: Self = Self;
}

impl crate::IrqChip for Apic {
    /// The IDT already claimed it. The vector the CPU took is `apic::IRQ_VECTOR_BASE + gsi`, and the LAPIC has no claim register.
    #[inline(always)]
    fn claim(&self, _cpu: u32) -> Option<u32> {
        None
    }

    /// LAPIC EOI for the in-service vector of this CPU, whatever the line. A level line under interrupt remapping also needs the IOAPIC's own EOI.
    #[inline(always)]
    fn complete(&self, _cpu: u32, line: u32) {
        azos_arch::irq::apic::eoi();
        azos_arch::irq::ioapic::eoi(line);
    }

    #[inline(always)]
    fn mask(&self, line: u32) {
        user_irq::mask(line);
    }

    #[inline(always)]
    fn unmask(&self, line: u32) {
        user_irq::unmask(line);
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
        user_irq::bind(line, cpu, user_irq::dtb_trigger(line)).then_some(cpu)
    }

    #[inline(always)]
    fn release_user(&self, line: u32) {
        user_irq::release(line);
    }
}
