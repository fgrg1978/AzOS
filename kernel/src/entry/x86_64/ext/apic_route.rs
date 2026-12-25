// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! MSI-X straight to a LAPIC, vectors from `msi_alloc` above the IOAPIC lines, to dense CPU `hart`. `rid` is the function's
//! requester id: with interrupt remapping on, the message names a table entry only that function may use.

use crate::boot::line_handlers;

pub(crate) struct ApicMsiRoute {
    hart: u32,
    rid: u32,
    first: u8,
    /// Vectors this route holds; 0 once they are back.
    count: u8,
}

impl ApicMsiRoute {
    pub(crate) fn new(hart: u32, rid: u32) -> Self {
        ApicMsiRoute { hart, rid, first: 0, count: 0 }
    }
}

impl azos_drv_virtio::virtio::pci::msix_selftest::MsiRoute for ApicMsiRoute {
    fn prepare(&mut self, n: u16) -> bool {
        let Ok(n) = u8::try_from(n) else { return false };
        // A CPU an 8-bit-destination MSI cannot name (xAPIC ID above 255) gets no route, never a (0, 0) pair that would DMA to address 0.
        if !azos_arch::irq::apic::msi_reachable(self.hart as usize) {
            return false;
        }
        let Some(first) = azos_arch::irq::apic::msi_alloc(n, |v| azos_irq::desc::settled(v.into())) else { return false };
        // Entries are made here, so `target` finds each one and never hands out a (0, 0) pair.
        if (0..n).any(|i| azos_arch::irq::apic::msi_for(self.rid, self.hart as usize, first + i).is_none()) {
            (0..n).for_each(|i| azos_arch::irq::apic::msi_free(first + i));
            return false;
        }
        self.first = first;
        self.count = n;
        true
    }
    fn release_quiesced(&mut self, disarm: &dyn Fn(u32)) {
        (0..self.count).for_each(|i| disarm(u32::from(self.first + i)));
        (0..self.count).for_each(|i| line_handlers::unbind(line_handlers::vector_hwirq(u32::from(self.first + i))));
        (0..self.count).for_each(|i| azos_arch::irq::apic::msi_free(self.first + i));
        self.count = 0;
    }
    fn target(&self, vec: u16) -> (u64, u32) {
        azos_arch::irq::apic::msi_for(self.rid, self.hart as usize, self.first + vec as u8).unwrap_or((0, 0))
    }
    /// The entry reports the vector. With interrupt remapping the message holds a table entry's number instead (VT-d: data 0).
    fn isr_token(&self, vec: u16) -> u32 {
        u32::from(self.first + vec as u8)
    }
    fn delivered(&self, vec: u16) -> u64 {
        azos_arch::irq::apic::msi_delivered(self.first + vec as u8) as u64
    }
}
