// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! IOAPIC pins: a line is a GSI, its vector is `apic::IRQ_VECTOR_BASE` plus it, and the local APIC ends the interrupt.

use azos_arch_api::WiredLines;

#[cfg(target_arch = "x86_64")]
use crate::firmware::platform::platform;
#[cfg(target_arch = "x86_64")]
use crate::irq::{apic, encode, ioapic};
use crate::X86_64;

impl WiredLines for X86_64 {
    fn line_limit(&self) -> u32 {
        on_x86!(ioapic::gsi_limit(), "x86_64: line_limit: IOAPIC pins")
    }

    /// The LAPIC EOI ends the in-service vector whatever the line. A level line under interrupt remapping also needs the IOAPIC's own.
    #[inline(always)]
    fn line_complete(&self, _cpu: u32, _line: u32) {
        on_x86!(apic::eoi_line(_line), "x86_64: line_complete: LAPIC EOI")
    }

    #[inline]
    fn line_set_masked(&self, _line: u32, _masked: bool) {
        on_x86!({ ioapic::set_masked(_line, _masked); }, "x86_64: line_set_masked: the RTE's mask bit")
    }

    /// With no `_edge`, the trigger is the MADT override's or the platform's default.
    fn line_route(&self, _line: u32, _cpu: u32, _edge: Option<bool>, _old: Option<u32>) -> bool {
        on_x86!({
            let (level, active_low) = ioapic::default_trigger(_line);
            let level = _edge.map_or(level, |e| !e);
            platform().apic_id(_cpu as usize).is_some_and(|dest| ioapic::route(_line, dest, level, active_low, false))
        }, "x86_64: line_route: IOAPIC RTE")
    }

    fn line_release(&self, _line: u32) {
        on_x86!(ioapic::release(_line), "x86_64: line_release: IOAPIC RTE")
    }

    fn line_move(&self, _line: u32, _from: u32, _to: u32) -> bool {
        on_x86!({
            let (Some(dest), Some((level, active_low))) = (platform().apic_id(_to as usize), ioapic::trigger(_line)) else { return false };
            if !ioapic::route(_line, dest, level, active_low, false) {
                return false;
            }
            // The entry was masked while it was rewritten.
            if !level {
                self.line_raise(_line, _to);
            }
            true
        }, "x86_64: line_move: IOAPIC RTE")
    }

    /// The IOAPIC forgets an edge that arrives while its entry is masked.
    #[inline]
    fn line_loses_masked_edge(&self, _line: u32, _edge: Option<bool>) -> bool {
        on_x86!(match ioapic::trigger(_line) {
            Some((level, _)) => !level,
            None => _edge.unwrap_or(!ioapic::default_trigger(_line).0),
        }, "x86_64: line_loses_masked_edge: the RTE's trigger")
    }

    /// The line's own vector, sent as an IPI.
    #[inline]
    fn line_raise(&self, _line: u32, _cpu: u32) {
        on_x86!(if let Some(vector) = encode::gsi_vector(apic::IRQ_VECTOR_BASE, _line) {
            let _ = apic::send_ipi(_cpu as usize, vector);
        }, "x86_64: line_raise: fixed IPI")
    }
}
