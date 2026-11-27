// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Nested page tables map neither the xAPIC page nor the IOAPIC, so those accesses exit here.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Gp;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ApicEvent {
    Init,
    /// Startup IPI: the vCPU starts at `vector << 12`.
    Startup(u8),
    Smi,
    Nmi,
    ExtInt,
}

pub const MSR_APIC_BASE: u32 = 0x1B;
pub const MSR_TSC_DEADLINE: u32 = 0x6E0;
pub const MSR_X2APIC_FIRST: u32 = 0x800;
pub const MSR_X2APIC_END: u32 = 0x900;

pub const fn is_apic_msr(msr: u32) -> bool {
    msr == MSR_APIC_BASE || msr == MSR_TSC_DEADLINE || (msr >= MSR_X2APIC_FIRST && msr < MSR_X2APIC_END)
}

/// `tsc` is the guest TSC (host TSC plus the VMCB offset).
pub trait LocalApic {
    fn msr_read(&mut self, msr: u32, tsc: u64) -> Result<u64, Gp>;
    fn msr_write(&mut self, msr: u32, val: u64, tsc: u64) -> Result<(), Gp>;
    fn tick(&mut self, tsc: u64);
    fn pending(&self) -> Option<u8>;
    fn ack(&mut self) -> Option<u8>;
    fn take_event(&mut self) -> Option<ApicEvent>;
    fn has_work(&self) -> bool;
    fn next_deadline(&self) -> Option<u64>;
    fn init_reset(&mut self);
    fn owns_mmio(&self, gpa: u64) -> bool;
    fn mmio_read(&mut self, gpa: u64, size: u8, tsc: u64) -> u32;
    fn mmio_write(&mut self, gpa: u64, size: u8, val: u32, tsc: u64);
}
