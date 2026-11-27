// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! With CR4.MCE clear a machine check is a shutdown.
//! The handler runs on its IST stack with IF and NMIs as the interrupted code left them, so the record is atomics: no lock, no allocation.

use core::sync::atomic::{AtomicU64, Ordering};

/// CR4 bit 6.
pub const CR4_MCE: u64 = 1 << 6;
/// IA32_MCG_STATUS: RIPV (bit 0), EIPV (bit 1), MCIP (bit 2).
pub const MSR_MCG_STATUS: u32 = 0x17a;
/// CPUID.1:EDX bit 7 (MCE) and bit 14 (MCA).
const CPUID_MCE: u32 = 1 << 7;
const CPUID_MCA: u32 = 1 << 14;

pub const fn has_mce(edx: u32) -> bool {
    edx & CPUID_MCE != 0
}

/// Both MCE and MCA: `MCG_STATUS` exists.
pub const fn has_mcg_status(edx: u32) -> bool {
    edx & (CPUID_MCE | CPUID_MCA) == CPUID_MCE | CPUID_MCA
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Seen {
    pub count: u64,
    pub cpu: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub mcg_status: u64,
}

/// A second check on another CPU overwrites the fields. `count` says how many came.
pub struct Record {
    count: AtomicU64,
    cpu: AtomicU64,
    rip: AtomicU64,
    cs: AtomicU64,
    rflags: AtomicU64,
    mcg_status: AtomicU64,
}

impl Record {
    pub const fn new() -> Self {
        Self {
            count: AtomicU64::new(0),
            cpu: AtomicU64::new(0),
            rip: AtomicU64::new(0),
            cs: AtomicU64::new(0),
            rflags: AtomicU64::new(0),
            mcg_status: AtomicU64::new(0),
        }
    }

    /// Fields first, count last: a non-zero count sees this check or a later one.
    pub fn note(&self, cpu: u64, rip: u64, cs: u64, rflags: u64, mcg_status: u64) -> u64 {
        self.cpu.store(cpu, Ordering::Relaxed);
        self.rip.store(rip, Ordering::Relaxed);
        self.cs.store(cs, Ordering::Relaxed);
        self.rflags.store(rflags, Ordering::Relaxed);
        self.mcg_status.store(mcg_status, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn seen(&self) -> Seen {
        let count = self.count.load(Ordering::Acquire);
        Seen {
            count,
            cpu: self.cpu.load(Ordering::Relaxed),
            rip: self.rip.load(Ordering::Relaxed),
            cs: self.cs.load(Ordering::Relaxed),
            rflags: self.rflags.load(Ordering::Relaxed),
            mcg_status: self.mcg_status.load(Ordering::Relaxed),
        }
    }
}

impl Default for Record {
    fn default() -> Self {
        Self::new()
    }
}

pub static RECORD: Record = Record::new();

/// Whether CR4.MCE is set after. Run once the IDT's #MC gate is on its own IST stack.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn enable_this_cpu() -> bool {
    if !has_mce(crate::firmware::platform::cpuid(1, 0).3) {
        return false;
    }
    let cr4 = crate::mmu::cpu::read_cr4();
    if cr4 & CR4_MCE == 0 {
        // SAFETY: CPL 0; CR4.MCE is architectural when CPUID.1:EDX.MCE.
        unsafe { core::arch::asm!("mov cr4, {}", in(reg) cr4 | CR4_MCE, options(nostack, preserves_flags)) };
    }
    crate::mmu::cpu::read_cr4() & CR4_MCE != 0
}

/// `IA32_MCG_STATUS`, or 0 when the CPU lacks it. A read of an absent MSR is a #GP, which must not happen inside the #MC handler.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn mcg_status() -> u64 {
    if has_mcg_status(crate::firmware::platform::cpuid(1, 0).3) {
        crate::cpu::rdmsr(MSR_MCG_STATUS)
    } else {
        0
    }
}
