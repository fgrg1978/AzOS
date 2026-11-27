// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `ENDBR_EN` makes a ring-0 indirect branch that misses `endbr64` raise #CP (vector 21, error code 3). `NO_TRACK_EN` stays set: the compiler emits `notrack jmp` through read-only jump tables.

pub const IA32_S_CET: u32 = 0x6A2;
pub const S_CET_ENDBR_EN: u64 = 1 << 2;
pub const S_CET_NO_TRACK_EN: u64 = 1 << 4;
pub const CR4_CET: u64 = 1 << 23;

pub const S_CET_KERNEL: u64 = S_CET_ENDBR_EN | S_CET_NO_TRACK_EN;

#[cfg(target_arch = "x86_64")]
pub fn enable_ibt_this_cpu(allowed: bool) -> bool {
    if !allowed {
        return false;
    }
    let cr4: u64;
    // SAFETY: CPL 0 reads and writes of CR4; the caller ran `mmu::cpu::setup_paging_regs` (CR0.WP set), and `allowed` means CPUID reported IBT, so CR4.CET and IA32_S_CET exist.
    unsafe {
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mov cr4, {}", in(reg) cr4 | CR4_CET, options(nostack, preserves_flags));
    }
    super::wrmsr(IA32_S_CET, super::rdmsr(IA32_S_CET) | S_CET_KERNEL);
    super::rdmsr(IA32_S_CET) & S_CET_ENDBR_EN != 0
}

#[cfg(not(target_arch = "x86_64"))]
pub fn enable_ibt_this_cpu(_allowed: bool) -> bool {
    false
}
