// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! With `ENDBR_EN` set, a ring-0 indirect branch that misses `endbr64` raises #CP (vector 21, error code 3).
//! `NO_TRACK_EN` stays clear. The kernel is built with `-C jump-tables=no`, so a `notrack` prefix must not skip the check.

use core::sync::atomic::{AtomicBool, Ordering};

pub const IA32_S_CET: u32 = 0x6A2;
/// Ring 3's word, one per CPU: a task's travels with its FP state (`user_fp.rs`), because bit 11 holds an indirect branch an
/// interrupt caught before its landing pad.
pub const IA32_U_CET: u32 = 0x6A0;
/// Ring 3's SSP while ring 0 runs. A return to ring 3 loads it.
pub const IA32_PL3_SSP: u32 = 0x6A7;
/// Calls and returns keep the shadow stack. WR_SHSTK_EN, bit 1, stays clear: no instruction of ring 3 stores there.
pub const U_CET_SHSTK: u64 = 1 << 0;
const NO_TRACK_EN: u64 = 1 << 4;
/// Ring 3 keeps `notrack`: the compiler emits it for the jump tables of a program, whose bounds it checks.
pub const U_CET_PADS: u64 = S_CET_ENDBR_EN | NO_TRACK_EN;
pub const S_CET_ENDBR_EN: u64 = 1 << 2;
pub const CR4_CET: u64 = 1 << 23;

pub const S_CET_KERNEL: u64 = S_CET_ENDBR_EN;

static USER_IBT: AtomicBool = AtomicBool::new(false);
static USER_SHSTK: AtomicBool = AtomicBool::new(false);

/// Boot CPU, before ring 3: programs whose image has landing pads throughout are held to them. Needs CR4.CET, so ring 0's IBT.
pub fn allow_user_ibt(on: bool) {
    USER_IBT.store(on, Ordering::Relaxed);
}

/// What `HWCAP_X86_CET_IBT` tells ring 3.
#[inline]
pub fn user_ibt() -> bool {
    USER_IBT.load(Ordering::Relaxed)
}

/// Boot CPU, before ring 3: programs whose image asks for a shadow stack get one. With ring 3's IBT only.
pub fn allow_user_shadow_stack(on: bool) {
    USER_SHSTK.store(on, Ordering::Relaxed);
}

/// What `HWCAP_X86_CET_SHSTK` tells ring 3.
#[inline]
pub fn user_shadow_stack() -> bool {
    USER_SHSTK.load(Ordering::Relaxed)
}

/// What a task takes with it: `IA32_U_CET`, and its SSP when it has a shadow stack. 0 where ring 3 has no CET.
#[inline]
pub fn user_words() -> [u64; 2] {
    #[cfg(target_arch = "x86_64")]
    if user_ibt() {
        let word = super::rdmsr(IA32_U_CET);
        return [word, if word & U_CET_SHSTK != 0 { super::rdmsr(IA32_PL3_SSP) } else { 0 }];
    }
    [0; 2]
}

/// Interrupts off: the words are the task's that returns to ring 3 from here.
#[inline]
pub fn load_user_words([word, ssp]: [u64; 2]) {
    #[cfg(target_arch = "x86_64")]
    if user_ibt() {
        if super::rdmsr(IA32_U_CET) != word {
            super::wrmsr(IA32_U_CET, word);
        }
        if word & U_CET_SHSTK != 0 {
            super::wrmsr(IA32_PL3_SSP, ssp);
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = (word, ssp);
}

#[cfg(target_arch = "x86_64")]
pub fn enable_ibt_this_cpu(allowed: bool) -> bool {
    if !allowed {
        return false;
    }
    // Write the whole MSR before CR4.CET. Firmware may have left NO_TRACK_EN or a shadow-stack bit set.
    super::wrmsr(IA32_S_CET, S_CET_KERNEL);
    let cr4: u64;
    // SAFETY: CPL 0 reads and writes of CR4; the caller ran `mmu::cpu::setup_paging_regs` (CR0.WP set), and `allowed` means CPUID reported IBT, so CR4.CET and IA32_S_CET exist.
    unsafe {
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mov cr4, {}", in(reg) cr4 | CR4_CET, options(nostack, preserves_flags));
    }
    super::rdmsr(IA32_S_CET) == S_CET_KERNEL
}

#[cfg(not(target_arch = "x86_64"))]
pub fn enable_ibt_this_cpu(_allowed: bool) -> bool {
    false
}
