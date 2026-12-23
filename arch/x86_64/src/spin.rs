// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `IA32_UMWAIT_CONTROL` only shortens a wait. Each step carries its own TSC deadline, so it ends even if nobody stores.
//! A wrong WAITPKG claim (the `spin-ext-claim` canary) is a #UD at the first contended wait.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use azos_arch_api::isa::{x86_64 as policy, ExtPolicy};
use azos_arch_api::{CasOrder, SpinWait};

/// Probe verdict. `Never` and `Require` ignore it.
static WAITPKG_ON: AtomicBool = AtomicBool::new(false);

/// Constant under `Never` and `Require`.
#[inline(always)]
pub fn waitpkg_on() -> bool {
    match policy::WAITPKG {
        ExtPolicy::Never => false,
        ExtPolicy::Require => true,
        ExtPolicy::Probe => WAITPKG_ON.load(Ordering::Relaxed),
    }
}

/// `waitpkg` is CPUID, or a canary's forced claim. Call on the BSP before the APs.
pub fn select(waitpkg: bool) -> bool {
    WAITPKG_ON.store(policy::WAITPKG.gate(waitpkg), Ordering::Relaxed);
    waitpkg_on()
}

/// UMWAIT's ECX[0]: 1 = C0.1 (fast wake), 0 = C0.2 (Kconfig X86_UMWAIT_C02).
#[cfg(target_arch = "x86_64")]
const UMWAIT_STATE: u32 = if azos_limits::X86_UMWAIT_C02 { 0 } else { 1 };
/// TSC ticks per UMWAIT step (Kconfig X86_UMWAIT_TSC_TICKS).
#[cfg(target_arch = "x86_64")]
const UMWAIT_TICKS: u64 = azos_limits::X86_UMWAIT_TSC_TICKS as u64;

/// Re-read after `UMONITOR`. A store in that gap would otherwise be missed.
#[cfg(target_arch = "x86_64")]
macro_rules! umwait_step {
    ($load:literal, $a:expr, $expected:expr) => {{
        // SAFETY: `$a` is a valid, aligned word; only reached when WAITPKG is in use (`waitpkg_on`). RAX/RDX and the flags are clobbered.
        unsafe {
            core::arch::asm!(
                "umonitor {addr}",
                $load,
                "jne 2f",
                "rdtsc",
                "shl rdx, 32",
                "or rax, rdx",
                "add rax, {ticks}",
                "mov rdx, rax",
                "shr rdx, 32",
                "umwait {state:e}",
                "2:",
                addr = in(reg) $a,
                e = in(reg) $expected,
                ticks = in(reg) UMWAIT_TICKS,
                state = in(reg) UMWAIT_STATE,
                t = out(reg) _,
                out("rax") _,
                out("rdx") _,
                options(nostack),
            );
        }
    }};
}

impl SpinWait for crate::X86_64 {
    /// The trampoline saves every caller-saved register, so the site clobbers only the swap and the flags.
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    #[inline(always)]
    fn tas_acquire32(&self, a: &AtomicU32) {
        // SAFETY: `a` is a valid, aligned atomic word. The trampoline preserves every register and pops its argument. `push`/`call` use the stack (no `nostack`; the kernel has no red zone).
        unsafe {
            core::arch::asm!(
                "mov {t:e}, 1",
                "xchg dword ptr [{addr}], {t:e}",
                "test {t:e}, {t:e}",
                "jnz 3f",
                "2:",
                ".subsection 1",
                "3: push {addr}",
                "call azos_spin_tas_tramp32",
                "jmp 2b",
                ".subsection 0",
                addr = in(reg) a.as_ptr(),
                t = out(reg) _,
            );
        }
    }

    #[inline(always)]
    fn qlock_start32(&self, a: &AtomicU32) -> u32 {
        match self.cas32(a, 0, 1, CasOrder::Acquire) {
            Ok(_) => 0,
            Err(old) => old | 1,
        }
    }

    /// No fetch-or returns the old value, so this is `LOCK CMPXCHG`. On failure nothing was written, and the cold path sets bit 0 before the trampoline.
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    #[inline(always)]
    fn qlock_acquire32(&self, a: &AtomicU32) {
        // SAFETY: as `tas_acquire32`; the trampoline passes eax on.
        unsafe {
            core::arch::asm!(
                "lock cmpxchg dword ptr [{addr}], {one:e}",
                "jnz 3f",
                "2:",
                ".subsection 1",
                "3: or eax, 1",
                "push {addr}",
                "call azos_spin_tas_tramp32",
                "jmp 2b",
                ".subsection 0",
                addr = in(reg) a.as_ptr(),
                one = in(reg) 1u32,
                inout("eax") 0u32 => _,
            );
        }
    }

    /// A plain store is a release on x86_64 (TSO). The asm is the compiler barrier.
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    #[inline(always)]
    fn unlock_low_byte32(&self, a: &AtomicU32) {
        // SAFETY: `a` is a valid, aligned word; byte 0 is its low byte.
        unsafe {
            core::arch::asm!(
                "mov byte ptr [{p}], 0",
                p = in(reg) a.as_ptr(),
                options(nostack, preserves_flags),
            );
        }
    }

    /// The waiter may have interrupts masked, and the shootdown sender may be the holder it waits for.
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    #[inline(always)]
    fn wait_service(&self) {
        crate::tlb::serve_waiting();
    }

    #[inline(always)]
    fn wait_hint32(&self, a: &AtomicU32, expected: u32) {
        #[cfg(target_arch = "x86_64")]
        if waitpkg_on() {
            umwait_step!("mov {t:e}, dword ptr [{addr}]\n cmp {t:e}, {e:e}", a.as_ptr(), expected);
            return;
        }
        let _ = (a, expected);
        self.cpu_relax();
    }

    #[inline(always)]
    fn wait_hint64(&self, a: &AtomicU64, expected: u64) {
        #[cfg(target_arch = "x86_64")]
        if waitpkg_on() {
            umwait_step!("mov {t}, qword ptr [{addr}]\n cmp {t}, {e}", a.as_ptr(), expected);
            return;
        }
        let _ = (a, expected);
        self.cpu_relax();
    }
}

/// `rdi` is the word. For the queued lock, `esi` is the observed word with bit 0 set.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[no_mangle]
extern "C" fn azos_spin_tas_slow32(a: &AtomicU32, old: u32) {
    azos_arch_api::spin::lock_slow32(&crate::X86_64_ARCH, a, old)
}

// `push`/`call` entry. Kernel code uses no SSE, so only the integer caller-saved registers are saved. `ret 8` pops the word. The `sub rsp, 8` keeps the `call` 16-aligned.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
core::arch::global_asm!(
    ".pushsection .text.azos_spin_tas_tramp32, \"ax\"",
    ".globl azos_spin_tas_tramp32",
    ".p2align 4",
    "azos_spin_tas_tramp32:",
    "    push rax",
    "    push rcx",
    "    push rdx",
    "    push rsi",
    "    push rdi",
    "    push r8",
    "    push r9",
    "    push r10",
    "    push r11",
    "    mov rdi, [rsp + 80]",
    "    mov esi, eax",
    "    sub rsp, 8",
    "    call azos_spin_tas_slow32",
    "    add rsp, 8",
    "    pop r11",
    "    pop r10",
    "    pop r9",
    "    pop r8",
    "    pop rdi",
    "    pop rsi",
    "    pop rdx",
    "    pop rcx",
    "    pop rax",
    "    ret 8",
    ".popsection",
);
