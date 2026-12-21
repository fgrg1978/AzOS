// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One trap with six argument words, plus `invoke`.
//!
//! Saved and clobbered registers match `azos_libsys` (`syscall6` and `invoke`;
//! the `sysabi` gate rows hold the contract). The kernel keeps callee-saved
//! registers and the argument registers it does not reply in, and clobbers the
//! rest. The `asm!` blocks name those clobbers. This file is a separate copy:
//! `azos_libsys` pulls in a proc-macro crate through `azos_idl` and cannot sit
//! in the std build graph. `tests/host/stdrt-tests` checks the text stays equal.

#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("stdrt sys: no trap sequence for this ISA: a new ISA names its `syscall6`, `invoke` and `trap` here");

use core::arch::asm;

pub use azos_abi::ipc_msg::MsgDesc;
use azos_abi::syscall_nr::{SYS_INVOKE, SYS_IPC_CALL};

/// Trap with up to six argument words (`a0`..`a5`; unused ones are 0).
/// The first reply register comes back as the signed result.
#[inline(always)]
pub unsafe fn syscall6(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> isize {
    let ret: isize;
    unsafe {
        #[cfg(target_arch = "riscv64")]
        asm!(
            "jalr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            in("a7") nr,
            inlateout("a0") a0 as isize => ret,
            in("a1") a1,
            in("a2") a2,
            in("a3") a3,
            in("a4") a4,
            in("a5") a5,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
            out("ra") _,
            options(nostack),
        );
        #[cfg(target_arch = "aarch64")]
        asm!(
            "blr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            in("x8") nr,
            inlateout("x0") a0 as isize => ret,
            in("x1") a1,
            in("x2") a2,
            in("x3") a3,
            in("x4") a4,
            in("x5") a5,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
            out("x30") _,
            options(nostack),
        );
        #[cfg(target_arch = "x86_64")]
        asm!(
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            inlateout("rax") nr as isize => ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            in("r8") a4,
            in("r9") a5,
            lateout("rcx") _,
            lateout("r11") _,
            out("r12") _,
            options(nostack),
        );
    }
    ret
}

/// Invoke `op` on `handle` in register form (`azos_abi::invoke`): words in
/// `a2`..`a5`, the value back in `a0`, four reply words in `a1`..`a4`.
/// Replies land in argument registers, so those are marked written. Plain
/// inputs would let rustc treat them as intact across the trap.
#[inline(always)]
pub fn invoke(handle: u32, op: u16, w: [u64; 4]) -> (isize, [u64; 4]) {
    let opw = op as u64 | azos_abi::invoke::INVOKE_REGS;
    let ret: isize;
    let (r1, r2, r3, r4): (u64, u64, u64, u64);
    unsafe {
        #[cfg(target_arch = "riscv64")]
        asm!(
            "jalr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_INVOKE),
            in("a7") SYS_INVOKE,
            inlateout("a0") handle as u64 => ret,
            inlateout("a1") opw => r1,
            inlateout("a2") w[0] => r2,
            inlateout("a3") w[1] => r3,
            inlateout("a4") w[2] => r4,
            inlateout("a5") w[3] => _,
            lateout("a6") _,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
            out("ra") _,
            options(nostack),
        );
        #[cfg(target_arch = "aarch64")]
        asm!(
            "blr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_INVOKE),
            in("x8") SYS_INVOKE,
            inlateout("x0") handle as u64 => ret,
            inlateout("x1") opw => r1,
            inlateout("x2") w[0] => r2,
            inlateout("x3") w[1] => r3,
            inlateout("x4") w[2] => r4,
            inlateout("x5") w[3] => _,
            lateout("x6") _,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
            out("x30") _,
            options(nostack),
        );
        // x86_64: args in rdi, rsi, rdx, r10, r8, r9 (a0..a5). a1..a6 come
        // back in rdx, rsi, rdi, r8, r9, r10 (the kernel's `SYSCALL_OUT` order).
        #[cfg(target_arch = "x86_64")]
        asm!(
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_INVOKE),
            inlateout("rax") SYS_INVOKE as isize => ret,
            inlateout("rdi") handle as u64 => r3,
            inlateout("rsi") opw => r2,
            inlateout("rdx") w[0] => r1,
            inlateout("r10") w[1] => _,
            inlateout("r8") w[2] => r4,
            inlateout("r9") w[3] => _,
            lateout("rcx") _,
            lateout("r11") _,
            out("r12") _,
            options(nostack),
        );
    }
    (ret, [r1, r2, r3, r4])
}

/// v2 endpoint call (`SYS_IPC_CALL`). Request in `*msg`, reply written over it.
/// 0 when answered, otherwise a negative code.
pub fn ipc_call(ep: u32, msg: &mut MsgDesc) -> isize {
    unsafe { syscall6(SYS_IPC_CALL, ep as u64, msg as *mut MsgDesc as u64, 0, 0, 0, 0) }
}

/// Trap instruction. The kernel ends the task with a fault status.
#[inline(always)]
pub fn trap() -> ! {
    // SAFETY: a trap instruction; the kernel ends the task.
    unsafe {
        #[cfg(target_arch = "riscv64")]
        asm!("ebreak", options(noreturn));
        #[cfg(target_arch = "aarch64")]
        asm!("brk #0", options(noreturn));
        #[cfg(target_arch = "x86_64")]
        asm!("ud2", options(noreturn));
    }
}
