// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! x86_64's registers across the call that copies a process (`linux_fork_probe.rs`).

#![cfg(target_arch = "x86_64")]

use azos_abi::syscall_nr::SYS_FOREIGN_FORK;

impl super::Isa {
    /// `SYS_FOREIGN_FORK` with `mark` in a callee-saved register: its answer, and that register after the call.
    pub(crate) fn foreign_fork_keeping(mark: u64) -> (isize, u64) {
        let pid: isize;
        let kept: u64;
        // SAFETY: the call takes no argument; both sides go on from here on a stack of their own.
        unsafe {
            azos_abi::syscall_asm!(x86_64;
                "lea r12, [rip + 2f]",
                "jmp {entry}",
                "2:",
                entry = in(reg) azos_abi::vdso::syscall_entry(SYS_FOREIGN_FORK),
                inlateout("rax") SYS_FOREIGN_FORK as isize => pid,
                in("rdi") 0u64, in("rsi") 0u64, in("rdx") 0u64,
                in("r10") 0u64, in("r8") 0u64, in("r9") 0u64,
                inout("r13") mark => kept,
                lateout("rcx") _,
                lateout("r11") _,
                out("r12") _,
            );
        }
        (pid, kept)
    }
}
