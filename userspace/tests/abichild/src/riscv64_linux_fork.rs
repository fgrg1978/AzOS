// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! riscv64's registers across the call that copies a process (`linux_fork_probe.rs`).

#![cfg(target_arch = "riscv64")]

use azos_abi::syscall_nr::SYS_FOREIGN_FORK;

impl super::Isa {
    /// `SYS_FOREIGN_FORK` with `mark` in a callee-saved register: its answer, and that register after the call.
    pub(crate) fn foreign_fork_keeping(mark: u64) -> (isize, u64) {
        let pid: isize;
        let kept: u64;
        // SAFETY: the call takes no argument; both sides go on from here on a stack of their own.
        unsafe {
            azos_abi::syscall_asm!(riscv;
                "jalr {entry}",
                entry = in(reg) azos_abi::vdso::syscall_entry(SYS_FOREIGN_FORK),
                in("a7") SYS_FOREIGN_FORK,
                inlateout("a0") 0isize => pid,
                in("a1") 0u64, in("a2") 0u64, in("a3") 0u64, in("a4") 0u64, in("a5") 0u64,
                inout("s11") mark => kept,
                lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
                lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
                out("ra") _,
            );
        }
        (pid, kept)
    }
}
