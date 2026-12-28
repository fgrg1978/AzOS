// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! aarch64's registers across the call that copies a process (`linux_fork_probe.rs`).

#![cfg(target_arch = "aarch64")]

use azos_abi::syscall_nr::SYS_FOREIGN_FORK;

impl super::Isa {
    /// `SYS_FOREIGN_FORK` with `mark` in a callee-saved register: its answer, and that register after the call.
    pub(crate) fn foreign_fork_keeping(mark: u64) -> (isize, u64) {
        let pid: isize;
        let kept: u64;
        // SAFETY: the call takes no argument; both sides go on from here on a stack of their own.
        unsafe {
            azos_abi::syscall_asm!(aarch64;
                "blr {entry}",
                entry = in(reg) azos_abi::vdso::syscall_entry(SYS_FOREIGN_FORK),
                in("x8") SYS_FOREIGN_FORK,
                inlateout("x0") 0isize => pid,
                in("x1") 0u64, in("x2") 0u64, in("x3") 0u64, in("x4") 0u64, in("x5") 0u64,
                inout("x20") mark => kept,
                lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
                lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
                lateout("x15") _, lateout("x16") _, lateout("x17") _,
                out("x30") _,
            );
        }
        (pid, kept)
    }
}
