// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! x86_64's instructions of the probes, under the names the other ISAs give theirs.

#![cfg(target_arch = "x86_64")]

impl super::Isa {
    /// A function that only returns, as data: `ret`, one byte.
    pub(crate) const RET: u32 = 0x0000_00c3;

    /// An instruction no CPU defines.
    pub(crate) fn undefined() {
        // SAFETY: the point of the mode: the kernel ends this process here.
        unsafe { core::arch::asm!("ud2") };
    }

    /// Branch to an instruction that is no landing pad.
    pub(crate) fn branch_off_pad() {
        // SAFETY: the target is the instruction after the branch.
        unsafe { core::arch::asm!("lea {t}, [rip + 2f]", "jmp {t}", "2:", "nop", t = out(reg) _, options(nostack)) };
    }

    /// Return to an address the call did not leave.
    pub(crate) fn return_elsewhere() {
        // SAFETY: `call 3f` pushes one word, which the block replaces with the address of `4:` and returns through.
        unsafe {
            core::arch::asm!("call 3f", "ud2", "3:", "lea {t}, [rip + 4f]", "mov [rsp], {t}", "ret", "4:", t = out(reg) _)
        };
    }
}
