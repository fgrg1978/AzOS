// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! aarch64's instructions of the probes, under the names the other ISAs give theirs.

#![cfg(target_arch = "aarch64")]

impl super::Isa {
    /// A function that only returns, as data: `ret`.
    pub(crate) const RET: u32 = 0xd65f_03c0;

    /// An instruction no CPU defines.
    pub(crate) fn undefined() {
        // SAFETY: the point of the mode: the kernel ends this process here.
        unsafe { core::arch::asm!("udf #0") };
    }

    /// Branch to an instruction that is no landing pad.
    pub(crate) fn branch_off_pad() {
        // SAFETY: the target is the instruction after the branch.
        unsafe { core::arch::asm!("adr {t}, 2f", "br {t}", "2:", "nop", t = out(reg) _, options(nostack)) };
    }

    /// The return address is signed, and there is no shadow stack: there is no return to try.
    pub(crate) fn return_elsewhere() {}
}
