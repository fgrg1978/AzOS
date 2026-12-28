// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! riscv64's instructions of the probes, under the names the other ISAs give theirs.

#![cfg(target_arch = "riscv64")]

impl super::Isa {
    /// A function that only returns, as data: `jalr x0, 0(ra)`.
    pub(crate) const RET: u32 = 0x0000_8067;

    /// An instruction no CPU defines.
    pub(crate) fn undefined() {
        // SAFETY: the point of the mode: the kernel ends this process here.
        unsafe { core::arch::asm!("unimp") };
    }

    /// Its landing pads (Zicfilp) are not switched on for programs: there is no branch to try.
    pub(crate) fn branch_off_pad() {}

    /// No shadow stack here: there is no return to try.
    pub(crate) fn return_elsewhere() {}
}
