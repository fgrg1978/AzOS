// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The copy out of a user frame that a memory error does not take the kernel down with (Kconfig `RAS_USER_COPY`): a leaf with no
//! frame, so its caller goes on from [`recovery`] as from a return that says no.

// A misaligned pair goes byte by byte: a hart without Zicclsm has no other way.
#[cfg(all(target_arch = "riscv64", target_os = "none"))]
core::arch::global_asm!(
    ".pushsection .text.azos_user_copy, \"ax\"",
    ".globl azos_user_copy",
    ".p2align 2",
    "azos_user_copy:",
    "    or     t0, a0, a1",
    "    andi   t0, t0, 7",
    "    li     t1, 8",
    "    bnez   t0, 2f",
    "1:",
    "    bltu   a2, t1, 2f",
    ".globl azos_user_copy_wide",
    "azos_user_copy_wide:",
    "    ld     t0, 0(a1)",
    "    sd     t0, 0(a0)",
    "    addi   a1, a1, 8",
    "    addi   a0, a0, 8",
    "    addi   a2, a2, -8",
    "    j      1b",
    "2:",
    "    beqz   a2, 3f",
    ".globl azos_user_copy_byte",
    "azos_user_copy_byte:",
    "    lbu    t0, 0(a1)",
    "    sb     t0, 0(a0)",
    "    addi   a1, a1, 1",
    "    addi   a0, a0, 1",
    "    addi   a2, a2, -1",
    "    j      2b",
    "3:",
    "    li     a0, 0",
    "    ret",
    ".globl azos_user_copy_lost",
    "azos_user_copy_lost:",
    "    li     a0, 1",
    "    ret",
    ".popsection",
);

azos_arch_api::user_copy_calls!("riscv64");
