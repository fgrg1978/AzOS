// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The copy out of a user frame that a memory error does not take the kernel down with (Kconfig `RAS_USER_COPY`): a leaf with no
//! frame, so its caller goes on from [`recovery`] as from a return that says no.

// `rep movsb` leaves the count and the pointers where the error stopped it, and is one instruction: both names are its address.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
core::arch::global_asm!(
    ".pushsection .text.azos_user_copy, \"ax\", @progbits",
    ".balign 16",
    ".globl azos_user_copy",
    ".type azos_user_copy, @function",
    "azos_user_copy:",
    "    mov rcx, rdx",
    ".globl azos_user_copy_wide",
    ".globl azos_user_copy_byte",
    "azos_user_copy_wide:",
    "azos_user_copy_byte:",
    "    rep movsb",
    "    xor eax, eax",
    "    ret",
    ".globl azos_user_copy_lost",
    "azos_user_copy_lost:",
    "    mov eax, 1",
    "    ret",
    ".size azos_user_copy, . - azos_user_copy",
    ".popsection",
);

azos_arch_api::user_copy_calls!("x86_64");
