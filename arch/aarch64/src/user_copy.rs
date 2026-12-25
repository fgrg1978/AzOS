// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The copy out of a user frame that a memory error does not take the kernel down with (Kconfig `RAS_USER_COPY`): a leaf with no
//! frame, so its caller goes on from [`recovery`] as from a return that says no.

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
core::arch::global_asm!(
    r#"
    .pushsection .text.azos_user_copy, "ax"
    .balign 16
    .globl azos_user_copy
    .type azos_user_copy, %function
azos_user_copy:
    hint    #34             // bti c
1:  cmp     x2, #16
    b.lo    2f
    .globl azos_user_copy_wide
azos_user_copy_wide:
    ldp     x3, x4, [x1], #16
    stp     x3, x4, [x0], #16
    sub     x2, x2, #16
    b       1b
2:  cbz     x2, 3f
    .globl azos_user_copy_byte
azos_user_copy_byte:
    ldrb    w3, [x1], #1
    strb    w3, [x0], #1
    sub     x2, x2, #1
    b       2b
3:  mov     x0, #0
    ret
    .globl azos_user_copy_lost
azos_user_copy_lost:
    mov     x0, #1
    ret
    .size azos_user_copy, . - azos_user_copy
    .popsection
"#
);

azos_arch_api::user_copy_calls!("aarch64");
