// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! 40 KiB stack: the deepest static chain, `main > parse`, is 29 KiB, 36.6 KiB with the stack lint's 25% margin.
//! The loader reads `PT_GNU_STACK.p_memsz` as the stack size, defaulting to `USER_STACK_SIZE_KB` if absent.

fn main() {
    println!("cargo:rustc-link-arg-bins=-zstack-size={}", 40 * 1024);
}
