// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! 20 KiB stack: deepest chain 13.6 KiB (`_start`, `run`, `stream`), 17 KiB with margin.
//! The loader uses `PT_GNU_STACK.p_memsz` for the request. A missing header or a zero size selects `USER_STACK_SIZE_KB`.

fn main() {
    println!("cargo:rustc-link-arg-bins=-zstack-size={}", 20 * 1024);
}
