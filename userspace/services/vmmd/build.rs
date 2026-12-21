// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The stack this image asks for: 20 KiB. Its deepest static chain is 14.7 KiB, 18 KiB with the margin.
//! lld writes that as `p_memsz` of `PT_GNU_STACK` (no file bytes, no PT_LOAD). Without the header the loader uses `USER_STACK_SIZE_KB`.

fn main() {
    println!("cargo:rustc-link-arg-bins=-zstack-size={}", 20 * 1024);
}
