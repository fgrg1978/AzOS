// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! lld writes this size to `PT_GNU_STACK.p_memsz`, which the loader reads.

fn main() {
    println!("cargo:rustc-link-arg-bins=-zstack-size={}", 16 * 1024);
}
