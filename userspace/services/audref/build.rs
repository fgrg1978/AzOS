// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Recovery's deepest static call chain needs a 20 KiB stack.
//! lld writes the size to `PT_GNU_STACK.p_memsz`, which the loader reads.

fn main() {
    println!("cargo:rustc-link-arg-bins=-zstack-size={}", 20 * 1024);
}
