// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! 20 KiB stack. The deepest static chain is 11.6 KiB and the sink's state is in `.bss`.

fn main() {
    println!("cargo:rustc-link-arg-bins=-zstack-size={}", 20 * 1024);
}
