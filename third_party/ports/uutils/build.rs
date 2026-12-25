// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! 64 KiB stack: reading the options is the deepest part of every command, and `cat` keeps an 8 KiB buffer.

fn main() {
    println!("cargo:rustc-link-arg-bins=-zstack-size={}", 64 * 1024);
}
