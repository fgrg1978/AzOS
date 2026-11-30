// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! 32 KiB stack. A path walk nests a lookup, a directory block's map and an inode read, each with a block-sized buffer.

fn main() {
    println!("cargo:rustc-link-arg-bins=-zstack-size={}", 32 * 1024);
}
