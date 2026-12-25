// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A key exchange and the check of a login's signature run deeper than the default stack.

fn main() {
    println!("cargo:rustc-link-arg-bins=-zstack-size={}", 64 * 1024);
}
