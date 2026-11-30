// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// tools/lint/user_stacks.py checks this figure against the deepest static call chain.
fn main() {
    println!("cargo:rustc-link-arg-bins=-zstack-size={}", 64 * 1024);
}
