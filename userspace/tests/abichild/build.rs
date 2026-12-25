// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Twice the default stack, so the child tells a stack of the size it asked for from the default one.

const STACK_BYTES: usize = 32 * 1024;

fn main() {
    println!("cargo:rustc-link-arg-bins=-zstack-size={STACK_BYTES}");
    println!("cargo:rustc-env=ABICHILD_STACK_BYTES={STACK_BYTES}");
}
