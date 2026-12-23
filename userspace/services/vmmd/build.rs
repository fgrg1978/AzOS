// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Device state is built in place. The main thread fits in 16 KiB and machine_thread has its own LOOP_STACK.

fn main() {
    println!("cargo:rustc-link-arg-bins=-zstack-size={}", 16 * 1024);
}
