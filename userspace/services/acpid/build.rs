// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! 256 KiB stack: AML nests in native frames, `service::LIMITS.depth` levels of at most 4 KiB.

fn main() {
    println!("cargo:rustc-link-arg-bins=-zstack-size={}", 256 * 1024);
}
