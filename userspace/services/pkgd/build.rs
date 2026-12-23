// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An install parses a topology (`parse_caps_with` alone holds 16 KiB), checks its signature and may fetch over TLS.

fn main() {
    println!("cargo:rustc-link-arg-bins=-zstack-size={}", 64 * 1024);
}
