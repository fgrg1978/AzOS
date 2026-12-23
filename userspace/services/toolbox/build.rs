// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The process table lives in static storage. The applets fit in 16 KiB with the lint margin.

fn main() {
    println!("cargo:rustc-link-arg-bins=-zstack-size={}", 16 * 1024);
}
