// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Build script of the suites whose tests read stack frames: below opt-level 2 a frame is not the kernel's.

fn main() {
    println!("cargo:rustc-check-cfg=cfg(azos_unoptimised)");
    println!("cargo:rerun-if-env-changed=OPT_LEVEL");
    let level = std::env::var("OPT_LEVEL").unwrap_or_default();
    println!("cargo:rustc-env=AZOS_OPT_LEVEL={level}");
    if matches!(level.as_str(), "0" | "1") {
        println!("cargo:rustc-cfg=azos_unoptimised");
    }
}
