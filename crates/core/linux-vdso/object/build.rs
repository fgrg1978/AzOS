// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

fn main() {
    let (node, symbol) = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("riscv64") => ("LINUX_4.15", "__vdso_getrandom"),
        Ok("aarch64") => ("LINUX_2.6.39", "__kernel_getrandom"),
        Ok("x86_64") => ("LINUX_2.6", "__vdso_getrandom"),
        other => panic!("no vDSO version node for {other:?}"),
    };
    let out = std::env::var("OUT_DIR").unwrap();
    let versions = format!("{out}/vdso.versions");
    std::fs::write(&versions, format!("{node} {{ global: {symbol}; local: *; }};\n")).unwrap();
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    println!("cargo:rerun-if-changed=vdso.ld");
    if symbol != "__vdso_getrandom" {
        println!("cargo:rustc-link-arg-bins=--defsym={symbol}=__vdso_getrandom");
    }
    for arg in [
        "-shared".to_string(),
        "-no-pie".to_string(),
        "--strip-all".to_string(),
        "-soname=linux-vdso.so.1".to_string(),
        "-nostdlib".to_string(),
        "--hash-style=both".to_string(),
        "-znorelro".to_string(),
        "-zmax-page-size=4096".to_string(),
        "--no-eh-frame-hdr".to_string(),
        format!("--version-script={versions}"),
        format!("-T{dir}/vdso.ld"),
    ] {
        println!("cargo:rustc-link-arg-bins={arg}");
    }
}
