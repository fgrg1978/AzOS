// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only

#[test]
fn kernel_linker_contracts() {
    let output = std::process::Command::new("python3")
        .arg("-B")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/linker.py"))
        // The helper runs at the workspace root with the kernel's toolchain.
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("RUSTC")
        .output()
        .expect("run kernel linker checks");
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}
