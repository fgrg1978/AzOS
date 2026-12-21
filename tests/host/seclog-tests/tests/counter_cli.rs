// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[test]
fn standalone_counter_usage_error() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_seclog_verify"))
        .args(["--tpm-counter", "7", "Cargo.toml"])
        .output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("requires --tpm-anchor"));
}
