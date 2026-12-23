// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use std::process::Command;

fn run(args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_login_enroll")).args(args).output().expect("login_enroll runs");
    (out.status.success(), String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// **Canary.** Change a label of `login_public`: the pinned line is red.
#[test]
fn the_tool_prints_the_pinned_verifier_and_refuses_what_derives_nothing() {
    let seed = "42".repeat(32);
    let ok = ["--seed", seed.as_str(), "--user", "alice", "--id", "1", "--passphrase", "correct horse"];
    assert_eq!(run(&ok), (true, "11e8d134d4040a60c94add237482696872b585d6a282220adb1a42d6c4b37a98".to_string()));
    let zero = "00".repeat(32);
    assert!(!run(&["--seed", zero.as_str(), "--user", "alice", "--id", "1", "--passphrase", "x"]).0, "a board without a seed");
    assert!(!run(&["--seed", seed.as_str(), "--user", "alice", "--id", "0", "--passphrase", "x"]).0, "account ids start at 1");
    assert!(!run(&["--seed", "42", "--user", "alice", "--id", "1", "--passphrase", "x"]).0, "a short seed");
    assert!(!run(&["--seed", seed.as_str(), "--user", "alice", "--id", "2147483648", "--passphrase", "x"]).0, "past the last id");
}

#[test]
fn malformed_full_seed_usage_error() {
    for seed in [format!("0é{}", "0".repeat(61)), "+f".repeat(32)] {
        let out = Command::new(env!("CARGO_BIN_EXE_login_enroll"))
            .args(["--seed", &seed, "--user", "alice", "--id", "1", "--passphrase", "x"])
            .output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("--seed is 64 hex digits"));
    }
}
