// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_seclog_verify")).args(args).output().unwrap()
}

fn said(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn boot_options_need_a_reference() {
    let pcr = format!("9={}", "ab".repeat(32));
    for opt in [["--pcr", pcr.as_str()].as_slice(), ["--no-tpm"].as_slice(), ["--pcr-base", "8"].as_slice()] {
        let o = run(&[opt, &["Cargo.toml"]].concat());
        assert_eq!(o.status.code(), Some(3), "{opt:?}: {}", said(&o));
        assert!(said(&o).contains("need --boot-reference"), "{opt:?}: {}", said(&o));
    }
}

#[test]
fn bad_reference_is_usage_error() {
    let o = run(&["--boot-reference", "Cargo.toml", "Cargo.toml"]);
    assert_eq!(o.status.code(), Some(3), "{}", said(&o));
    assert!(said(&o).contains("stage how digest-hex"), "{}", said(&o));
}
