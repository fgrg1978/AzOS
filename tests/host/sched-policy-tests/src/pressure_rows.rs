// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The booted CPU pressure rows (tools/gate/rows/sched.sh) build a kernel that counts it: without Kconfig SCHED_PSI the ktest skips.

use std::process::Command;

/// The rows' own functions over stubs that print each row and the line it adds to the gate's configuration.
const ROWS: &str = r#"
source tools/gate/rows/sched.sh
par() { shift; "$@"; }
ktest_row() { echo "$1: the gate's cell"; }
x86_ktest_row() { ktest_row "$@"; }
ktest_row_cfgline() { echo "$1: $KCFG_TAG $KCFG_LINE $KCFG_GREP"; }
x86_ktest_row_cfgline() { echo "$1: $KCFG_TAG $KCFG_LINE"; }
gate_rows_ktest_cpu_pressure_rv
gate_rows_ktest_cpu_pressure_x86
"#;

/// Mutants `psi-row-unconfigured`, `psi-row-unconfigured-x86`.
#[test]
fn pressure_rows_configure_psi() {
    let out = Command::new("bash")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../.."))
        .args(["-uc", ROWS])
        .output()
        .expect("bash");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let mut want = Vec::new();
    for (isa, line) in [
        ("rv", "psi CONFIG_SCHED_PSI=y CONFIG_SCHED_PSI=y"),
        ("arm", "psi CONFIG_SCHED_PSI=y CONFIG_SCHED_PSI=y"),
        ("x86", "psi CONFIG_SCHED_PSI=y"),
    ] {
        want.push(format!("ktest cpu pressure ({isa}): {line}"));
        want.push(format!("ktest cpu pressure canary ({isa}): {line}"));
    }
    assert_eq!(String::from_utf8(out.stdout).unwrap().lines().collect::<Vec<_>>(), want);
}
