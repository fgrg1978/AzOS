// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[path = "../../../../userspace/tests/ipctest/src/runner.rs"]
mod runner;

#[test]
fn phase_p_spawn_failure_status() {
    let results = runner::Results::new();
    results.record(true);
    assert_eq!(results.exit_status(), 0);
    runner::phase_p(|| -1, |_, ok, _| results.record(ok), || panic!("server did not start"));
    assert_eq!(results.checks(), 2);
    assert_eq!(results.exit_status(), 1);
}
