// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A seccomp denial ends the program (Linux strict-mode `SECCOMP_RET_KILL_PROCESS`). It does not return `-1`.
// The two recorders run in program order, so the tests see whether the record was written before the kill.

use super::harness::serial;

/// The record carries the denied number and the `0xDEAD` marker, and lands before the kill.
/// **Canary.** Swap the two statements in `seccomp_deny_kill` (kill, then record): `shim_take_trace_events()` comes back empty.
#[test]
fn an_unlisted_syscall_records_the_denial_before_it_kills_the_task() {
    let _g = serial();
    let _ = azos_ipc::shim_take_trace_events();
    let _ = azos_sched::shim_take_exit_codes();

    let result = std::panic::catch_unwind(|| {
        seccomp_deny_kill(4242);
    });

    let err = result.expect_err("seccomp_deny_kill returned instead of ending the task");
    let msg = err
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| err.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_default();
    assert!(
        msg.contains(azos_sched::TASK_EXIT_MARKER),
        "the kill did not go through task_exit_with_code: {msg:?}",
    );

    assert_eq!(
        azos_ipc::shim_take_trace_events(),
        vec![(azos_ipc::TRACE_SYSCALL, 4242u32, 0xDEADu32, 0u32, 0u32)],
        "the denial was not recorded, or not recorded before the kill",
    );
    assert_eq!(
        azos_sched::shim_take_exit_codes(),
        vec![breach_exit(azos_abi::exit_note::BreachKind::Syscall, 4242)],
        "the task was not killed with the breach note",
    );
}

#[test]
fn the_kill_exit_is_a_breach_note_naming_the_number() {
    use azos_abi::exit_note::{BreachKind, ExitNote};
    for (kind, what) in [(BreachKind::Syscall, 4242u16), (BreachKind::Iface, 7), (BreachKind::Op, 0x2a05)] {
        assert_eq!(ExitNote::from_code(breach_exit(kind, u64::from(what))), ExitNote::Breach { kind, what });
    }
}

/// `dispatch.rs` is not compiled here, so the `Deny` arm is checked as source text.
/// **Canary.** Replace the arm's call with `return E_PERM;`: the `E_PERM` assertion below goes red.
#[test]
fn the_deny_arm_calls_seccomp_deny_kill_and_only_that() {
    const DISPATCH: &str = include_str!("../../../../crates/core/syscall/src/dispatch.rs");
    let at = DISPATCH
        .find("FilterVerdict::Deny =>")
        .expect("FilterVerdict::Deny arm not found in dispatch.rs");
    let line_end = at + DISPATCH[at..].find('\n').expect("end of the Deny arm's line");
    let arm_line = &DISPATCH[at..line_end];
    assert!(
        arm_line.contains("seccomp_deny_kill(num)"),
        "the Deny arm no longer calls seccomp_deny_kill(num):\n{arm_line}",
    );
    assert!(
        !arm_line.contains("E_PERM"),
        "the Deny arm still mentions E_PERM — V1.8 replaced that return:\n{arm_line}",
    );
}

/// A forced stop is the ancestor's stop, not a profile breach: the asked-for code, and no `0xDEAD` denial.
/// **Canary.** Delete the forced-exit branch at the top of `seccomp_deny_kill`: the exit code is 159 and a denial is recorded.
#[test]
fn a_forced_stop_ends_with_its_own_code_and_records_no_denial() {
    let _g = serial();
    let _ = azos_ipc::shim_take_trace_events();
    let _ = azos_sched::shim_take_exit_codes();
    azos_sched::scheduler::shim_set_forced_exit(Some(130));

    let result = std::panic::catch_unwind(|| {
        seccomp_deny_kill(64);
    });
    azos_sched::scheduler::shim_set_forced_exit(None);
    assert!(result.is_err(), "seccomp_deny_kill returned instead of ending the task");
    assert_eq!(azos_sched::shim_take_exit_codes(), vec![130]);
    assert!(azos_ipc::shim_take_trace_events().is_empty(), "a stop was recorded as a denial");
}
