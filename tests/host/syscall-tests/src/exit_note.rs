// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The exit note each kernel exit path hands the scheduler
// (`azos_abi::exit_note`): `SYS_EXIT`'s `Exited`, a seccomp kill's `Breach`, a
// forced stop's `Stopped`. The fault and limit kills are the trap layer's
// (`tests/host/trap-tests`). The scheduler is the shim's: it records the code
// `task_exit_with_code` was given and ends the call with a marked panic.

use super::harness::serial;
use azos_abi::exit_note::{BreachKind, ExitNote};
use azos_abi::ushell::StopReason;

/// Run `f`, which must end the task, and return the note it ended with.
fn ended(f: impl FnOnce() + std::panic::UnwindSafe) -> Option<ExitNote> {
    let _ = azos_sched::shim_take_exit_codes();
    let msg = std::panic::catch_unwind(f).expect_err("the call returned");
    let msg = msg.downcast_ref::<String>().cloned().unwrap_or_default();
    assert!(msg.contains(azos_sched::TASK_EXIT_MARKER), "panicked elsewhere: {msg}");
    match azos_sched::shim_take_exit_codes()[..] {
        [c] => Some(ExitNote::from_code(c)),
        ref v => panic!("ended {} times: {v:?}", v.len()),
    }
}

/// **`SYS_EXIT` ends the task with `Exited` of the low 16 bits of `a0`:** a
/// code above 16 bits is masked, never read as another kind of end.
#[test]
fn exit_is_the_low_16_bits_of_a0() {
    let _g = serial();
    for (a0, want) in [(0u64, 0u16), (3, 3), (0x1_0005, 5), (u64::MAX, 0xffff), (2 << 28 | 1 << 16, 0)] {
        assert_eq!(ended(move || { super::sys_exit(a0); }), Some(ExitNote::Exited(want)), "a0={a0:#x}");
    }
}

/// **A seccomp kill is a `Breach` naming the refused syscall.**
#[test]
fn a_seccomp_kill_is_a_breach() {
    let _g = serial();
    azos_sched::scheduler::shim_set_forced_exit(None);
    let _ = azos_ipc::shim_take_trace_events();
    assert_eq!(ended(|| super::seccomp_deny_kill(4242)), Some(ExitNote::Breach { kind: BreachKind::Syscall, what: 4242 }));
    let _ = azos_ipc::shim_take_trace_events();
}

/// **A task a forced stop emptied the filter of ends with the stop's note at
/// that syscall,** not with a breach.
#[test]
fn a_forced_stop_is_its_stopped_note_not_a_breach() {
    let _g = serial();
    let stop = ExitNote::Stopped { forced: true, reason: StopReason::SUPERVISOR };
    azos_sched::scheduler::shim_set_forced_exit(Some(stop.code()));
    let _ = azos_ipc::shim_take_trace_events();
    assert_eq!(ended(|| super::seccomp_deny_kill(4242)), Some(stop));
    azos_sched::scheduler::shim_set_forced_exit(None);
    assert!(azos_ipc::shim_take_trace_events().is_empty(), "a stop is no denial");
}
