// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The process syscalls with no host test before this file: `SYS_EXIT`,
// `SYS_GETPID`, `SYS_YIELD`, `SYS_FOREIGN_FORK`, and `DOMAIN_WAIT` on
// `DOMAIN_SELF` (any child; the wait on a child's handle is `domain_cap.rs`'s).
//
// The scheduler is the `shims/sched` stand-in: the exit-notice table, the
// yield and the fork are programmed per test (unprogrammed they are `todo!()`,
// so a handler that reaches one unexpectedly still panics). What is under
// test is the handler: which parent it asks for, what it refuses before
// asking, and the note it answers in the reply word (no user memory: the
// status pointer the op once took is gone).

use super::harness::serial;
use azos_abi::error::Status;
use azos_abi::invoke::WAIT_FOREVER;
use azos_sched::ShimExitNote;

const ME: u32 = 21;
/// What the reply word holds before the call: a note no exit leaves.
const UNTOUCHED: u64 = 0xEEEE_EEEE;

fn note(parent: u32, child: u32, code: i32) -> ShimExitNote {
    ShimExitNote { parent, child, code, domain: 0 }
}

/// `DOMAIN_WAIT` on `DOMAIN_SELF` with the words `w`: the answer and the
/// reply word.
fn wait_any(w: [u64; 4]) -> (i64, u64) {
    let mut n = UNTOUCHED;
    let r = super::sys_domain_wait(&w, &mut n);
    (r, n)
}

// ── SYS_GETPID / SYS_YIELD / SYS_EXIT ─────────────────────────────────────

#[test]
fn getpid_answers_the_current_tid() {
    let _g = serial();
    azos_sched::set_current_task_tid(4242);
    assert_eq!(super::sys_getpid(), 4242);
    azos_sched::set_current_task_tid(7);
    assert_eq!(super::sys_getpid(), 7);
}

#[test]
fn yield_yields_exactly_once_and_answers_zero() {
    let _g = serial();
    azos_sched::shim_arm_yield();
    assert_eq!(super::sys_yield(), 0);
    assert_eq!(azos_sched::shim_yields(), Some(1), "sys_yield did not yield once");
}

// ── The fork op ───────────────────────────────────────────────────────────

/// The fork forwards the trap state unchanged, and the child TID comes back
/// as the fork reported it.
#[cfg(feature = "personality-foreign")]
#[test]
fn fork_forwards_the_trap_state_unchanged() {
    let _g = serial();
    let regs: azos_sched::UserRegs = [0; 32];
    let at = &regs as *const _ as usize;

    azos_sched::process::shim_program_fork(33);
    assert_eq!(super::sys_fork(0x1_0040, 0x7fff_f000, &regs), 33);
    assert_eq!(
        azos_sched::process::shim_take_fork_calls(),
        Some(vec![(0x1_0040, 0x7fff_f000, at)]),
    );

    // A failed fork is reported as the fork reported it.
    azos_sched::process::shim_program_fork(-1);
    assert_eq!(super::sys_fork(0, 0, &regs), -1);
}

// ── DOMAIN_WAIT on DOMAIN_SELF ───────────────────────────────────────────────

/// **The wait for any child answers the child's id and puts its note in the
/// reply word,** and the notice is gone after.
#[test]
fn wait_any_answers_the_childs_id_and_its_note() {
    let _g = serial();
    azos_sched::set_current_task_tid(ME);
    azos_sched::shim_program_exit_notes(&[note(ME, 60, -42)], &[]);
    assert_eq!(wait_any([0; 4]), (60, u64::from(-42i32 as u32)));
    assert_eq!(wait_any([0; 4]).0, Status::TimedOut.to_syscall_ret(), "the notice survived the reap");
    let (left, asked) = azos_sched::shim_take_exit_table().unwrap();
    assert!(left.is_empty(), "{left:?}");
    assert_eq!(asked, vec![(ME, None), (ME, None)], "asked for the caller's children only");
}

/// **Nothing of the caller's finished: `TimedOut`, and another parent's
/// notice stays.** The reply word is not written.
#[test]
fn wait_any_with_nothing_finished_is_timed_out_and_leaves_other_parents_notices() {
    let _g = serial();
    azos_sched::set_current_task_tid(ME);
    azos_sched::shim_program_exit_notes(&[note(99, 63, 5)], &[]);
    assert_eq!(wait_any([0; 4]), (Status::TimedOut.to_syscall_ret(), UNTOUCHED));
    let (left, _) = azos_sched::shim_take_exit_table().unwrap();
    assert_eq!(left, vec![note(99, 63, 5)], "another parent's notice was consumed");
}

/// **`DOMAIN_WAIT` answers `TimedOut` for a child that has not ended** (asked
/// not to block here; a wait with a time does the same at its deadline) and
/// the child's id once it has. Canary `domain-wait-timeout-refused-canary`:
/// the live child reads `-1`.
#[test]
fn domain_wait_answers_timed_out_for_a_child_that_has_not_ended() {
    let _g = serial();
    azos_sched::set_current_task_tid(ME);
    azos_sched::shim_program_exit_notes(&[note(ME, 72, 5)], &[(ME, 81)]);
    assert_eq!(wait_any([0; 4]), (72, 5), "an ended one");
    assert_eq!(wait_any([0; 4]), (Status::TimedOut.to_syscall_ret(), UNTOUCHED), "a live child");
    let _ = azos_sched::shim_take_exit_table();
}

/// **The only word is the time; the others are 0, or the call is `Invalid`
/// before the table is asked.** The table is left unprogrammed on purpose: a
/// handler that read it first would reach the shim's `todo!()`. A child's task
/// id in a word is no way to name it.
#[test]
fn wait_any_takes_no_word_but_the_time() {
    let _g = serial();
    azos_sched::set_current_task_tid(ME);
    for w in [[0, 70, 0, 0], [0, 0, 1, 0], [0, 0, 0, u64::MAX]] {
        assert_eq!(wait_any(w), (Status::Invalid.to_syscall_ret(), UNTOUCHED), "{w:?}");
    }
}

/// **A sleeping wait ends on a stop request** (`Interrupted`; the shim's
/// `stop_requested` answers yes), and a wait with no child left that could end
/// would answer `NotChild` instead of sleeping.
#[test]
fn a_sleeping_wait_for_any_ends_on_a_stop_request() {
    let _g = serial();
    azos_sched::set_current_task_tid(ME);
    azos_sched::shim_program_exit_notes(&[], &[]);
    assert_eq!(wait_any([WAIT_FOREVER, 0, 0, 0]), (Status::Interrupted.to_syscall_ret(), UNTOUCHED));
    let _ = azos_sched::shim_take_exit_table();
}
