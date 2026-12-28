// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `SYS_EXIT`, `SYS_GETPID`, `SYS_YIELD`, `SYS_FOREIGN_FORK`, and `DOMAIN_WAIT` on `DOMAIN_SELF`.
// Unprogrammed yield and fork are `todo!()`, so a handler that reaches one still panics. The reply word is the note.

use super::harness::serial;
use azos_abi::error::Status;
use azos_abi::invoke::WAIT_FOREVER;
use azos_sched::ShimExitNote;

const ME: u32 = 21;
const UNTOUCHED: u64 = 0xEEEE_EEEE;

fn note(parent: u32, child: u32, code: i32) -> ShimExitNote {
    ShimExitNote { parent, child, code, domain: 0 }
}

fn wait_any(w: [u64; 4]) -> (i64, u64) {
    let mut n = UNTOUCHED;
    let r = super::sys_domain_wait(&w, &mut n);
    (r, n)
}

/// A thread that hosts a foreign program is told its process id; a native one is told the call is not served, and cannot
/// name a word its end clears. Canary `native-getpid-served-canary`.
#[test]
fn native_has_no_process_id() {
    let _g = serial();
    let unsupported = azos_abi::error::Status::Unsupported.to_syscall_ret();
    let clear = |addr: u64| {
        let mut out = crate::dispatch::SyscallOut::new();
        let op = azos_abi::invoke::INVOKE_REGS | u64::from(azos_abi::invoke::DOMAIN_CLEAR_THREAD_ON_EXIT);
        crate::invoke::sys_invoke(azos_abi::invoke::DOMAIN_SELF.to_wire(), op, addr, 0, 0, 0, &mut out)
    };
    azos_sched::set_current_task_tid(4242);
    azos_sched::scheduler::set_current_syscall_filter(azos_sched::filter::SyscallFilter::disabled());
    assert_eq!(super::sys_getpid(), unsupported);
    assert_eq!(clear(0x1000), unsupported);
    #[cfg(feature = "personality-foreign")]
    {
        azos_sched::foreign::shim_set_entry(0x4000);
        assert_eq!(super::sys_getpid(), 4242);
        assert_eq!(clear(0x1000), 0);
        assert_eq!(clear(0), 0);
        azos_sched::foreign::shim_set_entry(0);
        assert_eq!(super::sys_getpid(), unsupported);
    }
}

#[test]
fn yield_yields_exactly_once_and_answers_zero() {
    let _g = serial();
    azos_sched::shim_arm_yield();
    assert_eq!(super::sys_yield(), 0);
    assert_eq!(azos_sched::shim_yields(), Some(1), "sys_yield did not yield once");
}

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

    azos_sched::process::shim_program_fork(-1);
    assert_eq!(super::sys_fork(0, 0, &regs), -1);
}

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

#[test]
fn wait_any_with_nothing_finished_is_timed_out_and_leaves_other_parents_notices() {
    let _g = serial();
    azos_sched::set_current_task_tid(ME);
    azos_sched::shim_program_exit_notes(&[note(99, 63, 5)], &[]);
    assert_eq!(wait_any([0; 4]), (Status::TimedOut.to_syscall_ret(), UNTOUCHED));
    let (left, _) = azos_sched::shim_take_exit_table().unwrap();
    assert_eq!(left, vec![note(99, 63, 5)], "another parent's notice was consumed");
}

/// Canary `domain-wait-timeout-refused-canary`: the live child reads `-1`.
#[test]
fn domain_wait_answers_timed_out_for_a_child_that_has_not_ended() {
    let _g = serial();
    azos_sched::set_current_task_tid(ME);
    azos_sched::shim_program_exit_notes(&[note(ME, 72, 5)], &[(ME, 81)]);
    assert_eq!(wait_any([0; 4]), (72, 5), "an ended one");
    assert_eq!(wait_any([0; 4]), (Status::TimedOut.to_syscall_ret(), UNTOUCHED), "a live child");
    let _ = azos_sched::shim_take_exit_table();
}

/// A non-zero word besides the time is `Invalid` before the table is asked, else the shim's `todo!()`.
#[test]
fn wait_any_takes_no_word_but_the_time() {
    let _g = serial();
    azos_sched::set_current_task_tid(ME);
    for w in [[0, 70, 0, 0], [0, 0, 1, 0], [0, 0, 0, u64::MAX]] {
        assert_eq!(wait_any(w), (Status::Invalid.to_syscall_ret(), UNTOUCHED), "{w:?}");
    }
}

#[test]
fn a_sleeping_wait_for_any_ends_on_a_stop_request() {
    let _g = serial();
    azos_sched::set_current_task_tid(ME);
    azos_sched::shim_program_exit_notes(&[], &[]);
    assert_eq!(wait_any([WAIT_FOREVER, 0, 0, 0]), (Status::Interrupted.to_syscall_ret(), UNTOUCHED));
    let _ = azos_sched::shim_take_exit_table();
}
