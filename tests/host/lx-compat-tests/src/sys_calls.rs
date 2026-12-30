// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The foreign-ABI calls of `azos_lx_sys`: which number, which words, which answer.

use azos_abi::error::Status;
use azos_abi::invoke::{DOMAIN_CHILD_CAP, DOMAIN_SELF, DOMAIN_CLEAR_THREAD_ON_EXIT, INVOKE_REGS};
use azos_abi::syscall_nr::{
    futex_a1, FUTEX_OP_PI_LOCK, FUTEX_OP_PI_NAME, FUTEX_OP_PI_TRYLOCK, FUTEX_OP_PI_UNLOCK, FUTEX_PI_FOREIGN, SYS_FOREIGN_ENTRY,
    SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_GETPID, SYS_INVOKE,
};
use azos_rt_core::{calls, kernel};

use crate::lx_sys;

fn own_domain() -> u64 {
    DOMAIN_SELF.to_word() as u64
}

/// The process id and the cheapest trap are one call, `SYS_GETPID` with no word, and its answer is passed on whole.
#[test]
fn process_id_one_bare_call() {
    kernel(&[41, -(Status::Unsupported as isize)]);
    assert_eq!(lx_sys::foreign_getpid(), 41);
    assert_eq!(lx_sys::null_call(), -(Status::Unsupported as i64), "a native program is refused");
    assert_eq!(calls(), vec![(SYS_GETPID, [0; 6]), (SYS_GETPID, [0; 6])]);
}

/// The word the thread's end clears goes to the caller's own Domain, in the register form; a program with no foreign entry is refused.
#[test]
fn clear_word_to_own_domain() {
    kernel(&[0, -(Status::Unsupported as isize)]);
    // SAFETY: the recorder uses no word it is given.
    let word = unsafe { lx_sys::ForeignWord::new(0x2000) };
    assert_eq!(lx_sys::foreign_set_clear_tid(word), 0);
    assert_eq!(lx_sys::foreign_set_clear_tid(lx_sys::ForeignWord::NONE), -(Status::Unsupported as isize));
    let op = u64::from(DOMAIN_CLEAR_THREAD_ON_EXIT) | INVOKE_REGS;
    assert_eq!(calls(), vec![(SYS_INVOKE, [own_domain(), op, 0x2000, 0, 0, 0]), (SYS_INVOKE, [own_domain(), op, 0, 0, 0, 0])]);
}

/// A child's Domain handle is asked for by its task id, from the caller's own Domain.
#[test]
fn child_handle_by_task_id() {
    kernel(&[7]);
    assert_eq!(lx_sys::domain_child_cap(5), 7);
    assert_eq!(calls(), vec![(SYS_INVOKE, [own_domain(), u64::from(DOMAIN_CHILD_CAP) | INVOKE_REGS, 5, 0, 0, 0])]);
}

/// The entry registered, and withdrawn with 0, is the first word of `SYS_FOREIGN_ENTRY`.
#[test]
fn trap_entry_is_first_word() {
    kernel(&[0, 0]);
    // SAFETY: the recorder enters nothing.
    let enter = |entry| unsafe { lx_sys::foreign_entry(entry) };
    assert_eq!(enter(0x1234), 0);
    assert_eq!(enter(0), 0);
    assert_eq!(calls(), vec![(SYS_FOREIGN_ENTRY, [0x1234, 0, 0, 0, 0, 0]), (SYS_FOREIGN_ENTRY, [0; 6])]);
}

/// The foreign PI words use the foreign naming flag; a refusal comes back as its status.
#[test]
fn pi_words_carry_foreign_flag() {
    kernel(&[0, 0, 0, 0, -(Status::Denied as isize)]);
    assert_eq!(lx_sys::futex_pi_name(77), Ok(()));
    // SAFETY: the recorder uses no word it is given.
    let word = unsafe { lx_sys::ForeignWord::new(0x3000) };
    let lock = |ns, try_only| lx_sys::futex_lock_pi_foreign_addr(word, ns, try_only);
    let unlock = || lx_sys::futex_unlock_pi_foreign_addr(word);
    assert_eq!(lock(5, false), Ok(()));
    assert_eq!(lock(0, true), Ok(()));
    assert_eq!(unlock(), Ok(()));
    assert_eq!(unlock(), Err(Status::Denied));
    let named = |op| futex_a1(op, FUTEX_PI_FOREIGN);
    assert_eq!(
        calls(),
        vec![
            (SYS_FUTEX_WAKE, [0, futex_a1(FUTEX_OP_PI_NAME, 77), 0, 0, 0, 0]),
            (SYS_FUTEX_WAIT, [0x3000, named(FUTEX_OP_PI_LOCK), 5, 0, 0, 0]),
            (SYS_FUTEX_WAIT, [0x3000, named(FUTEX_OP_PI_TRYLOCK), 0, 0, 0, 0]),
            (SYS_FUTEX_WAKE, [0x3000, named(FUTEX_OP_PI_UNLOCK), 0, 0, 0, 0]),
            (SYS_FUTEX_WAKE, [0x3000, named(FUTEX_OP_PI_UNLOCK), 0, 0, 0, 0]),
        ]
    );
}
