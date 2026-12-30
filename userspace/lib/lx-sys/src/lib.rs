// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The calls of a runtime that hosts another system-call ABI. A native program does not link this crate, and all but [`futex_pi_name`] refuse a thread without a foreign entry.
#![cfg_attr(any(target_os = "none", target_os = "azos"), no_std)]

pub use azos_abi::foreign as foreign_abi;

use azos_abi::error::Status;
use azos_abi::invoke::{DOMAIN_CHILD_CAP, DOMAIN_CLEAR_THREAD_ON_EXIT, DOMAIN_SELF};
use azos_abi::syscall_nr::{
    futex_a1, FUTEX_OP_PI_LOCK, FUTEX_OP_PI_NAME, FUTEX_OP_PI_TRYLOCK, FUTEX_OP_PI_UNLOCK, FUTEX_PI_FOREIGN,
    SYS_FOREIGN_ENTRY, SYS_FOREIGN_FORK, SYS_FOREIGN_RESUME, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_GETPID,
};
use azos_rt_core::{invoke, invoke_values, syscall0, syscall1, syscall2, syscall3};

/// Register the calling thread's foreign-ABI trap entry; 0 withdraws it.
/// # Safety
/// `entry` is 0 or the address of code that takes over the thread at a foreign call, with the registers the kernel saves there.
pub unsafe fn foreign_entry(entry: u64) -> i64 {
    unsafe { syscall2(SYS_FOREIGN_ENTRY, entry, 0) as i64 }
}

/// Copy the calling process: 0 in the child, its id in the parent.
pub fn foreign_fork() -> isize {
    fork_returned(syscall0::<SYS_FOREIGN_FORK>())
}

/// The answer of a copy, `r` back. The child is another process, so the id its runtime kept is not its own.
pub fn fork_returned(r: isize) -> isize {
    if r == 0 {
        azos_rt_core::identity::changed();
    }
    r
}

#[inline(always)]
pub fn foreign_getpid() -> i64 {
    syscall0::<SYS_GETPID>() as i64
}

#[inline(always)]
pub fn null_call() -> i64 {
    foreign_getpid()
}

/// Hand the calling thread back to its foreign program with `frame`; returns only on failure.
/// # Safety
/// The kernel restores every register of `frame`: the caller answers for its pc and sp.
pub unsafe fn foreign_resume(frame: *const foreign_abi::ForeignFrame) -> i64 {
    unsafe { syscall1(SYS_FOREIGN_RESUME, frame as u64) as i64 }
}

/// A word of the hosted program that the kernel writes.
#[derive(Clone, Copy)]
pub struct ForeignWord(u64);

impl ForeignWord {
    pub const NONE: Self = Self(0);

    /// # Safety
    /// `addr` is 0 or an atomic 32-bit word, there until no thread holds or waits on it and none that named it to be cleared runs.
    pub unsafe fn new(addr: u64) -> Self {
        Self(addr)
    }
}

/// Name the word the calling thread's end clears and wakes, as `thread::create_with_tls`'s `ctid` does for a new thread.
pub fn foreign_set_clear_tid(word: ForeignWord) -> isize {
    // SAFETY: the maker of `word` answers for it until this thread has ended.
    unsafe { invoke(DOMAIN_SELF.to_word(), DOMAIN_CLEAR_THREAD_ON_EXIT, [word.0, 0, 0, 0]) }.0
}

fn futex_pi(nr: u64, word: ForeignWord, op: u64, name: u32, timeout_ns: u64) -> Result<(), Status> {
    // SAFETY: the PI ops write `word` alone, and its maker answers for it.
    let r = unsafe { syscall3(nr, word.0, futex_a1(op, name), timeout_ns) };
    if r >= 0 {
        Ok(())
    } else {
        Err(Status::from_syscall_ret(r as i64).unwrap_or(Status::Invalid))
    }
}

/// Take a PI word that holds the names threads gave themselves ([`futex_pi_name`]), or only try. `timeout_ns` is relative, 0 for none.
pub fn futex_lock_pi_foreign_addr(word: ForeignWord, timeout_ns: u64, try_only: bool) -> Result<(), Status> {
    let op = if try_only { FUTEX_OP_PI_TRYLOCK } else { FUTEX_OP_PI_LOCK };
    futex_pi(SYS_FUTEX_WAIT, word, op, FUTEX_PI_FOREIGN, timeout_ns)
}

pub fn futex_unlock_pi_foreign_addr(word: ForeignWord) -> Result<(), Status> {
    futex_pi(SYS_FUTEX_WAKE, word, FUTEX_OP_PI_UNLOCK, FUTEX_PI_FOREIGN, 0)
}

/// Name the calling thread in foreign PI words; 0 drops the name.
pub fn futex_pi_name(name: u32) -> Result<(), Status> {
    futex_pi(SYS_FUTEX_WAKE, ForeignWord::NONE, FUTEX_OP_PI_NAME, name, 0)
}

/// A handle to the Domain of child `tid`, forked or adopted. `Denied` once handed out.
pub fn domain_child_cap(tid: u32) -> isize {
    invoke_values::<DOMAIN_CHILD_CAP>(DOMAIN_SELF.to_word(), [tid as u64, 0, 0, 0]).0
}
