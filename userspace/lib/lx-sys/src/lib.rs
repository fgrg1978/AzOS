// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The foreign-ABI calls of a runtime that hosts another system-call ABI. A native program does not link this crate.
#![cfg_attr(any(target_os = "none", target_os = "azos"), no_std)]

pub use azos_abi::foreign as foreign_abi;

use azos_abi::error::Status;
use azos_abi::syscall_nr::{
    futex_a1, FUTEX_OP_PI_LOCK, FUTEX_OP_PI_NAME, FUTEX_OP_PI_TRYLOCK, FUTEX_OP_PI_UNLOCK, FUTEX_PI_FOREIGN,
    SYS_FOREIGN_ENTRY, SYS_FOREIGN_FORK, SYS_FOREIGN_RESUME, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE, SYS_GETPID,
};
use azos_rt_core::{invoke, invoke_values, syscall0, syscall1, syscall2, syscall5};

/// Register the calling thread's foreign-ABI trap entry; 0 withdraws it. 0 or a negative errno.
/// # Safety
/// `entry` is 0 or the address of code that takes over the thread at a foreign call, with the registers the kernel saves there.
pub unsafe fn foreign_entry(entry: u64) -> i64 {
    unsafe { syscall2(SYS_FOREIGN_ENTRY, entry, 0) as i64 }
}

/// Copy the calling process for a hosted foreign `fork`: 0 in the child, its id in the parent. Only a thread with a foreign entry may ask.
pub fn foreign_fork() -> isize {
    fork_returned(unsafe { syscall0(SYS_FOREIGN_FORK) })
}

/// The process id of the foreign program the calling thread hosts (`SYS_GETPID`); `Unsupported` without a foreign entry.
#[inline(always)]
pub fn foreign_getpid() -> i64 {
    unsafe { syscall0(SYS_GETPID) as i64 }
}

/// The cheapest trap there is, for a benchmark: a call answered from its number alone. A native program is refused.
#[inline(always)]
pub fn null_call() -> i64 {
    foreign_getpid()
}

/// Name the word the calling thread's end clears and wakes (`DOMAIN_CLEAR_THREAD_ON_EXIT`; 0: none), as `thread::create_with_tls`'s `ctid` does for a new thread. `Unsupported` without a foreign entry.
/// # Safety
/// `addr` is 0 or a 32-bit word the kernel may zero when the thread ends: it stays this process's, for that, until then.
pub unsafe fn foreign_set_clear_tid(addr: u64) -> isize {
    // SAFETY: the caller's contract.
    unsafe { invoke(azos_abi::invoke::DOMAIN_SELF.to_word(), azos_abi::invoke::DOMAIN_CLEAR_THREAD_ON_EXIT, [addr, 0, 0, 0]) }.0
}

/// The answer of a copy, `r` back. The child (0) is another process: the id its runtime kept is the parent's no more.
pub fn fork_returned(r: isize) -> isize {
    if r == 0 {
        azos_rt_core::identity::changed();
    }
    r
}

/// Hand the calling thread back to its foreign program with `frame`; returns only on failure.
/// # Safety
/// The kernel restores every register of `frame`: the caller answers for its pc and sp.
pub unsafe fn foreign_resume(frame: *const foreign_abi::ForeignFrame) -> i64 {
    unsafe { syscall1(SYS_FOREIGN_RESUME, frame as u64) as i64 }
}

/// # Safety
/// `addr` is a live 32-bit atomic word of a PI lock, or 0 for an op on none.
unsafe fn futex_pi(nr: u64, addr: usize, op: u64, flags: u32, timeout_ns: u64) -> Result<(), Status> {
    // SAFETY: the caller's contract.
    let r = unsafe { syscall5(nr, addr as u64, futex_a1(op, flags), timeout_ns, 0, 0) };
    if r >= 0 {
        Ok(())
    } else {
        Err(Status::from_syscall_ret(r as i64).unwrap_or(Status::Invalid))
    }
}

/// Take the PI word at `addr` (or only try), a word holding the names this process's threads gave themselves ([`futex_pi_name`]): a personality runtime's PI words. `timeout_ns` relative, 0: none.
/// # Safety
/// `addr` is a 32-bit atomic word used as a PI lock, live until no thread holds it or waits on it: the kernel writes it.
pub unsafe fn futex_lock_pi_foreign_addr(addr: usize, timeout_ns: u64, try_only: bool) -> Result<(), Status> {
    let op = if try_only { FUTEX_OP_PI_TRYLOCK } else { FUTEX_OP_PI_LOCK };
    // SAFETY: the caller's contract.
    unsafe { futex_pi(SYS_FUTEX_WAIT, addr, op, FUTEX_PI_FOREIGN, timeout_ns) }
}

/// Release the PI word at `addr`, a word of foreign names, to its top waiter.
/// # Safety
/// As [`futex_lock_pi_foreign_addr`].
pub unsafe fn futex_unlock_pi_foreign_addr(addr: usize) -> Result<(), Status> {
    // SAFETY: the caller's contract.
    unsafe { futex_pi(SYS_FUTEX_WAKE, addr, FUTEX_OP_PI_UNLOCK, FUTEX_PI_FOREIGN, 0) }
}

/// Name the calling thread `name` in foreign PI words (`FUTEX_OP_PI_NAME`; 0 drops it).
pub fn futex_pi_name(name: u32) -> Result<(), Status> {
    // SAFETY: the op takes a name and no word.
    unsafe { futex_pi(SYS_FUTEX_WAKE, 0, FUTEX_OP_PI_NAME, name, 0) }
}

/// A handle (`READ | WRITE`) to the Domain of child `tid`, forked or adopted, for a host of a foreign program only (`Invalid` otherwise). `NoTask`, `Denied` once handed out, or `Unsupported`.
pub fn domain_child_cap(tid: u32) -> isize {
    invoke_values::<{ azos_abi::invoke::DOMAIN_CHILD_CAP }>(azos_abi::invoke::DOMAIN_SELF.to_word(), [tid as u64, 0, 0, 0]).0
}
