// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The futex calls past a plain wait and wake: priority-inheriting words, and the moves between a condition word and one.

use core::sync::atomic::AtomicU32;

use azos_abi::error::Status;
use azos_abi::syscall_nr::{
    futex_a1, FUTEX_OP_PI_LOCK, FUTEX_OP_PI_REQUEUE, FUTEX_OP_PI_TRYLOCK, FUTEX_OP_PI_UNLOCK, FUTEX_OP_PI_WAIT_REQUEUE, FUTEX_OP_REQUEUE,
    SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
};

use super::{status_of, syscall5};

/// The futex calls past a plain wait and wake, each with the words the kernel reads and writes.
#[derive(Clone, Copy)]
enum FutexCall<'a> {
    /// A PI op on one word; a timeout of 0 for an op that takes none.
    Pi { nr: u64, op: u64, word: &'a AtomicU32, timeout_ns: u64 },
    WaitRequeue { cond: &'a AtomicU32, expected: u32, timeout_ns: u64, pi: &'a AtomicU32 },
    CmpRequeue { cond: &'a AtomicU32, nr_requeue: u32, pi: &'a AtomicU32, expected: u32 },
    Requeue { from: &'a AtomicU32, nr_wake: u32, to: &'a AtomicU32, nr_requeue: u32, expected: u32 },
}

#[inline(always)]
fn futex_call(call: FutexCall<'_>) -> isize {
    let at = |word: &AtomicU32| word.as_ptr() as u64;
    let (nr, a) = match call {
        FutexCall::Pi { nr, op, word, timeout_ns } => (nr, [at(word), futex_a1(op, 0), timeout_ns, 0, 0]),
        FutexCall::WaitRequeue { cond, expected, timeout_ns, pi } => {
            (SYS_FUTEX_WAIT, [at(cond), futex_a1(FUTEX_OP_PI_WAIT_REQUEUE, expected), timeout_ns, at(pi), 0])
        }
        FutexCall::CmpRequeue { cond, nr_requeue, pi, expected } => {
            (SYS_FUTEX_WAKE, [at(cond), futex_a1(FUTEX_OP_PI_REQUEUE, nr_requeue), at(pi), expected as u64, 0])
        }
        FutexCall::Requeue { from, nr_wake, to, nr_requeue, expected } => {
            (SYS_FUTEX_WAKE, [at(from), futex_a1(FUTEX_OP_REQUEUE, nr_wake), at(to), nr_requeue as u64, expected as u64])
        }
    };
    // SAFETY: each address is of an atomic word borrowed for the call, which reads and writes it as one.
    unsafe { syscall5(nr, a[0], a[1], a[2], a[3], a[4]) }
}

/// Wait on the condition word `cond` while it holds `expected`, to wake owning the PI word `pi`
/// (`FUTEX_OP_PI_WAIT_REQUEUE`, see [`super::pi::PiCondvar`]). `Ok(true)` means the caller owns `pi`; `Ok(false)` or an error, it owns nothing.
pub fn futex_wait_requeue_pi(cond: &AtomicU32, expected: u32, timeout_ns: u64, pi: &AtomicU32) -> Result<bool, Status> {
    let r = futex_call(FutexCall::WaitRequeue { cond, expected, timeout_ns, pi });
    status_of(r)?;
    Ok(r == 0)
}

/// Signal the condition word `cond`, which holds `expected`, to the PI word `pi` its caller holds
/// (`FUTEX_OP_PI_REQUEUE`): the top waiter wakes owning `pi` if it was free, up to `nr_requeue` others wait for it.
/// Answers how many woke or moved.
pub fn futex_cmp_requeue_pi(cond: &AtomicU32, nr_requeue: u32, pi: &AtomicU32, expected: u32) -> Result<u32, Status> {
    let r = futex_call(FutexCall::CmpRequeue { cond, nr_requeue, pi, expected });
    status_of(r)?;
    Ok(r as u32)
}

/// Wake up to `nr_wake` waiters on `from` and move up to `nr_requeue` of the rest to `to`, when `from` holds `expected`
/// (`FUTEX_OP_REQUEUE`). Answers `(woken, moved)`.
pub fn futex_requeue(from: &AtomicU32, nr_wake: u32, to: &AtomicU32, nr_requeue: u32, expected: u32) -> Result<(u32, u32), Status> {
    let r = futex_call(FutexCall::Requeue { from, nr_wake, to, nr_requeue, expected });
    status_of(r)?;
    Ok((r as u32, (r as u64 >> 32) as u32))
}

/// Take the PI word `word` (`FUTEX_OP_PI_LOCK`, see [`super::pi::PiLock`]); its owner runs at least at
/// this thread's attribute meanwhile. `timeout_ns` relative, [`azos_abi::invoke::WAIT_FOREVER`]: none.
pub fn futex_lock_pi(word: &AtomicU32, timeout_ns: u64) -> Result<(), Status> {
    status_of(futex_call(FutexCall::Pi { nr: SYS_FUTEX_WAIT, op: FUTEX_OP_PI_LOCK, word, timeout_ns }))
}

/// Take the PI word `word` if it is free (`FUTEX_OP_PI_TRYLOCK`).
pub fn futex_trylock_pi(word: &AtomicU32) -> Result<(), Status> {
    status_of(futex_call(FutexCall::Pi { nr: SYS_FUTEX_WAIT, op: FUTEX_OP_PI_TRYLOCK, word, timeout_ns: 0 }))
}

/// Release the PI word `word` to its top waiter (`FUTEX_OP_PI_UNLOCK`).
pub fn futex_unlock_pi(word: &AtomicU32) -> Result<(), Status> {
    status_of(futex_call(FutexCall::Pi { nr: SYS_FUTEX_WAKE, op: FUTEX_OP_PI_UNLOCK, word, timeout_ns: 0 }))
}
