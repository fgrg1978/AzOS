// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Threads of the calling process, typed: start one and hold its
//! `Cap<Thread>`, the only name a thread has. The handle is the process's
//! (every thread of it shares the table): pass it to the thread that should
//! answer a call ([`super::ipc::reply_delegate`]). Dropping it closes the
//! handle; the thread runs on.

use azos_abi::call_error::ThreadError;
use azos_abi::cap::{targets::Thread, Cap};
use azos_abi::syscall_nr::SYS_THREAD_CREATE;

use super::{syscall5, ThreadEntry};

/// Start a thread of this process (`SYS_THREAD_CREATE`): it runs
/// `entry(0, stack_top, arg)` on the stack whose (16-byte aligned) top is
/// `stack_top`, sharing this process's memory, capabilities and descriptors.
/// Its exit clears the 32-bit word at `ctid` (if not null) and wakes one
/// futex waiter on it: that is a join. `Again` when the process already has
/// 16 threads or 8 processes have several; `Cap(NoSpace)` when the table
/// has no slot for the handle (the thread is not started).
#[inline(always)]
pub fn create(entry: ThreadEntry, stack_top: usize, arg: u64, ctid: *mut u32) -> Result<Cap<Thread>, ThreadError> {
    create_with_tls(entry, stack_top, arg, ctid, 0)
}

/// [`create`] with the new thread's thread pointer (`tp` / `TPIDR_EL0` / the
/// FS base; 0: it starts with 0). It is installed before the thread's first
/// instruction, which is the only way to give one to a thread on x86_64,
/// where ring 3 cannot write its own FS base (`arch-x86_64/src/tls.rs`): a C
/// library whose TLS is addressed through it (relibc) creates every thread,
/// the first one's successor included, this way.
#[inline(always)]
pub fn create_with_tls(
    entry: ThreadEntry, stack_top: usize, arg: u64, ctid: *mut u32, tls: u64,
) -> Result<Cap<Thread>, ThreadError> {
    let r = unsafe { syscall5(SYS_THREAD_CREATE, entry as usize as u64, stack_top as u64, arg, ctid as u64, tls) };
    if r > 0 {
        // SAFETY: a positive answer is the handle the call minted.
        Ok(unsafe { Cap::from_raw_unchecked(r as u32) })
    } else {
        Err(thread_error(r))
    }
}

#[cold]
fn thread_error(w: isize) -> ThreadError {
    ThreadError::from_word(w)
}
