// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Process-local futex (`SYS_FUTEX_WAIT`, `SYS_FUTEX_WAKE`) on words of this process.

use core::sync::atomic::AtomicU32;

use crate::sys::syscall6;
use azos_abi::syscall_nr::{SYS_FUTEX_WAIT, SYS_FUTEX_WAKE};

const TIMED_OUT: isize = azos_abi::error::Status::TimedOut.to_syscall_ret() as isize;

/// Wait while `*addr == expected`, at most `timeout_ns` (`None` waits with no limit).
/// `false` only on timeout. A wake, a changed word, or a signal returns `true`, and the caller re-checks the word.
pub fn wait(addr: &AtomicU32, expected: u32, timeout_ns: Option<u64>) -> bool {
    // The kernel reads 0 as no limit, so a zero timeout becomes the shortest wait.
    let t = timeout_ns.map_or(0, |n| n.max(1));
    // SAFETY: a plain call; the kernel validates the address.
    unsafe { syscall6(SYS_FUTEX_WAIT, addr.as_ptr() as u64, expected as u64, t, 0, 0, 0) != TIMED_OUT }
}

/// Wake at most `n` waiters on `addr`. Returns how many woke.
pub fn wake(addr: &AtomicU32, n: u32) -> usize {
    // SAFETY: as above.
    let r = unsafe { syscall6(SYS_FUTEX_WAKE, addr.as_ptr() as u64, n as u64, 0, 0, 0, 0) };
    r.max(0) as usize
}
