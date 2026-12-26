// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Process-local futex (`SYS_FUTEX_WAIT`, `SYS_FUTEX_WAKE`) on words of this process.

use core::sync::atomic::AtomicU32;

use azos_abi::error::Status;
use azos_rt_core::futex;

use crate::{stopped, time};

/// Wait while `*addr == expected`, at most `timeout_ns` (`None` waits with no limit).
/// `false` only on timeout. A wake, a changed word, or a stop, after a rest, returns `true`, and the caller re-checks the word.
pub fn wait(addr: &AtomicU32, expected: u32, timeout_ns: Option<u64>) -> bool {
    let limit = timeout_ns.unwrap_or(futex::WAIT_FOREVER);
    futex::wait(addr, expected, limit).map_err(|s| stopped::heard(s, limit, time::rest)) != Err(Status::TimedOut)
}

/// Wake at most `n` waiters on `addr`. Returns how many woke.
pub fn wake(addr: &AtomicU32, n: u32) -> usize {
    futex::wake(addr, n).unwrap_or(0) as usize
}
