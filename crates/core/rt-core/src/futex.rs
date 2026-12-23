// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Sleeping on a 32-bit word and waking who sleeps there. The kernel keys it by region and offset, so a peer that maps the region elsewhere meets the same word.

use core::sync::atomic::AtomicU32;

use crate::trap::{syscall2, syscall3};
use azos_abi::error::Status;
use azos_abi::syscall_nr::{SYS_FUTEX_WAIT, SYS_FUTEX_WAKE};

pub use azos_abi::invoke::WAIT_FOREVER;

/// The longest a wait another process ends should last before the word is read again: a wake that never comes costs this, not a hang.
pub const BACKSTOP_NS: u64 = 1_000_000_000;

/// The status of a failed call's word, or its value. A word that names no status is the generic refusal.
#[inline(always)]
fn answer(r: isize) -> Result<u32, Status> {
    if r >= 0 {
        Ok(r as u32)
    } else {
        Err(Status::from_syscall_ret(r as i64).unwrap_or(Status::Refused))
    }
}

/// A word threads sleep on: an atomic of this process, or the address of a ring's word in a mapped region.
pub trait Word {
    fn at(self) -> usize;
}

impl Word for &AtomicU32 {
    #[inline(always)]
    fn at(self) -> usize {
        self.as_ptr() as usize
    }
}

impl Word for usize {
    #[inline(always)]
    fn at(self) -> usize {
        self
    }
}

/// Wait while `word` holds `expected`, at most `timeout_ns` ([`WAIT_FOREVER`]: no limit). `Again` when it differed, `TimedOut` or `Interrupted`.
pub fn wait(word: impl Word, expected: u32, timeout_ns: u64) -> Result<(), Status> {
    // SAFETY: a plain call; the kernel checks the address it is given.
    answer(unsafe { syscall3(SYS_FUTEX_WAIT, word.at() as u64, expected as u64, timeout_ns) }).map(|_| ())
}

/// Wake at most `n` waiters of `word`: how many woke.
pub fn wake(word: impl Word, n: u32) -> Result<u32, Status> {
    // SAFETY: as in `wait`.
    answer(unsafe { syscall2(SYS_FUTEX_WAKE, word.at() as u64, n as u64) })
}
