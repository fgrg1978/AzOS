// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The word a syscall return reads once: not zero says that some task has work for a return.
//!
//! The word is the counts themselves: every CPU's return reads it, and no return changes it for another task. A source
//! goes up before its task can look and down when the work is taken, so a task never reads its own work away. Authority
//! checks (seccomp, pledge, call site) are not work: they run before the call, whatever this word says.
//! Pure atomics, so the trap tests pull this file in by path.

use core::sync::atomic::{AtomicU32, Ordering};

/// A system suspend is freezing: the return waits at the freeze point. One bit: one suspend at a time.
pub const FREEZE: u32 = 1;
/// The tasks that published the image their `exec` built and have not taken it yet.
pub const EXEC: Count = Count { shift: 1, bits: 15 };
/// Pending Linux signals, `rt_sigreturn`s and foreign reflects or resumes: at most [`RETURN_WORK_PER_TASK`] a task.
pub const RETURN_WORK: Count = Count { shift: 16, bits: 16 };
pub const RETURN_WORK_PER_TASK: usize = 3;

/// A counted field of the word.
#[derive(Clone, Copy)]
pub struct Count {
    shift: u32,
    bits: u32,
}

impl Count {
    pub const fn max(self) -> usize {
        (1 << self.bits) - 1
    }

    #[inline(always)]
    pub const fn any(self, word: u32) -> bool {
        word >> self.shift & (1 << self.bits) - 1 != 0
    }
}

pub struct WorkWord(AtomicU32);

impl WorkWord {
    pub const fn new() -> Self {
        Self(AtomicU32::new(0))
    }

    #[inline(always)]
    pub fn load(&self) -> u32 {
        self.0.load(Ordering::Relaxed)
    }

    /// After the source's own state says so.
    pub fn freeze(&self, on: bool) {
        if on {
            self.0.fetch_or(FREEZE, Ordering::AcqRel);
        } else {
            self.0.fetch_and(!FREEZE, Ordering::AcqRel);
        }
    }

    #[inline]
    pub fn up(&self, c: Count) {
        self.0.fetch_add(1 << c.shift, Ordering::AcqRel);
    }

    /// Once for each [`up`](Self::up), by whoever took the work.
    #[inline]
    pub fn down(&self, c: Count) {
        self.0.fetch_sub(1 << c.shift, Ordering::AcqRel);
    }
}

impl Default for WorkWord {
    fn default() -> Self {
        Self::new()
    }
}
