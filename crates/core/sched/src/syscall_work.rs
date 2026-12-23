// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's work word: one load on every syscall return instead of one per source. The sources are the freezer, the return-to-user work and the exec hand-offs.

pub use crate::work_word::{EXEC, RETURN_WORK};
use crate::work_word::{WorkWord, RETURN_WORK_PER_TASK};

static WORD: WorkWord = WorkWord::new();

const _: () = assert!(crate::task::MAX_TASKS <= EXEC.max() && crate::task::MAX_TASKS * RETURN_WORK_PER_TASK <= RETURN_WORK.max(), "a count overflows into its neighbour");

#[inline(always)]
pub fn word() -> u32 {
    WORD.load()
}

pub fn freeze(on: bool) {
    WORD.freeze(on);
}

#[inline]
pub fn up(c: crate::work_word::Count) {
    WORD.up(c);
}

#[inline]
pub fn down(c: crate::work_word::Count) {
    WORD.down(c);
}
