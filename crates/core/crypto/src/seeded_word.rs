// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A word drawn once at boot, perhaps from an unseeded pool, and replaced once by a seeded draw.
//!
//! Copies of the word (a stack-bottom sentinel per task) are rewritten inside [`SeededWord::replace`];
//! [`SeededWord::read`] retries a comparison that overlapped it, so a reader never sees old copies under the new word.

use crate::atomic64::Atomic64;
use core::sync::atomic::{fence, AtomicBool, AtomicU32, Ordering};

pub struct SeededWord {
    word: Atomic64,
    provisional: AtomicBool,
    seq: AtomicU32,
}

impl SeededWord {
    pub const fn new(initial: u64) -> Self {
        Self { word: Atomic64::new(initial), provisional: AtomicBool::new(false), seq: AtomicU32::new(0) }
    }

    pub fn get(&self) -> u64 {
        self.word.load(Ordering::Acquire)
    }

    /// Install the boot draw. An unseeded one stays open to one [`replace`](Self::replace).
    pub fn set(&self, value: u64, seeded: bool) {
        self.word.store(value, Ordering::Release);
        self.provisional.store(!seeded, Ordering::Release);
    }

    /// The word in force came from an unseeded pool.
    pub fn provisional(&self) -> bool {
        self.provisional.load(Ordering::Acquire)
    }

    /// Replace a provisional word by `value`, drawn from the seeded pool; `rewrite(old, value)` updates every copy.
    /// Callers serialise among themselves. `false`: the word was not provisional, or `value` is 0.
    pub fn replace(&self, value: u64, rewrite: impl FnOnce(u64, u64)) -> bool {
        if value == 0 || !self.provisional.swap(false, Ordering::AcqRel) {
            return false;
        }
        let seq = self.seq.load(Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        let old = self.word.load(Ordering::Relaxed);
        self.word.store(value, Ordering::Relaxed);
        rewrite(old, value);
        self.seq.store(seq.wrapping_add(2), Ordering::Release);
        true
    }

    /// `f(word)`, run again until no [`replace`](Self::replace) overlapped it.
    pub fn read<R>(&self, mut f: impl FnMut(u64) -> R) -> R {
        loop {
            let seq = self.seq.load(Ordering::Acquire);
            if seq & 1 == 0 || cfg!(feature = "seeded-word-canary-torn-read") {
                let r = f(self.word.load(Ordering::Relaxed));
                fence(Ordering::Acquire);
                if self.seq.load(Ordering::Relaxed) == seq || cfg!(feature = "seeded-word-canary-torn-read") {
                    return r;
                }
            }
            core::hint::spin_loop();
        }
    }
}
