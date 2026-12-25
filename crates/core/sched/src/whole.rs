// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `N` words that one writer at a time replaces and any CPU copies whole, with no lock and no reference to them. Two writers at once mix
//! their words: who writes is the user's rule. The writer keeps interrupts off, or a reader in one waits for the code it interrupted.
//! No kernel state: the host suite includes this file.

use core::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};

pub struct Whole<const N: usize> {
    /// Odd while the words are being replaced.
    stamp: AtomicU32,
    words: [AtomicU64; N],
}

impl<const N: usize> Whole<N> {
    /// All words 0.
    pub const fn new() -> Self {
        Self { stamp: AtomicU32::new(0), words: [const { AtomicU64::new(0) }; N] }
    }

    /// The words as the writer left them. Only for the writer: to anyone else they may be of two writes.
    #[inline]
    pub fn own(&self) -> [u64; N] {
        core::array::from_fn(|k| self.words[k].load(Ordering::Relaxed))
    }

    #[inline]
    pub fn write(&self, v: [u64; N]) {
        self.write_by(|k| v[k]);
    }

    /// [`Self::write`] of what `word` gives for each place.
    #[inline]
    pub fn write_by(&self, mut word: impl FnMut(usize) -> u64) {
        // Even also when a second writer, which the user's rule forbids, is half way: a stamp left odd would hold every reader for good.
        let at = self.stamp.load(Ordering::Relaxed) & !1;
        self.stamp.store(at.wrapping_add(1), Ordering::Relaxed);
        // A reader that sees any of the new words sees this stamp too.
        fence(Ordering::Release);
        for k in 0..N {
            self.words[k].store(word(k), Ordering::Relaxed);
        }
        self.stamp.store(at.wrapping_add(2), Ordering::Release);
    }

    /// The words and the number of the write they are of; `None` while they are being replaced.
    #[inline]
    pub fn try_read(&self) -> Option<(u32, [u64; N])> {
        self.try_read_by(|_| {})
    }

    /// [`Self::try_read`], with `step` called before each word is copied.
    #[inline]
    pub fn try_read_by(&self, mut step: impl FnMut(usize)) -> Option<(u32, [u64; N])> {
        let at = self.stamp.load(Ordering::Acquire);
        if at & 1 != 0 {
            return None;
        }
        let v = core::array::from_fn(|k| {
            step(k);
            self.words[k].load(Ordering::Relaxed)
        });
        fence(Ordering::Acquire);
        (self.stamp.load(Ordering::Relaxed) == at).then_some((at, v))
    }

    /// The words of one write. Waits for a writer, which is a few stores long.
    #[inline]
    pub fn read(&self) -> [u64; N] {
        loop {
            if let Some((_, v)) = self.try_read() {
                return v;
            }
            core::hint::spin_loop();
        }
    }
}
