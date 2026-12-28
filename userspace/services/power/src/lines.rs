// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A line goes out in one write, so the words of another program never fall inside it.

use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering::Relaxed};

/// What a program of one thread has written of its line so far. One longer than `N` goes out in pieces.
pub struct Line<const N: usize> {
    bytes: [AtomicU8; N],
    len: AtomicUsize,
}

impl<const N: usize> Line<N> {
    pub const fn new() -> Self {
        Line { bytes: [const { AtomicU8::new(0) }; N], len: AtomicUsize::new(0) }
    }

    /// Add `more`; every line it ends is handed to `out` whole, with its newline.
    pub fn push(&self, more: &[u8], mut out: impl FnMut(&[u8])) {
        for &b in more {
            let len = self.len.load(Relaxed);
            self.bytes[len].store(b, Relaxed);
            if b != b'\n' && len + 1 < N {
                self.len.store(len + 1, Relaxed);
                continue;
            }
            self.len.store(0, Relaxed);
            let line: [u8; N] = core::array::from_fn(|i| self.bytes[i].load(Relaxed));
            out(&line[..=len]);
        }
    }
}
