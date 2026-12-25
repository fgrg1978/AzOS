// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Console output waiting for a machine on the other end of a cable.

pub struct Backlog<const N: usize> {
    buf: [u8; N],
    head: usize,
    len: usize,
    lost: u32,
}

impl<const N: usize> Backlog<N> {
    pub const fn new() -> Self {
        Backlog { buf: [0; N], head: 0, len: 0, lost: 0 }
    }

    /// `b` at the end, and dropped when it is full.
    pub fn push(&mut self, b: u8) {
        if self.len == N {
            self.lost = self.lost.wrapping_add(1);
            return;
        }
        self.buf[(self.head + self.len) % N] = b;
        self.len += 1;
    }

    /// `b` at the end. When it is full the oldest byte makes room: who connects late sees what happened last.
    pub fn push_over(&mut self, b: u8) {
        if self.len == N {
            self.head = (self.head + 1) % N;
            self.len -= 1;
            self.lost = self.lost.wrapping_add(1);
        }
        self.push(b);
    }

    /// Move the oldest bytes to `out`. How many.
    pub fn take(&mut self, out: &mut [u8]) -> usize {
        let n = self.len.min(out.len());
        for (i, slot) in out[..n].iter_mut().enumerate() {
            *slot = self.buf[(self.head + i) % N];
        }
        self.head = (self.head + n) % N;
        self.len -= n;
        n
    }

    pub fn clear(&mut self) {
        (self.head, self.len, self.lost) = (0, 0, 0);
    }

    pub fn lost(&self) -> u32 {
        self.lost
    }
}

impl<const N: usize> Default for Backlog<N> {
    fn default() -> Self {
        Self::new()
    }
}
