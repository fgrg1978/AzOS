// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ranges of lost records nobody has told yet: the sealer's, and those of a sink's batch.

/// Up to `N` ranges, oldest first, each as `(first, count)`.
#[derive(Clone, Copy)]
pub struct Lost<const N: usize> {
    ranges: [(u64, u64); N],
    n: usize,
}

impl<const N: usize> Lost<N> {
    pub const EMPTY: Self = Lost { ranges: [(0, 0); N], n: 0 };

    pub fn len(&self) -> usize {
        self.n
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    pub fn is_full(&self) -> bool {
        self.n == N
    }

    /// Add `count` records from `first`, to the last range when they follow it. False when there is no room for one more range:
    /// two that do not touch are never joined, since the records between them are not lost.
    #[must_use]
    pub fn add(&mut self, first: u64, count: u64) -> bool {
        if let Some(last) = self.ranges[..self.n].last_mut() {
            if last.0 + last.1 == first {
                last.1 += count;
                return true;
            }
        }
        if self.is_full() {
            return false;
        }
        self.ranges[self.n] = (first, count);
        self.n += 1;
        true
    }

    pub fn first(&self) -> Option<(u64, u64)> {
        self.ranges[..self.n].first().copied()
    }

    pub fn remove_first(&mut self) {
        if self.n != 0 {
            self.ranges.copy_within(1..self.n, 0);
            self.n -= 1;
        }
    }

    pub fn clear(&mut self) {
        self.n = 0;
    }
}
