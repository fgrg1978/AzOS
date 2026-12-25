// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where the shadow stacks of a process's threads lie. The kernel makes one with the thread and a page at a time; no program asks
//! for one, and nothing else is mapped among them.

/// `count` stacks of `bytes` each from `base`, with an unmapped page below every one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stacks {
    pub base: usize,
    pub bytes: usize,
    pub page: usize,
    pub count: usize,
}

impl Stacks {
    const fn stride(&self) -> usize {
        self.bytes + self.page
    }

    pub const fn end(&self) -> usize {
        self.base + self.stride() * self.count
    }

    /// The first SSP of stack `n`: a call stores below it.
    pub const fn top(&self, n: usize) -> usize {
        self.base + self.stride() * (n + 1)
    }

    /// The stack that holds `va`; `None` for a guard page.
    pub const fn holding(&self, va: usize) -> Option<usize> {
        if va < self.base || va >= self.end() {
            return None;
        }
        let at = va - self.base;
        if at % self.stride() < self.page { None } else { Some(at / self.stride()) }
    }

    /// May a fault at `va` of a thread whose SSP is `ssp` take a new page? Only on its own stack.
    pub const fn grows(&self, va: usize, ssp: usize) -> bool {
        match (self.holding(va), self.holding(ssp.wrapping_sub(8))) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }

    /// The lowest stack nobody uses. A process then keeps no more of them than it had threads at once.
    pub fn free(&self, mut used: impl FnMut(usize) -> bool) -> Option<usize> {
        (0..self.count).find(|&n| !used(n))
    }
}
