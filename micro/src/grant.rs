// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel state carved from the top of a task's Anon region, above `kernel_break`.
//! No PMP entry covers it, so the task cannot touch it. M-mode is not subject to PMP and reaches it through [`Grants::alloc`].
//! The bytes come out of the row's `mem_pages`.


#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Grants {
    base: usize,
    app_break: usize,
    kernel_break: usize,
    end: usize,
}

impl Grants {

    pub const EMPTY: Self = Self { base: 0, app_break: 0, kernel_break: 0, end: 0 };

    /// Split `[base, base + size)`.
    /// The top `reserve` bytes are kept for grants, rounded up to `1 << grain_log2`, so the task's part ends where a PMP entry can end.
    /// `None` when that would leave the task under `min_app` bytes for its stack.
    pub fn split(base: usize, size: usize, reserve: usize, min_app: usize, grain_log2: u32) -> Option<Self> {
        let end = base.checked_add(size)?;
        let reserve = crate::domain::round_up(reserve, grain_log2);
        let app_break = end.checked_sub(reserve)?;
        if app_break < base || app_break - base < min_app {
            return None;
        }
        Some(Self { base, app_break, kernel_break: end, end })
    }

    /// The task's part: `[base, app_break)`.
    pub fn app(&self) -> (usize, usize) {
        (self.base, self.app_break - self.base)
    }

    /// The kernel's part: `[app_break, end)`.
    pub fn kernel(&self) -> (usize, usize) {
        (self.app_break, self.end - self.app_break)
    }

    /// Take `size` bytes, aligned to `align` (a power of two), from the top of the kernel's part.
    /// Returns the address, or `None` when it does not fit. `None` consumes nothing.
    pub fn alloc(&mut self, size: usize, align: usize) -> Option<usize> {
        let at = self.kernel_break.checked_sub(size)? & !(align - 1);
        if at < self.app_break {
            return None;
        }
        self.kernel_break = at;
        Some(at)
    }

    /// Bytes of the kernel's part still unclaimed.
    pub fn left(&self) -> usize {
        self.kernel_break - self.app_break
    }

    /// Bytes that `sizes` (each `(size, align)`) need at the top of a fresh kernel part.
    /// Every alignment pad is counted, so a `split` with this `reserve` lets each later `alloc` succeed.
    pub fn need(sizes: &[(usize, usize)]) -> usize {
        // Worst case, the top is aligned to nothing. Each item can lose up to `align - 1` on padding.
        sizes.iter().map(|&(s, a)| s + (a - 1)).sum()
    }
}
