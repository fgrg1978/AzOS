// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The device windows the kernel holds. A record is held before its window is mapped, so a new task's table gets the window and no stack
//! goes under it, and answers another caller only once its last page is there.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Window {
    pub(crate) base: usize,
    pub(crate) size: usize,
    mapped: bool,
}

impl Window {
    pub(crate) const NONE: Window = Window { base: 0, size: 0, mapped: false };

    fn covers(&self, base: usize, end: usize) -> bool {
        self.base <= base && end <= self.base.saturating_add(self.size)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Hold {
    /// A mapped window covers it: nothing to do.
    Mapped,
    /// The caller has a record, and maps the window itself. A window that covers it but is still being mapped does not count: its
    /// caller may yet fail.
    Held,
    /// Every record is taken.
    Full,
}

#[derive(Clone, Copy)]
pub(crate) struct WindowRecords<const N: usize> {
    at: [Window; N],
    len: usize,
}

impl<const N: usize> WindowRecords<N> {
    pub(crate) const fn new() -> Self {
        WindowRecords { at: [Window::NONE; N], len: 0 }
    }

    pub(crate) fn windows(&self) -> &[Window] {
        &self.at[..self.len]
    }

    /// Is every page of the window there already?
    pub(crate) fn mapped(&self, base: usize, size: usize) -> bool {
        self.windows().iter().any(|w| w.mapped && w.covers(base, base.saturating_add(size)))
    }

    pub(crate) fn hold(&mut self, base: usize, size: usize) -> Hold {
        if self.mapped(base, size) {
            return Hold::Mapped;
        }
        if self.len == N {
            return Hold::Full;
        }
        self.at[self.len] = Window { base, size, mapped: false };
        self.len += 1;
        Hold::Held
    }

    /// The window [`Self::hold`] held is mapped, or (`mapped` false) is not and its record goes. So does the record of one another
    /// caller mapped meanwhile.
    pub(crate) fn settle(&mut self, base: usize, size: usize, mapped: bool) {
        let Some(i) = self.windows().iter().position(|w| (w.base, w.size, w.mapped) == (base, size, false)) else { return };
        if mapped && !self.mapped(base, size) {
            self.at[i].mapped = true;
            return;
        }
        self.len -= 1;
        self.at[i] = self.at[self.len];
    }
}
