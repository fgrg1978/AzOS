// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Modules a ring-3 host made executable whose entry has not returned yet. Their rollback floor rises on [`Starting::take`], once the host says the entry succeeded.
//! A host that exits first takes its entries with it, so a module that never started leaves its floor as it was.

use crate::binding::NAME_MAX;

/// The name's bytes, their count, and the epoch.
pub type Waiting = ([u8; NAME_MAX], usize, u32);

#[derive(Clone, Copy)]
struct Entry {
    tid: u32,
    text: u64,
    waiting: Waiting,
}

pub struct Starting<const N: usize> {
    slots: [Option<Entry>; N],
}

impl<const N: usize> Starting<N> {
    pub const fn new() -> Self {
        Starting { slots: [None; N] }
    }

    /// `tid` made `text` executable for module `name` at `epoch`. The entry for the same task and text is replaced.
    /// `false` when `name` is too long or every slot is taken.
    pub fn arm(&mut self, tid: u32, text: u64, name: &[u8], epoch: u32) -> bool {
        let mut n = [0u8; NAME_MAX];
        let Some(dst) = n.get_mut(..name.len()) else { return false };
        dst.copy_from_slice(name);
        let same = self.slots.iter().position(|s| s.is_some_and(|e| e.tid == tid && e.text == text));
        let Some(i) = same.or_else(|| self.slots.iter().position(Option::is_none)) else { return false };
        self.slots[i] = Some(Entry { tid, text, waiting: (n, name.len(), epoch) });
        true
    }

    /// The module `tid` made executable at `text`, once. **Canary** `starting-keeps-canary`: the entry stays, so the same start confirms again.
    pub fn take(&mut self, tid: u32, text: u64) -> Option<Waiting> {
        let i = self.slots.iter().position(|s| s.is_some_and(|e| e.tid == tid && e.text == text))?;
        let e = self.slots[i]?;
        if !cfg!(feature = "starting-keeps-canary") {
            self.slots[i] = None;
        }
        Some(e.waiting)
    }

    /// Task `tid` has exited: one start it never confirmed, until none is left.
    pub fn release(&mut self, tid: u32) -> Option<Waiting> {
        let left = self.slots.iter_mut().find(|s| s.is_some_and(|e| e.tid == tid))?;
        left.take().map(|e| e.waiting)
    }
}

impl<const N: usize> Default for Starting<N> {
    fn default() -> Self {
        Self::new()
    }
}
