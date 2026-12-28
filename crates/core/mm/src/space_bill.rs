// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The part of a Domain's ledgers that one address space holds. A Domain can outlive a space (a live update runs two in one
//! Domain), and then the space's part goes back with it. Memory objects and rings are charged by Domain and are not in here.

use core::sync::atomic::{AtomicU64, Ordering};

/// In either word: the bill was taken, and nobody else gives a part of it back. The rest still says what it held ([`SpaceBill::held`]).
const TAKEN: u64 = 1 << 63;

/// What a space still held when its bill was taken.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[must_use = "the Domain keeps the charge until it is given back"]
pub struct Left {
    pub pages: u32,
    pub table_bytes: u64,
}

impl Left {
    /// Does a Domain charged `used` pages pay on for these, which a refused teardown kept?
    pub const fn paid_by(self, used: u32) -> bool {
        used >= self.pages
    }
}

pub struct SpaceBill {
    /// Frames charged, reserved ones and page tables included, and [`TAKEN`].
    pages: AtomicU64,
    /// Kernel memory charged for page tables, and [`TAKEN`].
    table_bytes: AtomicU64,
}

impl SpaceBill {
    pub const fn new() -> Self {
        SpaceBill { pages: AtomicU64::new(0), table_bytes: AtomicU64::new(0) }
    }

    /// The object holds a new space.
    pub fn reset(&self) {
        self.pages.store(0, Ordering::Relaxed);
        self.table_bytes.store(0, Ordering::Relaxed);
    }

    pub fn add(&self, pages: u32) {
        self.pages.fetch_add(u64::from(pages), Ordering::AcqRel);
    }

    /// `pages` leave the bill. `false` when it was taken: who took it gives them back to the Domain, the caller does not.
    pub fn sub(&self, pages: u32) -> bool {
        self.pages
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |w| (w & TAKEN == 0).then(|| w.saturating_sub(u64::from(pages))))
            .is_ok()
    }

    pub fn add_tables(&self, bytes: u64) {
        self.table_bytes.fetch_add(bytes, Ordering::AcqRel);
    }

    /// Up to `bytes` leave the bill: how many it had. A table built before the space had a task is in no kernel-memory ledger.
    pub fn sub_tables(&self, bytes: u64) -> u64 {
        let took = self.table_bytes.fetch_update(Ordering::AcqRel, Ordering::Relaxed, |w| (w & TAKEN == 0).then(|| w.saturating_sub(bytes)));
        took.map_or(0, |had| had.min(bytes))
    }

    /// The whole bill, once: a second call finds nothing.
    pub fn take(&self) -> Left {
        let once = |w: u64| if w & TAKEN == 0 { w } else { 0 };
        let pages = once(self.pages.fetch_or(TAKEN, Ordering::AcqRel));
        Left { pages: u32::try_from(pages).unwrap_or(u32::MAX), table_bytes: once(self.table_bytes.fetch_or(TAKEN, Ordering::AcqRel)) }
    }

    /// What the bill holds, or held when it was taken. A look: it takes nothing.
    pub fn held(&self) -> Left {
        let word = |w: &AtomicU64| w.load(Ordering::Acquire) & !TAKEN;
        Left { pages: u32::try_from(word(&self.pages)).unwrap_or(u32::MAX), table_bytes: word(&self.table_bytes) }
    }
}

impl Default for SpaceBill {
    fn default() -> Self {
        Self::new()
    }
}
