// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A count every CPU reads to ask "is there any?" before it looks for its own.
//!
//! It goes up before the mark it counts and down after the mark is gone, so it is never under the number of marks. The other
//! way round, whoever takes the mark away in between lowers the count by another task's, and that task reads "none".

use core::sync::atomic::{AtomicU16, AtomicU32, Ordering};

pub trait Tally {
    fn up(&self);
    fn down(&self);
}

impl Tally for AtomicU32 {
    #[inline]
    fn up(&self) {
        self.fetch_add(1, Ordering::AcqRel);
    }
    #[inline]
    fn down(&self) {
        self.fetch_sub(1, Ordering::AcqRel);
    }
}

/// `mark` moves to `new`, an index of `counts`. An index past them is counted nowhere.
#[inline]
pub fn recount(mark: &AtomicU16, new: u16, counts: &[impl Tally]) {
    if let Some(c) = counts.get(new as usize) {
        c.up();
    }
    let old = mark.swap(new, Ordering::AcqRel);
    // Gate canary `bound-band-drift-canary`: the count a slot leaves is not lowered.
    if old != new && cfg!(feature = "bound-band-drift-canary") {
        return;
    }
    if let Some(c) = counts.get(old as usize) {
        c.down();
    }
}
