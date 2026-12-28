// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;
use core::cell::Cell;
use core::ops::{Deref, DerefMut};

struct ExitHolds<C> {
    clock: C,
    peak: Cell<u64>,
    full_windows: Cell<usize>,
}

struct Hold<'a, C: Fn() -> u64> {
    regions: SpinLockGuard<'static, MemObjTable>,
    holds: &'a ExitHolds<C>,
    started: u64,
}

impl<C: Fn() -> u64> release::ExitTable for ExitHolds<C> {
    fn lock(&self) -> impl DerefMut<Target = MemObjTable> {
        let regions = MEMOBJS.lock();
        Hold { regions, holds: self, started: (self.clock)() }
    }

    fn file_mapping(&self, pages: usize) {
        if pages == MAX_MEMOBJ_PAGES {
            self.full_windows.set(self.full_windows.get() + 1);
        }
    }
}

impl<C: Fn() -> u64> Deref for Hold<'_, C> {
    type Target = MemObjTable;
    fn deref(&self) -> &MemObjTable { &self.regions }
}

impl<C: Fn() -> u64> DerefMut for Hold<'_, C> {
    fn deref_mut(&mut self) -> &mut MemObjTable { &mut self.regions }
}

impl<C: Fn() -> u64> Drop for Hold<'_, C> {
    fn drop(&mut self) {
        let elapsed = (self.holds.clock)().wrapping_sub(self.started);
        self.holds.peak.set(self.holds.peak.get().max(elapsed));
    }
}

/// Release the exiting task's objects and return (full file windows, longest table hold in clock ticks).
pub fn memobj_exit_holds(tid: u32, clock: impl Fn() -> u64) -> (usize, u64) {
    let holds = ExitHolds { clock, peak: Cell::new(0), full_windows: Cell::new(0) };
    release::release_all(tid, &holds);
    (holds.full_windows.get(), holds.peak.get())
}
