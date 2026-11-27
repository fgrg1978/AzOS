// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Svnapot 64 KiB leaves: N (PTE bit 63) and PPN[3:0] = `0b1000`. No enable bit.
//! Unequal group slots have no conflict abort, so [`member`] needs no break-before-make.

use crate::mmu::{Pte, PteFlags, PAGE_SIZE, PTE_N};
use core::sync::atomic::{AtomicBool, Ordering};

pub const NAPOT_PAGES: usize = 16;

pub const NAPOT_SIZE: usize = NAPOT_PAGES * PAGE_SIZE;

/// PPN[3:0] = `0b1000` in place (PPN starts at word bit 10).
const SIZE_MARKER: u64 = 0b1000 << 10;

const SIZE_FIELD: u64 = 0xF << 10;

static ON: AtomicBool = AtomicBool::new(false);

/// On only when policy allows it and cpu@0's `riscv,isa` lists it.
pub fn select(policy_allows: bool, dt_present: bool) -> bool {
    let on = policy_allows && dt_present;
    ON.store(on, Ordering::Release);
    on
}

#[inline]
pub fn on() -> bool {
    ON.load(Ordering::Acquire)
}

/// `run_pa` must be [`NAPOT_SIZE`]-aligned. The low bits would fall into the size marker.
#[inline]
pub fn make_64k(run_pa: usize, flags: PteFlags) -> u64 {
    debug_assert!(run_pa & (NAPOT_SIZE - 1) == 0);
    Pte::new(run_pa, flags).0 | SIZE_MARKER | PTE_N
}

/// N with any other low PPN bits is reserved, not a run.
#[inline]
pub fn is_napot(word: u64) -> bool {
    word & PTE_N != 0 && word & SIZE_FIELD == SIZE_MARKER
}

/// 4 KiB word for member `index` (0..16): N and the marker gone, that member's frame in the PPN.
#[inline]
pub fn member(word: u64, index: usize) -> u64 {
    debug_assert!(index < NAPOT_PAGES);
    if !is_napot(word) {
        return word;
    }
    let base_ppn = word & !SIZE_FIELD & !PTE_N;
    base_ppn + ((index as u64) << 10)
}
