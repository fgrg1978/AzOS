// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Svnapot: 64 KiB leaves (Kconfig `RV_SVNAPOT`).
//!
//! A level-0 leaf with N (PTE bit 63) and PPN[3:0] = `0b1000` covers 64 KiB.
//! The other fifteen slots of the aligned group hold the same word; the hart
//! may cache the group as one TLB entry. The PPN is the run base with the
//! size marker in its low four bits, so the frame of one page is that base
//! plus the offset inside the run (`Pte::phys_addr` returns the base).
//!
//! Sixteen slots, 16-aligned, virtual and physical, all sixteen words equal.
//! A hart that finds them unequal may use any of them, and there is no TLB
//! conflict abort, so a break ([`member`]) needs no break-before-make.
//!
//! No enable bit (`menvcfg.PBMTE` is Svpbmt's). The `riscv,isa` token is the probe.

use crate::mmu::{Pte, PteFlags, PAGE_SIZE, PTE_N};
use core::sync::atomic::{AtomicBool, Ordering};

/// Pages in one NAPOT run.
pub const NAPOT_PAGES: usize = 16;

/// Bytes in one NAPOT run: 64 KiB.
pub const NAPOT_SIZE: usize = NAPOT_PAGES * PAGE_SIZE;

/// PPN[3:0] = `0b1000` in place (PPN starts at word bit 10).
const SIZE_MARKER: u64 = 0b1000 << 10;

/// The four PPN bits the size marker occupies, in place.
const SIZE_FIELD: u64 = 0xF << 10;

static ON: AtomicBool = AtomicBool::new(false);

/// Settle Svnapot: on only when the Kconfig policy allows it and cpu@0's
/// `riscv,isa` lists it. Returns the decision.
pub fn select(policy_allows: bool, dt_present: bool) -> bool {
    let on = policy_allows && dt_present;
    ON.store(on, Ordering::Release);
    on
}

/// Are NAPOT leaves in use?
#[inline]
pub fn on() -> bool {
    ON.load(Ordering::Acquire)
}

/// The word every slot of the run at `run_pa` holds. `run_pa` must be aligned
/// to [`NAPOT_SIZE`] (the caller checks; the low bits would be lost into the
/// size marker otherwise).
#[inline]
pub fn make_64k(run_pa: usize, flags: PteFlags) -> u64 {
    debug_assert!(run_pa & (NAPOT_SIZE - 1) == 0);
    Pte::new(run_pa, flags).0 | SIZE_MARKER | PTE_N
}

/// Is `word` a NAPOT leaf: N set and the size marker `0b1000` in PPN[3:0]?
/// N with any other low PPN bits is a reserved encoding (a page fault); it is
/// not a run.
#[inline]
pub fn is_napot(word: u64) -> bool {
    word & PTE_N != 0 && word & SIZE_FIELD == SIZE_MARKER
}

/// The plain 4 KiB word for member `index` (0..16) of the run `word` heads:
/// N and the marker gone, the PPN the member's own frame. Every other bit
/// (permissions, A, D, software bits, Svpbmt) is carried over.
#[inline]
pub fn member(word: u64, index: usize) -> u64 {
    debug_assert!(index < NAPOT_PAGES);
    if !is_napot(word) {
        return word;
    }
    let base_ppn = word & !SIZE_FIELD & !PTE_N;
    base_ppn + ((index as u64) << 10)
}
