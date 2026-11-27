// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Bitmap over task-pool slots, and the claim pass of `ring_claim_audit`.
//! Runs from the timer ISR. Every word index is `get`/`get_mut`, and every shift is reduced mod 64, so no input panics.

pub const WORD_BITS: usize = u64::BITS as usize;

pub const fn words_for(slots: usize) -> usize {
    slots.div_ceil(WORD_BITS)
}

#[inline(always)]
const fn bit(idx: usize) -> u64 {
    1u64 << (idx % WORD_BITS)
}

/// `W` words of 64 bits.
#[derive(Clone, Copy)]
pub struct SlotBitmap<const W: usize> {
    words: [u64; W],
}

impl<const W: usize> SlotBitmap<W> {
    pub const fn new() -> Self {
        Self { words: [0; W] }
    }

    pub const fn capacity() -> usize {
        W * WORD_BITS
    }

    /// Whether `idx` was already present. Past [`capacity`](Self::capacity) it is not stored.
    #[inline(always)]
    pub fn insert(&mut self, idx: usize) -> bool {
        match self.words.get_mut(idx / WORD_BITS) {
            Some(w) => {
                let was = *w & bit(idx) != 0;
                *w |= bit(idx);
                was
            }
            None => false,
        }
    }

    /// A slot past the capacity never is.
    #[inline(always)]
    pub fn contains(&self, idx: usize) -> bool {
        match self.words.get(idx / WORD_BITS) {
            Some(w) => *w & bit(idx) != 0,
            None => false,
        }
    }
}

/// Counts over slots `0..slots`. `persistent` is how many `report` saw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClaimCounts {
    /// Slots whose `queued` claim is set while no ring holds an entry for them.
    pub claim_no_entry: u32,
    /// Slots some ring holds an entry for while their claim is clear.
    pub entry_no_claim: u32,
    /// Slots in `claim_no_entry` in this sample and in the previous one.
    pub persistent: u32,
}

/// `claim` is `None` for an empty slot. `swap_prev` stores this sample's claim-without-entry word and returns the previous one.
/// `persistent_of` is the two-sample filter. `report` runs once per persistent slot, ascending. The persistent set is never held whole.
#[inline(always)]
pub fn claim_pass<const W: usize>(
    present: &SlotBitmap<W>,
    slots: usize,
    mut claim: impl FnMut(usize) -> Option<bool>,
    mut swap_prev: impl FnMut(usize, u64) -> u64,
    persistent_of: impl Fn(u64, u64) -> u64,
    mut report: impl FnMut(usize),
) -> ClaimCounts {
    let slots = if slots < SlotBitmap::<W>::capacity() { slots } else { SlotBitmap::<W>::capacity() };
    let mut counts = ClaimCounts { claim_no_entry: 0, entry_no_claim: 0, persistent: 0 };
    let mut w = 0;
    while w * WORD_BITS < slots {
        let base = w * WORD_BITS;
        let end = if slots - base < WORD_BITS { slots } else { base + WORD_BITS };
        let mut mask: u64 = 0;
        let mut i = base;
        while i < end {
            if let Some(claimed) = claim(i) {
                let listed = present.contains(i);
                if claimed && !listed {
                    mask |= bit(i);
                    counts.claim_no_entry += 1;
                }
                if listed && !claimed {
                    counts.entry_no_claim += 1;
                }
            }
            i += 1;
        }
        let persistent = persistent_of(swap_prev(w, mask), mask);
        if persistent != 0 {
            let mut rest = persistent;
            while rest != 0 {
                let b = rest.trailing_zeros() as usize;
                rest &= rest - 1;
                counts.persistent += 1;
                report(base + b);
            }
        }
        w += 1;
    }
    counts
}
