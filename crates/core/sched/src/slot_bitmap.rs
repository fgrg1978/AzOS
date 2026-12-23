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

/// The free slots of the task pool: `take` the lowest, `give` one back. The caller serialises every call (the pool lock); the type holds no lock of its own.
#[derive(Clone, Copy)]
pub struct FreePool<const W: usize> {
    free: SlotBitmap<W>,
}

impl<const W: usize> FreePool<W> {
    /// Slots `0..slots` free, as capped by the bitmap.
    pub const fn new(slots: usize) -> Self {
        let mut words = [0u64; W];
        let mut w = 0;
        while w < W {
            let base = w * WORD_BITS;
            words[w] = if slots >= base + WORD_BITS {
                u64::MAX
            } else if slots > base {
                (1u64 << (slots - base)) - 1
            } else {
                0
            };
            w += 1;
        }
        Self { free: SlotBitmap { words } }
    }

    /// The lowest free slot, still free. `None` when the pool is full.
    #[inline]
    pub fn lowest(&self) -> Option<usize> {
        self.free.words.iter().enumerate().find(|(_, w)| **w != 0).map(|(i, w)| i * WORD_BITS + w.trailing_zeros() as usize)
    }

    /// Takes `idx` out of the free set. Whether it was free.
    #[inline]
    pub fn claim(&mut self, idx: usize) -> bool {
        match self.free.words.get_mut(idx / WORD_BITS) {
            Some(w) => {
                let was = *w & bit(idx) != 0;
                *w &= !bit(idx);
                was
            }
            None => false,
        }
    }

    /// Puts `idx` back. Whether it was already free (a slot given back twice).
    #[inline]
    pub fn give(&mut self, idx: usize) -> bool {
        if cfg!(feature = "slot-bitmap-stale-canary") {
            return self.free.contains(idx);
        }
        self.free.insert(idx)
    }

    #[cfg(any(test, feature = "ktest"))]
    #[inline]
    pub fn is_free(&self, idx: usize) -> bool {
        self.free.contains(idx)
    }

    #[inline]
    pub fn count(&self) -> usize {
        self.free.words.iter().map(|w| w.count_ones() as usize).sum()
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
    let slots = if cfg!(feature = "ring-claim-audit-overflow-canary") {
        slots
    } else {
        slots.min(SlotBitmap::<W>::capacity())
    };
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

/// Exercise the audit with a full bitmap and a maximum-sized slot count.
#[cfg(any(test, feature = "ring-claim-audit-probe"))]
pub fn check_full_bitmap() {
    let mut present = SlotBitmap::<2>::new();
    let capacity = SlotBitmap::<2>::capacity();
    for i in 0..capacity {
        assert!(!present.insert(i));
        assert!(present.insert(i));
    }
    assert!(!present.insert(usize::MAX));
    let counts = claim_pass(
        &present,
        usize::MAX,
        |i| {
            assert!(i < capacity, "ring claim audit slot bound");
            Some(false)
        },
        |_, _| 0,
        |prev, cur| prev & cur,
        |_| panic!("unexpected persistent claim"),
    );
    assert_eq!(counts, ClaimCounts { claim_no_entry: 0, entry_no_claim: capacity as u32, persistent: 0 });
}
