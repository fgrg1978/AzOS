// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! How a packed `(index, generation)` reference splits, and the per-slot
//! generation a pool stamps. `ipc::cap::objref` re-exports this.
//! `mm::memobj` packs its `Cap<Shm>` references with it.

/// The fewest generation bits a packed kind may have.
pub const MIN_GEN_BITS: u32 = 16;

/// How one kind splits a packed resource into index and generation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Layout {
    idx_bits: u32,
}

impl Layout {
    /// Smallest index width that can name every slot in `0..slots`.
    ///
    /// `slots <= 1` needs no index bits. Otherwise the width is that of
    /// `slots - 1`, the largest index. 16 slots take 4 bits, 17 take 5.
    pub const fn for_slots(slots: usize) -> Layout {
        let idx_bits = if slots <= 1 {
            0
        } else {
            usize::BITS - (slots - 1).leading_zeros()
        };
        Layout { idx_bits }
    }

    /// Index width chosen by the caller. One bit has to remain for the generation.
    pub const fn fixed(idx_bits: u32) -> Layout {
        assert!(idx_bits < u32::BITS, "a layout needs at least one generation bit");
        Layout { idx_bits }
    }

    #[inline]
    pub const fn idx_bits(self) -> u32 {
        self.idx_bits
    }

    #[inline]
    pub const fn gen_bits(self) -> u32 {
        u32::BITS - self.idx_bits
    }

    #[inline]
    pub const fn idx_mask(self) -> u32 {
        ((1u64 << self.idx_bits) - 1) as u32
    }

    /// Largest generation this layout can stamp. Counters start at 1, not 0.
    #[inline]
    pub const fn gen_max(self) -> u32 {
        ((1u64 << self.gen_bits()) - 1) as u32
    }

    // REQ-018
    /// Pack an index and a generation. Both are masked to their widths; the
    /// pools pass an index below their size (each asserts it fits) and a
    /// generation from [`take_slot_gen`].
    #[inline]
    pub const fn pack(self, idx: u32, gen: u32) -> u32 {
        (((gen & self.gen_max()) as u64) << self.idx_bits) as u32 | (idx & self.idx_mask())
    }

    #[inline]
    pub const fn idx(self, r: u32) -> u32 {
        r & self.idx_mask()
    }

    /// Generation half of a packed resource. 0 never names a live object.
    #[inline]
    pub const fn gen(self, r: u32) -> u32 {
        ((r as u64) >> self.idx_bits) as u32
    }
}

/// `Cap<Shm>`: 8 index bits (the pool asserts its 16 slots fit).
pub const SHM: Layout = Layout::fixed(8);
/// [`take_slot_gen`]'s answer: a generation to stamp, or a wrap.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SlotGen {
    /// Stamp this generation into the slot, then store one past it in `next_gen[i]`.
    Gen(u32),
    /// `next_gen[i]` has passed `layout.gen_max()`. The caller marks the slot
    /// mid-sweep, drops the pool lock, calls [`sweep_index`] for this index,
    /// takes the lock again, sets `next_gen[i]` back to 1, and retries. That
    /// retry returns `Gen(1)`. Pools mark the slot with `next_gen[i] = 0`.
    /// [`take_slot_gen`] never returns 0, and the free-slot scan already
    /// treats 0 as unavailable, so another create cannot pick the same index
    /// while the lock is dropped.
    Wrap,
}

// REQ-018
/// Generation to stamp when the slot's `next_gen` entry is `next_gen`, or
/// [`SlotGen::Wrap`] once that counter is exhausted.
///
/// The pool keeps `next_gen: [u32; N]` under the same lock as the objects.
/// Entries start at 1, and a destroy does not reset them. Create calls this
/// with `next_gen[i]` after it has a free slot. The wrap steps are on
/// [`SlotGen::Wrap`].
#[inline]
pub const fn take_slot_gen(next_gen: u32, layout: Layout) -> SlotGen {
    if next_gen == 0 || next_gen > layout.gen_max() {
        SlotGen::Wrap
    } else {
        SlotGen::Gen(next_gen)
    }
}

