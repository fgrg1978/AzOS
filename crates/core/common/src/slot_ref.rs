// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub const MIN_GEN_BITS: u32 = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Layout {
    idx_bits: u32,
    /// Bits of the word a reference may use: `idx_bits` of index, the rest generation.
    bits: u32,
}

impl Layout {
    /// `slots <= 1` needs no index bits. Otherwise the width is that of `slots - 1`.
    pub const fn for_slots(slots: usize) -> Layout {
        let idx_bits = if slots <= 1 {
            0
        } else {
            usize::BITS - (slots - 1).leading_zeros()
        };
        Layout { idx_bits, bits: u32::BITS }
    }

    /// One bit has to remain for the generation.
    pub const fn fixed(idx_bits: u32) -> Layout {
        assert!(idx_bits < u32::BITS, "a layout needs at least one generation bit");
        Layout { idx_bits, bits: u32::BITS }
    }

    /// The same index in a word of `bits` bits: a value past them names something else.
    pub const fn within(self, bits: u32) -> Layout {
        assert!(bits <= u32::BITS && self.idx_bits < bits, "a layout needs at least one generation bit");
        Layout { idx_bits: self.idx_bits, bits }
    }

    /// Can this layout have packed `r`?
    #[inline]
    pub const fn holds(self, r: u32) -> bool {
        (r as u64) >> self.bits == 0
    }

    #[inline]
    pub const fn idx_bits(self) -> u32 {
        self.idx_bits
    }

    #[inline]
    pub const fn gen_bits(self) -> u32 {
        self.bits - self.idx_bits
    }

    #[inline]
    pub const fn idx_mask(self) -> u32 {
        ((1u64 << self.idx_bits) - 1) as u32
    }

    /// Counters start at 1, not 0.
    #[inline]
    pub const fn gen_max(self) -> u32 {
        ((1u64 << self.gen_bits()) - 1) as u32
    }

    // REQ-018
    #[inline]
    pub const fn pack(self, idx: u32, gen: u32) -> u32 {
        (((gen & self.gen_max()) as u64) << self.idx_bits) as u32 | (idx & self.idx_mask())
    }

    #[inline]
    pub const fn idx(self, r: u32) -> u32 {
        r & self.idx_mask()
    }

    /// 0 never names a live object.
    #[inline]
    pub const fn gen(self, r: u32) -> u32 {
        ((r as u64) >> self.idx_bits) as u32
    }
}

/// 4096 memory objects, a million generations of each.
pub const SHM: Layout = Layout::fixed(12);

/// A descriptor of the machine's file table of `slots`. The values from bit 30 up are the directory trees' (`azos_caps::file_cap`).
pub const fn file(slots: usize) -> Layout {
    Layout::for_slots(slots).within(30)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SlotGen {
    Gen(u32),
    /// `next_gen[i]` passed `gen_max`. Caller marks the slot (`next_gen[i] = 0`), sweeps, then retries.
    Wrap,
}

// REQ-018
/// 0 or past `gen_max` is [`SlotGen::Wrap`]. A destroy does not reset `next_gen`.
#[inline]
pub const fn take_slot_gen(next_gen: u32, layout: Layout) -> SlotGen {
    if next_gen == 0 || next_gen > layout.gen_max() {
        SlotGen::Wrap
    } else {
        SlotGen::Gen(next_gen)
    }
}
