// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Mapping access and flags. A bit neither type names is `-EINVAL`. There is no execute bit: executable pages come only from a verified image (W^X).

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(transparent)]
pub struct Prot(u64);

impl Prot {
    /// The range is held and nothing is mapped.
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1);
    pub const WRITE: Self = Self(2);
    pub const READ_WRITE: Self = Self(1 | 2);

    #[inline(always)]
    pub const fn from_bits(w: u64) -> Option<Self> {
        if w & !Self::READ_WRITE.0 == 0 {
            Some(Self(w))
        } else {
            None
        }
    }

    #[inline(always)]
    pub const fn bits(self) -> u64 {
        self.0
    }

    #[inline(always)]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    #[inline(always)]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline(always)]
    pub const fn writable(self) -> bool {
        self.contains(Self::WRITE)
    }

    #[inline(always)]
    pub const fn is_none(self) -> bool {
        self.0 == 0
    }
}

impl core::ops::BitOr for Prot {
    type Output = Self;
    #[inline(always)]
    fn bitor(self, o: Self) -> Self {
        self.union(o)
    }
}

/// `SYS_MO_MAP` takes `POPULATE`, `LOCKED` and `EXACT`. `NODE_MMAP` takes exactly one of `SHARED` and `PRIVATE`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(transparent)]
pub struct MapFlags(u64);

impl MapFlags {
    pub const NONE: Self = Self(0);
    /// The file's own page-cache frames. Every mapper sees every store.
    pub const SHARED: Self = Self(1);
    pub const PRIVATE: Self = Self(2);
    pub const POPULATE: Self = Self(4);
    /// Implies `POPULATE`. Never takes a fault on the range.
    pub const LOCKED: Self = Self(8);
    pub const EXACT: Self = Self(16);
    pub const ALL: Self = Self(1 | 2 | 4 | 8 | 16);
    pub const ANON: Self = Self(4 | 8 | 16);
    pub const FILE: Self = Self(1 | 2);

    #[inline(always)]
    pub const fn from_bits(w: u64) -> Option<Self> {
        if w & !Self::ALL.0 == 0 {
            Some(Self(w))
        } else {
            None
        }
    }

    #[inline(always)]
    pub const fn bits(self) -> u64 {
        self.0
    }

    #[inline(always)]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    #[inline(always)]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline(always)]
    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    #[inline(always)]
    pub const fn within(self, within: Self) -> bool {
        self.0 & !within.0 == 0
    }
}

impl core::ops::BitOr for MapFlags {
    type Output = Self;
    #[inline(always)]
    fn bitor(self, o: Self) -> Self {
        self.union(o)
    }
}
