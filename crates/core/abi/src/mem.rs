// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The words of the memory calls: the access of a mapping ([`Prot`]) and how
//! it is made ([`MapFlags`]). `SYS_MO_MAP`, `NODE_MMAP` and `DOMAIN_MPROTECT`
//! read them; a bit neither type names is refused (`-EINVAL`). The Linux
//! `PROT_*`/`MAP_*` words are translated in `azos_linux_abi::mman`.

/// The access of a mapping. There is no execute bit: executable pages come
/// only from a verified image or module, never from a map (W^X).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(transparent)]
pub struct Prot(u64);

impl Prot {
    /// Reserved: the range is held and nothing is mapped.
    pub const NONE: Self = Self(0);
    /// Readable: a store faults.
    pub const READ: Self = Self(1);
    /// Writable.
    pub const WRITE: Self = Self(2);
    /// Read and write.
    pub const READ_WRITE: Self = Self(1 | 2);

    /// The word, `None` for a bit this type does not name.
    #[inline(always)]
    pub const fn from_bits(w: u64) -> Option<Self> {
        if w & !Self::READ_WRITE.0 == 0 {
            Some(Self(w))
        } else {
            None
        }
    }

    /// The register word.
    #[inline(always)]
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Every bit of `other` is set.
    #[inline(always)]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The bits of both (`|` in a `const`).
    #[inline(always)]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Writable pages.
    #[inline(always)]
    pub const fn writable(self) -> bool {
        self.contains(Self::WRITE)
    }

    /// Nothing is mapped (`NONE`).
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

/// How a mapping is made. `SYS_MO_MAP` (anonymous memory) takes `POPULATE`,
/// `LOCKED`, `EXACT` and `GUARDS`; `NODE_MMAP` (a file) takes exactly one of `SHARED`
/// and `PRIVATE`. A bit the call does not take is `-EINVAL`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(transparent)]
pub struct MapFlags(u64);

impl MapFlags {
    /// No flag: anonymous memory placed by the kernel, committed on touch.
    pub const NONE: Self = Self(0);
    /// A file's page-cache frames themselves: every mapper sees every store.
    pub const SHARED: Self = Self(1);
    /// A copy of each file page the mapping touches.
    pub const PRIVATE: Self = Self(2);
    /// Commit every page now instead of on first touch.
    pub const POPULATE: Self = Self(4);
    /// Commit now and never take a fault on the range (implies `POPULATE`).
    pub const LOCKED: Self = Self(8);
    /// Exactly at the address given, never over another mapping.
    pub const EXACT: Self = Self(16);
    /// The first and the last page of the range are held and never mapped: a touch faults. They are not charged, and go with
    /// the unmap of the whole range.
    pub const GUARDS: Self = Self(32);
    /// Every bit the type names.
    pub const ALL: Self = Self(1 | 2 | 4 | 8 | 16 | 32);
    /// The bits `SYS_MO_MAP` takes for anonymous memory.
    pub const ANON: Self = Self(4 | 8 | 16 | 32);
    /// The bits `NODE_MMAP` takes for a file.
    pub const FILE: Self = Self(1 | 2);

    /// The word, `None` for a bit this type does not name.
    #[inline(always)]
    pub const fn from_bits(w: u64) -> Option<Self> {
        if w & !Self::ALL.0 == 0 {
            Some(Self(w))
        } else {
            None
        }
    }

    /// The register word.
    #[inline(always)]
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Every bit of `other` is set.
    #[inline(always)]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The bits of both (`|` in a `const`).
    #[inline(always)]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Some bit of `other` is set.
    #[inline(always)]
    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// Only bits of `within` are set.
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
