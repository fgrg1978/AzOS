// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The words of the file calls: how a file is opened ([`OpenFlags`],
//! `NODE_OPENAT`'s `w1`). The Linux `O_*` words are translated in
//! `azos_linux_abi::open_flags`.

use crate::cap::CapPerms;

/// How `NODE_OPENAT` opens a name: a bit set, at least one of `READ` and
/// `WRITE`. A bit this type does not name is `-EINVAL`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(transparent)]
pub struct OpenFlags(u64);

impl OpenFlags {
    /// The handle reads (its `READ` right).
    pub const READ: Self = Self(1);
    /// The handle writes (its `WRITE` right).
    pub const WRITE: Self = Self(2);
    /// Make the file when the name does not exist.
    pub const CREATE: Self = Self(4);
    /// Cut the file to zero bytes at the open.
    pub const TRUNCATE: Self = Self(8);
    /// Every write lands at the end of the file.
    pub const APPEND: Self = Self(16);
    /// Read and write.
    pub const READ_WRITE: Self = Self(1 | 2);
    /// Every bit the type names.
    pub const ALL: Self = Self(1 | 2 | 4 | 8 | 16);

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

    /// The rights of the handle the open mints: `READ`, `WRITE` or both.
    /// `None` when neither is asked: such an open is `-EINVAL`.
    #[inline(always)]
    pub const fn perms(self) -> Option<CapPerms> {
        match (self.contains(Self::READ), self.contains(Self::WRITE)) {
            (true, true) => Some(CapPerms::RW),
            (true, false) => Some(CapPerms::READ),
            (false, true) => Some(CapPerms::WRITE),
            (false, false) => None,
        }
    }

    /// The open changes the tree or a file: it writes, creates or truncates,
    /// so it needs write authority over the result.
    #[inline(always)]
    pub const fn changes_tree(self) -> bool {
        self.0 & (Self::WRITE.0 | Self::CREATE.0 | Self::TRUNCATE.0) != 0
    }
}

impl core::ops::BitOr for OpenFlags {
    type Output = Self;
    #[inline(always)]
    fn bitor(self, o: Self) -> Self {
        self.union(o)
    }
}
